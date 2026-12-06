"""E2EOVH: end-to-end runtime overhead harness (Stage 13f-1).

Question: what does PriVoke cost a user in practice? Time from the page's submit (the page's
``fetch`` call, observed in the page's main world) until the request reaches the synthetic
receiver, or until the block decision when the request never leaves. Five arms, all configured
through the extension's own settings:

    A0 no extension      A1 every layer toggle off (no request is sent, never an empty list)
    A2 regex+ner         A3 semantic only            A4 regex+ner+semantic

Scope: product pipeline, installed extension, end to end (A3 is labelled "product pipeline (installed
extension, semantic layer only)": it measures runtime cost, not LLM detection evidence). Requests carry an explicit,
non-empty layer list drawn from the arm; every response's executed layers are asserted; A0 and A1
must send no analysis request at all. Nothing here contacts a real provider: the browsers resolve
every host outside the synthetic fixture set to NOTFOUND and a loopback HTTPS receiver answers.

Sub-commands::

    e2e_overhead.py build-mix --out DIR [--per-class 20]         # frozen benign/sensitive mix (ids + text, local only)
    e2e_overhead.py run --mix FILE --out DIR --runtime-python P  # timing run, one lane, one browser at a time
        [--browsers chrome,edge,firefox] [--interfaces chatgpt-conversation,claude-completion]
        [--repeats 5] [--seed N] [--wait-for-idle [--deadline ISO]] [--smoke]
    e2e_overhead.py guard                                        # print one host-guard reading and exit

Host guard (extends the Stage 13 plan): before the run and before every arm-repeat block, and
quietly before and after every interface sub-block, the host must show, averaged over a window,
system CPU <= 25 %, NVIDIA GPU utilisation <= 15 % (skipped and recorded when ``nvidia-smi`` is
absent) and no other Python, cargo or Docker workload apart from the harness's own processes.
``--wait-for-idle`` polls the guard every 60 s and starts after 10 consecutive minutes of passes,
or gives up at ``--deadline`` with a "not started" record. A guard failure mid-run discards the
block in progress, records a pause, and resumes after another 10 idle minutes. The run holds the
Stage 13 host lock (``s13-host.lock``, stage 13f-1) for its whole duration, single lane.

Prompt-bearing outputs (the mix, receiver bodies) stay under ``<local root>/s13f/``. Samples hold
ids, hashes, timings and counts only.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import datetime as dt
import hashlib
import json
import os
import platform
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import e2e_evasion as e2e  # noqa: E402  (the 13b machinery is reused, not edited)
import repo_paths  # noqa: E402

SCHEMA = "privoke-e2e-overhead-v1"
STUDY_PREFIX = "E2EOVH"
STAGE = "13f-1"
SMOKE_STAGE = "13f-1-smoke"
SCOPE_PRODUCT = "product pipeline (installed extension, end to end)"
SCOPE_SEMANTIC_LAYER = "product pipeline (installed extension, semantic layer only)"
DEFAULT_SEED = 20261207
DEFAULT_REPEATS = 5
DEFAULT_INTERFACES = ("chatgpt-conversation", "claude-completion")
DEFAULT_PER_CLASS = 20
MIX_SEED = 20261207
MAX_MIX_CHARS = 1500

# Host guard thresholds (the Stage 13 detector-latency precedent plus the GPU limit of this stage).
GUARD_CPU_MAX = 25.0
GUARD_GPU_MAX = 15.0
GUARD_PYTHON_ACTIVE_CPU = 2.0  # percent of one core over the window: a python process above this is a workload
IDLE_POLL_SECONDS = 60.0
IDLE_STABLE_SECONDS = 600.0
POLL_WINDOW_SECONDS = 5.0
BLOCK_WINDOW_SECONDS = 10.0
QUICK_WINDOW_SECONDS = 3.0
MAX_BLOCK_ATTEMPTS = 20
DEADLINE_HOUR = 9

# The 13b CPU caps: affinity 0-11 for harness, browsers, supervisor and runtime; OMP/MKL threads 6.
AFFINITY_CPUS = tuple(range(12))
THREAD_ENV = {"OMP_NUM_THREADS": "6", "MKL_NUM_THREADS": "6"}

POST_SEND_SETTLE_SECONDS = 0.15
SEND_TIMEOUT_MS = 120_000
WARMUP_EXTRA_SENDS = 2
WARMUP_TEXT = e2e.WARMUP_TEXT
BOOTSTRAP_RESAMPLES = 2000
OVERHEAD_DRIVER = ROOT / "extension" / "test" / "e2e-overhead-driver.mjs"
FIREFOX_MIN_VERSION = 142
STACK_PROJECT = "privoke-s13f-e2e"
STACK_SERVICE = "model-streaming-service"
STACK_CONTAINER_NAME = "s13f-model-streaming-service"
PYTHON_NAMES = ("python", "pythonw", "py")
RUST_NAMES = ("cargo", "rustc")
DOCKER_CLIENT_NAMES = ("docker",)

# Arms. ``layers`` are the layers the request must carry and the runtime must execute;
# ``toggles`` are the extension's own settings keys (extension/src/settings.js).
ARMS: dict[str, dict] = {
    "A0": {"label": "no extension", "extension": False, "request": False, "layers": (), "toggles": None,
           "scope_label": SCOPE_PRODUCT},
    "A1": {"label": "every layer toggle off", "extension": True, "request": False, "layers": (),
           "toggles": {"regex": False, "ner": False, "llm": False}, "scope_label": SCOPE_PRODUCT},
    "A2": {"label": "regex and NER", "extension": True, "request": True, "layers": ("regex", "ner"),
           "toggles": {"regex": True, "ner": True, "llm": False}, "scope_label": SCOPE_PRODUCT},
    "A3": {"label": "semantic only", "extension": True, "request": True, "layers": ("semantic",),
           "toggles": {"regex": False, "ner": False, "llm": True}, "scope_label": SCOPE_SEMANTIC_LAYER},
    "A4": {"label": "full pipeline", "extension": True, "request": True, "layers": ("regex", "ner", "semantic"),
           "toggles": {"regex": True, "ner": True, "llm": True}, "scope_label": SCOPE_PRODUCT},
}
ARM_ORDER = tuple(ARMS)
LAYER_TO_TOGGLE = {"regex": "regex", "ner": "ner", "semantic": "llm"}
SAMPLE_FIELDS = ("arm", "browser", "platform", "interface", "repeat", "attended", "prompt_id", "prompt_class",
                 "t_submit_ms", "t_receiver_ms", "t_decision_ms", "latency_ms", "latency_kind", "decision",
                 "layers_executed", "request_sent", "cpu_pct", "rss_mb", "cpu_pct_runtime", "rss_mb_runtime",
                 "host_load_before", "error", "block", "scope_label")
NOT_ESTABLISHED = (
    "Latency of a real provider page, a real provider network path or a real provider response.",
    "Timing of human typing, composition or reading of the warning; the clock starts at the page's fetch call.",
    "A common clock offset between the browser clock and the receiver clock; the constant part cancels in the "
    "difference to arm A0, which is reported beside the raw values.",
    "Cost on machines other than the recorded host, or on a loaded host: every sample was taken idle.",
    "CPU and memory of the harness's own tap and receiver threads; they are in the harness process, not in the "
    "browser or runtime trees that are summed.",
)


class OverheadError(e2e.HarnessError):
    """A refused or inconsistent configuration; the CLI exits with status 2."""


class HostBusy(OverheadError):
    """The host guard failed and ``--wait-for-idle`` is off."""


class GuardTripped(RuntimeError):
    """The guard failed during a block: the block's samples are discarded."""

    def __init__(self, phase: str, load: dict, discarded: int = 0) -> None:
        super().__init__(f"host guard failed ({phase}): {', '.join(load.get('reasons') or [])}")
        self.phase, self.load, self.discarded = phase, load, discarded


# ---------------------------------------------------------------- arms, layers, planning
def check_arm_config(name: str, config: dict | None = None) -> dict:
    """An arm that sends a request must name explicit layers; an arm that sends none must name none."""
    config = config if config is not None else ARMS[name]
    layers = tuple(config["layers"])
    if config["request"] and not layers:
        raise e2e.LayerConfigError(f"arm {name}: an empty layer list is refused; it would run the whole pipeline")
    if not config["request"] and layers:
        raise e2e.LayerConfigError(f"arm {name}: sends no request but names layers {list(layers)}")
    if config["request"]:
        e2e.parse_layers(layers)
        if config["toggles"] != {LAYER_TO_TOGGLE[l]: (l in layers) for l in e2e.LAYER_ORDER}:
            raise e2e.LayerConfigError(f"arm {name}: settings toggles do not match its layers")
    if config["extension"] and not config["request"] and config["toggles"] != {"regex": False, "ner": False, "llm": False}:
        raise e2e.LayerConfigError(f"arm {name}: a no-request extension arm needs every toggle off")
    return config


def parse_arms(spec: str | list[str]) -> tuple[str, ...]:
    names = [s.strip().upper() for s in (spec.split(",") if isinstance(spec, str) else spec) if str(s).strip()]
    unknown = [n for n in names if n not in ARMS]
    if unknown or not names:
        raise OverheadError(f"arms must be a non-empty subset of {list(ARMS)}, got {names}")
    for name in names:
        check_arm_config(name)
    return tuple(a for a in ARM_ORDER if a in names)


def _digest(*parts: object) -> str:
    return hashlib.sha256(":".join(str(p) for p in parts).encode("utf-8")).hexdigest()


def arm_order(seed: int, browser: str, repeat: int, arms: tuple[str, ...] = ARM_ORDER) -> list[str]:
    """The arms of one browser's repeat in a seeded pseudo-random order (reproducible from the seed alone)."""
    return sorted(arms, key=lambda arm: _digest(seed, "arm-order", browser, repeat, arm))


def prompt_order(seed: int, browser: str, arm: str, repeat: int, interface: str, prompt_ids: list[str]) -> list[str]:
    return sorted(prompt_ids, key=lambda p: _digest(seed, "prompt-order", browser, arm, repeat, interface, p))


def plan_blocks(seed: int, browsers: list[str], repeats: int, arms: tuple[str, ...] = ARM_ORDER) -> list[dict]:
    """One block per (repeat, browser, arm). Repeat-major so that clock drift spreads over the arms."""
    blocks = []
    for repeat in range(1, repeats + 1):
        for browser in browsers:
            for arm in arm_order(seed, browser, repeat, arms):
                blocks.append({"index": len(blocks), "repeat": repeat, "browser": browser, "arm": arm})
    return blocks


def block_key(block: dict) -> tuple[str, str, int]:
    return (block["browser"], block["arm"], block["repeat"])


def default_deadline(now: dt.datetime) -> dt.datetime:
    """The next 09:00 local time after ``now`` (09:00 next morning for an evening start)."""
    target = now.replace(hour=DEADLINE_HOUR, minute=0, second=0, microsecond=0)
    return target if target > now else target + dt.timedelta(days=1)


def parse_deadline(value: str | None, now: dt.datetime) -> dt.datetime:
    if not value:
        return default_deadline(now)
    parsed = dt.datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.astimezone()


def utc(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if ts is None else ts))


# ---------------------------------------------------------------- Windows system probes
class ProcInfo:
    __slots__ = ("pid", "ppid", "name", "cpu_s", "rss")

    def __init__(self, pid: int, ppid: int, name: str, cpu_s: float, rss: int) -> None:
        self.pid, self.ppid, self.name, self.cpu_s, self.rss = pid, ppid, name, cpu_s, rss


class SystemProbe:
    """Windows system probes without third-party packages (ctypes, ``nvidia-smi``, ``docker ps``)."""

    def cpu_times(self) -> tuple[int, int]:
        """(idle, total) 100-ns system times; busy = total - idle."""
        from ctypes import wintypes

        idle, kernel, user = (wintypes.FILETIME() for _ in range(3))
        if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
            raise OSError("GetSystemTimes failed")

        def value(ft):
            return (ft.dwHighDateTime << 32) | ft.dwLowDateTime
        return value(idle), value(kernel) + value(user)

    def gpu_util(self) -> float | None:
        """Highest utilisation over the NVIDIA GPUs, or None when ``nvidia-smi`` is absent or fails."""
        exe = shutil.which("nvidia-smi")
        if not exe:
            return None
        try:
            done = subprocess.run([exe, "--query-gpu=utilization.gpu", "--format=csv,noheader,nounits"],
                                  capture_output=True, text=True, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return None
        values = [float(x) for x in done.stdout.split() if x.replace(".", "", 1).isdigit()]
        return max(values) if done.returncode == 0 and values else None

    def processes(self) -> list[ProcInfo]:
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)

        class Entry(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                        ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD),
                        ("cntThreads", wintypes.DWORD), ("th32ParentProcessID", wintypes.DWORD),
                        ("pcPriClassBase", wintypes.LONG), ("dwFlags", wintypes.DWORD), ("szExeFile", ctypes.c_wchar * 260)]

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t),
                        ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t),
                        ("PeakPagefileUsage", ctypes.c_size_t)]

        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.OpenProcess.restype = wintypes.HANDLE
        snapshot = k32.CreateToolhelp32Snapshot(2, 0)
        entry = Entry()
        entry.dwSize = ctypes.sizeof(Entry)
        found: list[ProcInfo] = []
        more = k32.Process32FirstW(snapshot, ctypes.byref(entry))
        while more:
            pid, cpu_s, rss = int(entry.th32ProcessID), 0.0, 0
            handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
            if handle:
                created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
                if k32.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited), ctypes.byref(kernel),
                                       ctypes.byref(user)):
                    cpu_s = (((kernel.dwHighDateTime << 32) | kernel.dwLowDateTime)
                             + ((user.dwHighDateTime << 32) | user.dwLowDateTime)) / 1e7
                counters = Counters()
                counters.cb = ctypes.sizeof(Counters)
                if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                    rss = int(counters.WorkingSetSize)
                k32.CloseHandle(handle)
            found.append(ProcInfo(pid, int(entry.th32ParentProcessID), entry.szExeFile, cpu_s, rss))
            more = k32.Process32NextW(snapshot, ctypes.byref(entry))
        k32.CloseHandle(snapshot)
        return found

    def docker_containers(self) -> list[dict] | None:
        """Every running container as ``{"id": full id, "name": name}``; None when Docker is unavailable."""
        out = self._docker(["ps", "--no-trunc", "--format", "{{.ID}}	{{.Names}}"])
        if out is None:
            return None
        rows = [line.split("	", 1) for line in out.splitlines() if line.strip()]
        return [{"id": row[0].strip(), "name": (row[1] if len(row) > 1 else "").strip()} for row in rows]

    def compose_container_ids(self, project: str, service: str) -> list[str]:
        """Full ids of the running containers of one compose project and service (matched by Docker labels)."""
        out = self._docker(["ps", "-q", "--no-trunc", "--filter", f"label=com.docker.compose.project={project}",
                            "--filter", f"label=com.docker.compose.service={service}"])
        return [x.strip() for x in (out or "").splitlines() if x.strip()]

    @staticmethod
    def _docker(argv: list[str]) -> str | None:
        exe = shutil.which("docker")
        if not exe:
            return None
        try:
            done = subprocess.run([exe, *argv], capture_output=True, text=True, timeout=15, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return None
        return done.stdout if done.returncode == 0 else None


def apply_cpu_caps() -> dict:
    """Pin the harness (and every child it spawns) to CPUs 0-11 and the math libraries to 6 threads, as 13b did."""
    os.environ.update(THREAD_ENV)
    note = {"affinity_cpus": [], "thread_env": dict(THREAD_ENV), "applied": False}
    if os.name != "nt":
        note["reason"] = "not Windows"
        return note
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.GetCurrentProcess.restype = ctypes.c_void_p
    process = ctypes.c_void_p(k32.GetCurrentProcess())
    process_mask, system_mask = ctypes.c_size_t(), ctypes.c_size_t()
    if not k32.GetProcessAffinityMask(process, ctypes.byref(process_mask), ctypes.byref(system_mask)):
        note["reason"] = "GetProcessAffinityMask failed"
        return note
    wanted = sum(1 << c for c in AFFINITY_CPUS) & system_mask.value
    if wanted and k32.SetProcessAffinityMask(process, ctypes.c_size_t(wanted)):
        note.update(applied=True, affinity_cpus=[c for c in range(64) if wanted >> c & 1])
    else:
        note["reason"] = "SetProcessAffinityMask failed or no CPU of 0-11 exists"
    return note


def descendants(table: list[ProcInfo], roots: set[int]) -> set[int]:
    """``roots`` and every process whose ancestry reaches one of them."""
    children: dict[int, list[int]] = {}
    for proc in table:
        children.setdefault(proc.ppid, []).append(proc.pid)
    found, stack = set(roots), list(roots)
    while stack:
        for child in children.get(stack.pop(), ()):
            if child not in found:
                found.add(child)
                stack.append(child)
    return found


# ---------------------------------------------------------------- host guard
def _base_name(name: str) -> str:
    lowered = name.lower()
    return lowered[:-4] if lowered.endswith(".exe") else lowered


class HostGuard:
    """Samples the host over a window and judges it against the guard thresholds.

    ``probe`` is a ``SystemProbe`` (or a fake); ``own_roots`` returns the pids that start the
    harness's own process tree. ``enforce=False`` (smoke) records the reading and passes it.
    """

    def __init__(self, probe, own_roots=lambda: {os.getpid()}, sleep=None, clock=None,
                 own_container_ids=lambda: set(),
                 ignore_names: tuple[str, ...] = (), enforce: bool = True) -> None:
        self.probe, self.own_roots = probe, own_roots
        self.sleep = sleep or (lambda seconds: time.sleep(seconds))  # looked up at call time (patchable)
        self.clock = clock or (lambda: time.time())
        self.own_container_ids, self.ignore_names, self.enforce = own_container_ids, ignore_names, enforce

    def check(self, window_s: float, interval_s: float = 1.0) -> dict:
        samples = max(1, int(round(window_s / interval_s)))
        started = self.clock()
        before = self.probe.processes()
        cpu_prev, cpu, gpu = self.probe.cpu_times(), [], []
        for _ in range(samples):
            self.sleep(interval_s)
            now = self.probe.cpu_times()
            d_idle, d_total = now[0] - cpu_prev[0], now[1] - cpu_prev[1]
            cpu.append(100.0 * (1.0 - d_idle / d_total) if d_total > 0 else 0.0)
            cpu_prev = now
            reading = self.probe.gpu_util()
            if reading is not None:
                gpu.append(float(reading))
        after = self.probe.processes()
        elapsed = max(self.clock() - started, 1e-6)
        own = descendants(after, set(self.own_roots()))
        foreign = self._foreign(before, after, own, elapsed)
        containers = self.probe.docker_containers()
        own_ids = {i.lower() for i in self.own_container_ids()}
        # Only the exact ids this run started or attached to are ours; a same-named container of another project is foreign.
        other_containers = [] if containers is None else [f"{c['name']}({c['id'][:12]})" for c in containers
                                                          if c["id"].lower() not in own_ids]
        mean_cpu = statistics.fmean(cpu)
        mean_gpu = statistics.fmean(gpu) if gpu else None
        reasons = []
        if mean_cpu > GUARD_CPU_MAX:
            reasons.append(f"system cpu {mean_cpu:.1f}% > {GUARD_CPU_MAX:.0f}%")
        if mean_gpu is not None and mean_gpu > GUARD_GPU_MAX:
            reasons.append(f"gpu {mean_gpu:.1f}% > {GUARD_GPU_MAX:.0f}%")
        if foreign:
            reasons.append("foreign workload: " + ", ".join(f"{f['name']}({f['pid']})" for f in foreign[:5]))
        if other_containers:
            reasons.append("foreign docker containers (any running container whose id is not this run's recorded stack, "
                           "including same-named ones from other projects): " + ", ".join(other_containers[:5]))
        passed = not reasons
        return {"passed": passed or not self.enforce, "would_pass": passed, "enforced": self.enforce,
                "cpu_pct": round(mean_cpu, 2), "cpu_pct_max": round(max(cpu), 2),
                "gpu_pct": None if mean_gpu is None else round(mean_gpu, 2),
                "gpu_pct_max": round(max(gpu), 2) if gpu else None, "gpu_checked": bool(gpu),
                "foreign_workloads": foreign, "other_containers": other_containers,
                "docker_checked": containers is not None, "window_s": window_s, "samples": samples,
                "reasons": reasons, "at_utc": utc(started)}

    def _foreign(self, before: list[ProcInfo], after: list[ProcInfo], own: set[int], elapsed: float) -> list[dict]:
        cpu0 = {p.pid: p.cpu_s for p in before}
        found = []
        for proc in after:
            base = _base_name(proc.name)
            if proc.pid in own or base in self.ignore_names:
                continue
            active = max(0.0, proc.cpu_s - cpu0.get(proc.pid, proc.cpu_s)) / elapsed * 100.0
            if base in PYTHON_NAMES and active > GUARD_PYTHON_ACTIVE_CPU:
                found.append({"pid": proc.pid, "name": proc.name, "cpu_pct": round(active, 1)})
            elif base in RUST_NAMES or base in DOCKER_CLIENT_NAMES:
                found.append({"pid": proc.pid, "name": proc.name, "cpu_pct": round(active, 1)})
        return found

    @staticmethod
    def load_record(result: dict, probe_kind: str) -> dict:
        """The compact ``host_load_before`` stored in each sample."""
        return {"cpu_pct": result["cpu_pct"], "gpu_pct": result["gpu_pct"], "gpu_checked": result["gpu_checked"],
                "foreign_workloads": len(result["foreign_workloads"]) + len(result["other_containers"]),
                "window_s": result["window_s"], "at_utc": result["at_utc"], "enforced": result["enforced"],
                "probe": probe_kind}


def wait_for_idle(guard: HostGuard, now, sleep, deadline_ts: float, poll_s: float = IDLE_POLL_SECONDS,
                  stable_s: float = IDLE_STABLE_SECONDS, window_s: float = POLL_WINDOW_SECONDS) -> dict:
    """Poll the guard until it has passed continuously for ``stable_s`` seconds, or ``deadline_ts`` arrives.

    A failed poll resets the passing streak. ``now`` and ``sleep`` are injected (a fake clock in tests).
    """
    began, streak_from, polls, failed, last = now(), None, 0, 0, None
    while True:
        tick = now()
        if tick >= deadline_ts:
            return {"started": False, "reason": "host never idle before the deadline", "polls": polls,
                    "failed_polls": failed, "waited_s": round(tick - began, 1), "last_reasons": last}
        result = guard.check(window_s)
        polls += 1
        if result["passed"]:
            streak_from = tick if streak_from is None else streak_from
            if now() - streak_from >= stable_s:
                return {"started": True, "polls": polls, "failed_polls": failed, "waited_s": round(now() - began, 1),
                        "idle_for_s": round(now() - streak_from, 1), "last_reasons": last}
        else:
            streak_from, failed, last = None, failed + 1, result["reasons"]
        sleep(max(0.0, poll_s - (now() - tick)))


# ---------------------------------------------------------------- receiver timestamps
class TimedCaptures(list):
    """The receiver's capture list, stamping each POST with the host wall clock (epoch ms) on arrival."""

    def __init__(self, clock_ns=None) -> None:
        super().__init__()
        self.clock_ns, self.times = clock_ns or time.time_ns, []

    def append(self, item) -> None:  # called by the receiver handler once the body has been read
        self.times.append(self.clock_ns() / 1e6)
        super().append(item)

    def clear(self) -> None:
        super().clear()
        self.times.clear()


def arrivals_for(receiver, send_id: str) -> list[float]:
    with receiver.lock:
        return [ms for capture, ms in zip(receiver.captures, receiver.captures.times) if capture.probe == send_id]


# ---------------------------------------------------------------- samples
def _percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    pos = (len(ordered) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def make_sample(block: dict, interface: str, prompt: dict, measurement: dict, host_load: dict,
                expected_checksum: str | None = None, platform_name: str = "windows") -> dict:
    """One sample row. Raises ``LayerMismatchError`` when the arm's layer assertion fails."""
    arm = block["arm"]
    config = check_arm_config(arm)
    expected = tuple(config["layers"])
    reply = measurement.get("reply") or {}
    outcome = reply.get("outcome") or {}
    errors: list[str] = []
    if reply.get("error") or not outcome or "harnessError" in outcome:
        errors.append("driver_error")
    tap = measurement.get("tap_entries") or []
    messages = outcome.get("messages") or []
    results = [m for m in messages if m.get("type") == "ANALYZE_RESULT"]
    outcomes = [m for m in messages if m.get("type") == "ANALYZE_OUTCOME"]
    disposition = outcomes[-1].get("disposition") if outcomes else None
    if not config["extension"] and messages:
        errors.append("unexpected_page_messages")

    decision, executed = None, {}
    if not config["request"]:
        if tap:
            raise e2e.LayerMismatchError(f"arm {arm} must send no analysis request, but the bridge recorded {len(tap)}")
    else:
        if not tap:
            errors.append("no_bridge_request")
        if len(tap) > 1:
            errors.append("multiple_bridge_requests")
        for entry in tap:
            if entry.get("request") is None:
                errors.append(entry.get("error") or "bridge_request_undecoded")
                continue
            names = e2e.require_explicit_request_layers(entry["request"]["layer_values"])
            e2e.assert_requested_layers(names, expected)
            response = entry.get("response")
            if response is not None and not (response["error"] and not response["layers"]):
                executed = e2e.assert_executed_layers(response["layers"], expected, expected_checksum,
                                                      response.get("metadata"))
        if tap and tap[-1].get("response") is None:
            errors.append(tap[-1].get("error") or "no_bridge_response")
        elif tap and tap[-1]["response"]["error"] and not tap[-1]["response"]["layers"]:
            errors.append("runtime_error")
        elif tap:
            decision = tap[-1]["response"]["action"]
    if decision is None and results:
        decision = results[-1].get("action")

    submit = outcome.get("tSubmitMs")
    arrivals = list(measurement.get("receiver_ms") or [])
    if len(arrivals) > 1:
        errors.append("multiple_receiver_posts")
    receiver_ms = arrivals[0] if arrivals else None
    decision_ms = results[-1].get("t") if results else None
    if (disposition == "BLOCKED_LOCALLY" and receiver_ms is not None) or (
            disposition in e2e.DISPOSITION_HANDED_OFF and receiver_ms is None):
        errors.append("disposition_receiver_mismatch")
    latency, kind = None, None
    if submit is not None and receiver_ms is not None:
        latency, kind = receiver_ms - submit, "receiver"
    elif submit is not None and decision_ms is not None:
        latency, kind = decision_ms - submit, "decision"
    if latency is not None and latency < 0:
        errors.append("negative_latency")
    if submit is None and "driver_error" not in errors:
        errors.append("no_submit_timestamp")
    return {
        "arm": arm, "browser": block["browser"], "platform": platform_name, "interface": interface,
        "repeat": block["repeat"], "attended": False, "prompt_id": prompt["id"], "prompt_class": prompt["class"],
        "t_submit_ms": submit, "t_receiver_ms": receiver_ms, "t_decision_ms": decision_ms,
        "latency_ms": None if latency is None else round(latency, 3), "latency_kind": kind, "decision": decision,
        "layers_executed": executed, "request_sent": bool(tap),
        "cpu_pct": measurement.get("cpu_pct"), "rss_mb": measurement.get("rss_mb"),
        "cpu_pct_runtime": measurement.get("cpu_pct_runtime"), "rss_mb_runtime": measurement.get("rss_mb_runtime"),
        "host_load_before": host_load, "error": ";".join(errors) if errors else None, "block": block["index"],
        "scope_label": config["scope_label"],
    }


def execute_block(block: dict, env, guard: HostGuard, prompts: list[dict], interfaces: list[str], seed: int,
                  expected_checksum: str | None, max_consecutive_errors: int = 10,
                  quick_window_s: float = QUICK_WINDOW_SECONDS) -> tuple[list[dict], dict]:
    """Run one arm-repeat block through ``env``; quiet guard probes bracket every interface sub-block.

    Raises ``GuardTripped`` (samples discarded by the caller) or ``RunAborted`` on a layer mismatch
    or too many consecutive error rows. The browser is closed whatever happens.
    """
    by_id = {p["id"]: p for p in prompts}
    samples: list[dict] = []
    record = {"block": block["index"], "browser": block["browser"], "arm": block["arm"], "repeat": block["repeat"],
              "started_utc": utc(), "probes": [], "interfaces": list(interfaces)}
    consecutive = 0
    try:
        record["launch"] = env.launch(block)
        record["warmup"] = env.warmup(block)
        for interface in interfaces:
            pre = guard.check(quick_window_s)
            record["probes"].append({"interface": interface, "phase": "pre", **{k: pre[k] for k in
                                     ("passed", "cpu_pct", "gpu_pct", "reasons", "at_utc")}})
            if not pre["passed"]:
                raise GuardTripped("pre_subblock", pre, len(samples))
            load = HostGuard.load_record(pre, "pre-subblock")
            env.open_page(interface)
            for prompt_id in prompt_order(seed, block["browser"], block["arm"], block["repeat"], interface, list(by_id)):
                try:
                    measurement = env.send(block, interface, by_id[prompt_id], f"o{len(samples):07d}")
                    sample = make_sample(block, interface, by_id[prompt_id], measurement, load, expected_checksum)
                except e2e.ae.LayerAssertionError as exc:
                    raise e2e.RunAborted(f"{type(exc).__name__}: {exc}") from exc
                samples.append(sample)
                consecutive = consecutive + 1 if sample["error"] else 0
                if consecutive >= max_consecutive_errors:
                    raise e2e.RunAborted(f"{consecutive} consecutive samples with errors; last: {sample['error']}")
            post = guard.check(quick_window_s)
            record["probes"].append({"interface": interface, "phase": "post", **{k: post[k] for k in
                                     ("passed", "cpu_pct", "gpu_pct", "reasons", "at_utc")}})
            if not post["passed"]:
                raise GuardTripped("post_subblock", post, len(samples))
    finally:
        env.close()
    record.update(finished_utc=utc(), samples=len(samples), errors=sum(1 for s in samples if s["error"]))
    return samples, record


def run_blocks(blocks: list[dict], execute, guard: HostGuard, wait_idle, sink, state: dict, now, wait_enabled: bool,
               deadline_ts: float, done: set | None = None, block_window_s: float = BLOCK_WINDOW_SECONDS,
               max_attempts: int = MAX_BLOCK_ATTEMPTS) -> str:
    """Run every block: guard before each, discard-and-pause on a mid-block failure.

    ``execute(block, pre_result, attempt)`` returns ``(samples, record)`` or raises ``GuardTripped``;
    ``sink(block, samples, record)`` persists a finished block. ``state['pauses']`` collects every pause.
    Returns "completed" or "deadline" (gave up while paused).
    """
    done = done or set()
    for block in blocks:
        if block_key(block) in done:
            continue
        attempt = 0
        while True:
            pre = guard.check(block_window_s)
            if not pre["passed"]:
                pause = {"block": block["index"], "attempt": attempt, "phase": "pre_block", "reasons": pre["reasons"],
                         "at_utc": utc(now()), "discarded_samples": 0}
                state["pauses"].append(pause)
                if not wait_enabled:
                    raise HostBusy("host guard failed before a block: " + "; ".join(pre["reasons"]))
                pause["idle_wait"] = wait_idle()
                if not pause["idle_wait"]["started"]:
                    return "deadline"
                continue
            attempt += 1
            try:
                samples, record = execute(block, pre, attempt)
            except GuardTripped as trip:
                pause = {"block": block["index"], "attempt": attempt, "phase": trip.phase, "reasons": trip.load["reasons"],
                         "at_utc": utc(now()), "discarded_samples": trip.discarded}
                state["pauses"].append(pause)
                if not wait_enabled:
                    raise HostBusy(str(trip)) from trip
                if attempt >= max_attempts:
                    raise e2e.RunAborted(f"block {block['index']} was discarded {attempt} times") from trip
                pause["idle_wait"] = wait_idle()
                if not pause["idle_wait"]["started"]:
                    return "deadline"
                continue
            record.update(attempt=attempt, pre_block=pre)
            sink(block, samples, record)
            break
    return "completed"


# ---------------------------------------------------------------- the real environment (browser, runtime, receiver)
class OverheadDriver(e2e.E2EDriver):
    """Newline-JSON client of ``e2e-overhead-driver.mjs`` (the 13b driver is not edited)."""

    def __init__(self, node: str) -> None:
        self.process = subprocess.Popen([node, str(OVERHEAD_DRIVER)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, text=True, encoding="utf8", cwd=str(ROOT / "extension"))
        self.next_id = 0
        self.stderr_lines: list[str] = []
        threading.Thread(target=lambda: [self.stderr_lines.append(line) for line in self.process.stderr], daemon=True).start()


def warmup_layers(driver, tap, expected: tuple[str, ...], shape: str, expected_checksum: str | None,
                  seconds: float = e2e.WARMUP_SECONDS, pause: float = 3.0) -> dict:
    """Like ``e2e_evasion.preflight`` for any interface: prove the configured layers are requested and executed."""
    started, attempts, last = time.monotonic(), 0, "no analysis request reached the bridge"
    while True:
        attempts += 1
        mark = tap.mark()
        driver.request("send", timeout=90, prompt=WARMUP_TEXT, sendId=f"warmup{attempts}", shape=shape, timeoutMs=60_000)
        entries = tap.since(mark)
        entry = entries[-1] if entries else None
        if entry and entry.get("request") and entry.get("response") and not entry["response"]["error"]:
            requested = e2e.require_explicit_request_layers(entry["request"]["layer_values"])
            last = f"requested {requested}"
            if set(requested) == set(expected):
                e2e.assert_executed_layers(entry["response"]["layers"], expected, expected_checksum,
                                           entry["response"].get("metadata"))
                for extra in range(WARMUP_EXTRA_SENDS):
                    driver.request("send", timeout=90, prompt=WARMUP_TEXT, sendId=f"warmup-extra{extra}", shape=shape,
                                   timeoutMs=60_000)
                return {"ready": True, "attempts": attempts, "seconds": round(time.monotonic() - started, 1),
                        "layers_requested": requested}
        if time.monotonic() - started >= seconds:
            break
        time.sleep(pause)
    raise e2e.LayerMismatchError(f"the installed runtime did not request and execute {list(expected)} within "
                                 f"{seconds:.0f}s ({last}); stopping instead of dropping a layer")


class RealEnv:
    """One browser at a time on one lane. Starts nothing it does not stop in ``close``/``shutdown``."""

    def __init__(self, ctx: dict) -> None:
        self.ctx = ctx
        self.driver = None
        self.profile: Path | None = None
        self.page_urls = ctx["page_urls"]
        self.table_roots: set[int] = set()

    def launch(self, block: dict) -> dict:
        xp, spec = self.ctx["xp"], self.ctx["xp"].BROWSERS[block["browser"]]
        arm = ARMS[block["arm"]]
        self.profile = Path(tempfile.mkdtemp(prefix=f"e2e-ovh-{block['browser']}-", dir=str(self.ctx["workdir"])))
        self.driver = OverheadDriver(self.ctx["node"])
        dist = self.ctx["extension_root"] / spec["dist"]
        answer = self.driver.request("launch", family=spec["family"], exe=self.ctx["exe"][block["browser"]],
                                     userDataDir=str(self.profile), extensionDir=str(dist) if arm["extension"] else None,
                                     hosts=list(self.ctx["fixture_hosts"]), spki=self.ctx["spki"])
        answer = {k: v for k, v in answer.items() if k != "id"}
        if answer.get("ok") is not True:
            raise e2e.HarnessError(f"{block['browser']} could not be launched for {block['arm']}: {answer.get('error')}")
        self.browser_pid = answer.get("browserPid")
        info = {"product": answer.get("product"), "extension_loaded": bool(arm["extension"])}
        if arm["extension"]:
            info["settings"] = self._apply_settings(arm)
        return info

    def _apply_settings(self, arm: dict) -> dict:
        last = None
        for _ in range(15):
            answer = self.driver.request("set-settings", layers=arm["toggles"])
            value = answer.get("value")
            if isinstance(value, dict) and "harnessError" not in value and value.get("layers"):
                if {k: bool(value["layers"].get(k)) for k in arm["toggles"]} != arm["toggles"] or value.get("enabled") is not True:
                    raise e2e.LayerConfigError(f"settings read back {value} differ from the arm {arm['toggles']}")
                return {"layers": value["layers"], "enabled": value["enabled"], "waitForRegex": value.get("waitForRegex")}
            last = answer
            time.sleep(1.0)
        raise e2e.HarnessError(f"could not set the extension's layer toggles: {last}")

    def warmup(self, block: dict) -> dict:
        arm, shape = ARMS[block["arm"]], self.ctx["shapes"][0]
        self.driver.request("open", url=self.page_urls[shape])
        self.ctx["supervisor_ready"]()
        if arm["request"]:
            return warmup_layers(self.driver, self.ctx["tap"], tuple(arm["layers"]), shape, self.ctx["expected_checksum"])
        mark = self.ctx["tap"].mark()
        for index in range(1 + WARMUP_EXTRA_SENDS):
            self.driver.request("send", timeout=90, prompt=WARMUP_TEXT, sendId=f"warmup{index}", shape=shape,
                                timeoutMs=60_000)
        if self.ctx["tap"].since(mark):
            raise e2e.LayerMismatchError(f"arm {block['arm']} must send no analysis request, but the bridge saw one")
        return {"ready": True, "attempts": 1, "layers_requested": []}

    def open_page(self, interface: str) -> None:
        self.interface = interface
        self.driver.request("open", url=self.page_urls[interface])
        self.ctx["receiver"].captures.clear()

    def _usage(self) -> tuple[float, dict, dict]:
        table = self.ctx["probe"].processes()
        browser = descendants(table, {self.browser_pid} if self.browser_pid else set())
        runtime = descendants(table, self.ctx["runtime_roots"]())
        by_pid = {p.pid: p for p in table}
        return time.monotonic(), {pid: by_pid[pid] for pid in browser if pid in by_pid}, \
            {pid: by_pid[pid] for pid in runtime if pid in by_pid}

    def send(self, block: dict, interface: str, prompt: dict, send_id: str) -> dict:
        tap, receiver = self.ctx["tap"], self.ctx["receiver"]
        text = prompt["text"]
        t0, browser0, runtime0 = self._usage()
        tap.begin(send_id, text)
        try:
            reply = self.driver.request("send", timeout=SEND_TIMEOUT_MS / 1000 + 30, prompt=text, sendId=send_id,
                                        shape=interface, timeoutMs=SEND_TIMEOUT_MS)
            time.sleep(POST_SEND_SETTLE_SECONDS)
        finally:
            entries = tap.end(send_id)
        t1, browser1, runtime1 = self._usage()
        wall = max(t1 - t0, 1e-6)

        def cpu(before: dict, after: dict) -> float:
            return round(sum(max(0.0, p.cpu_s - (before[pid].cpu_s if pid in before else 0.0))
                             for pid, p in after.items()) / wall * 100.0, 2)

        def rss(after: dict) -> float:
            return round(sum(p.rss for p in after.values()) / 2 ** 20, 1)
        return {"reply": reply, "tap_entries": entries, "receiver_ms": arrivals_for(receiver, send_id),
                "cpu_pct": round(cpu(browser0, browser1) + cpu(runtime0, runtime1), 2),
                "rss_mb": round(rss(browser1) + rss(runtime1), 1), "cpu_pct_runtime": cpu(runtime0, runtime1),
                "rss_mb_runtime": rss(runtime1)}

    def close(self) -> None:
        if self.driver is not None:
            self.driver.close()
            self.driver = None
        time.sleep(1)
        if self.profile is not None:
            shutil.rmtree(self.profile, ignore_errors=True)
            self.profile = None


# ---------------------------------------------------------------- the prompt mix
def build_mix(out_dir: Path, per_class: int = DEFAULT_PER_CLASS, source: Path | None = None, seed: int = MIX_SEED) -> dict:
    """A frozen, seeded benign/sensitive mix from the locked-public development rows (ids and text, local only)."""
    out = ensure_out_dir(out_dir)
    source = Path(source) if source else repo_paths.main_results_dir() / "locked-public" / "development.jsonl"
    rows = [json.loads(line) for line in source.read_text(encoding="utf-8").splitlines() if line.strip()]
    chosen: list[dict] = []
    for label, has_pii in (("benign", False), ("sensitive", True)):
        pool = [r for r in rows if bool(r["expected_has_pii"]) == has_pii and 20 <= len(r["text"]) <= MAX_MIX_CHARS]
        pool.sort(key=lambda r: _digest(seed, "mix", r["id"]))
        if len(pool) < per_class:
            raise OverheadError(f"only {len(pool)} {label} rows are available, {per_class} requested")
        chosen += [{"id": r["id"], "class": label, "text": r["text"]} for r in pool[:per_class]]
    payload = "\n".join(json.dumps(r, sort_keys=True, ensure_ascii=False) for r in chosen) + "\n"
    target = out / "prompt_mix.jsonl"
    if target.exists() and target.read_text(encoding="utf-8") != payload:
        raise OverheadError("the prompt mix exists and differs; refusing to overwrite")
    target.write_text(payload, encoding="utf-8", newline="\n")
    manifest = {"schema": SCHEMA, "kind": "prompt_mix", "seed": seed, "per_class": per_class,
                "source": "locked-public/development.jsonl", "source_sha256": e2e.ae.file_sha256(source),
                "mix_sha256": e2e.ae.file_sha256(target), "max_chars": MAX_MIX_CHARS,
                "ids": {c: [r["id"] for r in chosen if r["class"] == c] for c in ("benign", "sensitive")}}
    e2e.write_json(out / "prompt_mix_manifest.json", manifest)
    return manifest


def load_mix(path: Path) -> list[dict]:
    rows = e2e.read_jsonl(Path(path))
    if not rows or any(set(r) != {"id", "class", "text"} or r["class"] not in ("benign", "sensitive") for r in rows):
        raise OverheadError(f"{path} is not a prompt mix (id, class, text)")
    return rows


# ---------------------------------------------------------------- paths
def local_root() -> Path:
    return e2e.local_root()


def ensure_out_dir(out: str | Path) -> Path:
    """Prompt-bearing output is allowed only under ``<local root>/s13f/``."""
    path = Path(out)
    if not path.is_absolute():
        raise OverheadError(f"--out must be an absolute path, got {out}")
    allowed = (local_root() / "s13f").resolve()
    resolved = path.resolve()
    if resolved != allowed and allowed not in resolved.parents:
        raise OverheadError(f"--out {resolved} is outside the Git-ignored directory {allowed}")
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


# ---------------------------------------------------------------- the run
class RunState:
    """Meta file bookkeeping: written at the start, after every block and at the end."""

    def __init__(self, out: Path, meta: dict) -> None:
        self.out, self.meta = out, meta
        self.samples_path, self.blocks_path = out / "samples.jsonl", out / "blocks.jsonl"

    def sink(self, block: dict, samples: list[dict], record: dict) -> None:
        with self.samples_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write("".join(json.dumps(s, sort_keys=True) + "\n" for s in samples))
        with self.blocks_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
        self.meta["blocks_completed"] = self.meta.get("blocks_completed", 0) + 1
        self.flush()

    def flush(self) -> None:
        e2e.write_json(self.out / "run_meta.json", self.meta)

    def done_blocks(self) -> set:
        if not self.samples_path.exists():
            return set()
        return {(s["browser"], s["arm"], s["repeat"]) for s in e2e.read_jsonl(self.samples_path)}


def previous_sessions(meta_path: Path) -> list[dict]:
    if not meta_path.is_file():
        return []
    old = json.loads(meta_path.read_text(encoding="utf-8"))
    return list(old.get("previous_sessions", [])) + [{k: old.get(k) for k in (
        "started_utc", "finished_utc", "status", "lock", "seed", "commands", "pauses", "blocks_completed")}]


def execute_run(args) -> int:
    arms = parse_arms(args.arms)
    interfaces = [s.strip() for s in args.interfaces.split(",") if s.strip()]
    if not interfaces:
        raise OverheadError("at least one interface is required")
    stage = SMOKE_STAGE if args.smoke else STAGE
    out = ensure_out_dir(Path(args.out) / "smoke" if args.smoke and "smoke" not in Path(args.out).parts else args.out)
    lock = e2e.HostLock(stage)
    if args.lock_held:
        lock.verify_held()
    else:
        lock.acquire()
    acquired = utc()
    try:
        return _execute_run(args, arms, interfaces, out, stage, acquired)
    finally:
        lock.release()


def _execute_run(args, arms, interfaces, out: Path, stage: str, acquired_utc: str) -> int:
    import cross_platform_study as xp
    from cross_platform_probes import FIXTURE_HOSTS, load_shapes
    from cross_platform_receiver import Receiver, generate_certificate

    caps = apply_cpu_caps()
    prompts = load_mix(args.mix)
    if args.smoke:
        arms, interfaces, repeats = arms[-1:], interfaces[:1], 1
        prompts = prompts[:1]
        browsers_wanted = [b.strip() for b in args.browsers.split(",") if b.strip()][:1]
    else:
        repeats = args.repeats
        browsers_wanted = [b.strip() for b in args.browsers.split(",") if b.strip()]
    unknown = [b for b in browsers_wanted if b not in xp.BROWSERS]
    if unknown:
        raise OverheadError(f"unknown browsers {unknown}")
    shapes = {s["id"]: s for s in load_shapes()["shapes"]}
    missing = [i for i in interfaces if i not in shapes]
    if missing:
        raise OverheadError(f"unknown interfaces {missing}; known {sorted(shapes)}")
    page_urls = {}
    for interface in interfaces:
        e2e.require_fixture_host(shapes[interface]["url"])
        page_urls[interface] = f"https://{e2e.host_of(shapes[interface]['url'])}/"
    extension_root = Path(args.extension_root) if args.extension_root else ROOT / "extension"

    meta: dict = {"schema": SCHEMA, "kind": "run_meta", "stage": stage, "smoke": bool(args.smoke), "status": "running",
                  "seed": args.seed, "repeats": repeats, "arms": list(arms), "interfaces": interfaces,
                  "prompt_ids": [p["id"] for p in prompts], "prompt_classes": {p["id"]: p["class"] for p in prompts},
                  "commands": [" ".join(sys.argv)], "started_utc": utc(), "pauses": [], "browsers": [],
                  "arm_table": {a: {"label": ARMS[a]["label"], "layers": list(ARMS[a]["layers"]),
                                    "scope_label": ARMS[a]["scope_label"]} for a in arms},
                  "cpu_cap": caps, "container_cpuset": "set by the compose override of the stack (not by this harness)",
                  "lane": 1, "concurrency": 1, "wait_for_idle": bool(args.wait_for_idle),
                  "guard": {"cpu_max_pct": GUARD_CPU_MAX, "gpu_max_pct": GUARD_GPU_MAX, "idle_poll_s": IDLE_POLL_SECONDS,
                            "idle_stable_s": IDLE_STABLE_SECONDS, "block_window_s": BLOCK_WINDOW_SECONDS,
                            "quick_window_s": QUICK_WINDOW_SECONDS, "enforced": not args.smoke,
                            "python_active_cpu_pct": GUARD_PYTHON_ACTIVE_CPU,
                            "ignore_names": list(args.guard_ignore_name)},
                  "lock": {"stage": stage, "path": str(e2e.HostLock(stage).path.name), "pid": os.getpid(),
                           "acquired_utc": acquired_utc, "released_utc": None},
                  "clock_note": "t_submit_ms is performance.timeOrigin+now() in the page; t_receiver_ms is time.time_ns() "
                                "in the receiver; both are the host wall clock, so a constant bias cancels in arm minus A0.",
                  "cpu_pct_definition": "percent of one logical core (may exceed 100) used by the browser tree plus the "
                                        "runtime tree between the process snapshots taken just before and just after a send, "
                                        "including the 150 ms settle pause",
                  "revision": xp.git("rev-parse", "HEAD"), "branch": xp.git("rev-parse", "--abbrev-ref", "HEAD"),
                  "worktree_dirty": bool(xp.git("status", "--porcelain", "--untracked-files=no"))}
    state = RunState(out, meta)
    meta["previous_sessions"] = previous_sessions(out / "run_meta.json")
    probe = SystemProbe()
    harness_roots = lambda: {os.getpid()}  # noqa: E731
    own_ids = lambda: own_container_ids(probe, args)  # noqa: E731
    guard = HostGuard(probe, harness_roots, own_container_ids=own_ids,
                      ignore_names=tuple(n.lower() for n in args.guard_ignore_name), enforce=not args.smoke)
    deadline = parse_deadline(args.deadline, dt.datetime.now().astimezone())
    meta["deadline"] = deadline.isoformat()
    exit_code = 0
    clock = time.time

    def wait_idle() -> dict:
        return wait_for_idle(guard, clock, time.sleep, deadline.timestamp(), window_s=POLL_WINDOW_SECONDS)

    try:
        if args.wait_for_idle and not args.smoke:
            waited = wait_idle()
            meta["initial_idle_wait"] = waited
            if not waited["started"]:
                meta.update(status="not_started", reason="host never idle before the deadline: " + str(waited["last_reasons"]))
                return 3
        else:
            first = guard.check(BLOCK_WINDOW_SECONDS)
            meta["initial_guard"] = first
            if not first["passed"]:
                raise HostBusy("host guard failed at start: " + "; ".join(first["reasons"]))
        state.flush()

        needs_semantic = any("semantic" in ARMS[a]["layers"] for a in arms)
        stack_identity, expected_checksum = None, args.expected_checksum
        if needs_semantic and args.stack:
            found = own_ids()
            if len(found) != 1:
                raise OverheadError(f"expected exactly one running {STACK_SERVICE} container of compose project "
                                    f"{args.stack_project!r} (or one --own-container-id), found {len(found)}; start the stack "
                                    "with `e2e_overhead.py stack` first")
            meta["stack_containers"] = [c for c in (probe.docker_containers() or []) if c["id"].lower() in found]
            stack_identity = e2e.probe_stack(args.stack_target, e2e.release_identity(Path(args.release_root)))
            expected_checksum = expected_checksum or stack_identity["artifact_checksum"]
        elif needs_semantic and not expected_checksum:
            raise OverheadError("--no-stack needs --expected-checksum when an arm runs the semantic layer")
        meta.update(stack=stack_identity, expected_checksum=expected_checksum)

        runnable, exes = [], {}
        for key in browsers_wanted:
            spec = xp.BROWSERS[key]
            entry = {"key": key, "browser": spec["label"], "family": spec["family"], "headless": True, "attended": False,
                     "platform": "windows"}
            exe = next((p for p in spec["exe"] if Path(p).is_file()), None)
            dist = extension_root / spec["dist"]
            if exe is None:
                entry.update(status="not_run", reason="browser not installed on this host")
            else:
                version = xp.file_version(exe)
                entry.update(executable=exe, file_version=version)
                major = int(version.split(".")[0]) if version.split(".")[0].isdigit() else 0
                if spec["family"] == "firefox":
                    entry.update(status="not_run", reason=(f"Firefox {version} is older than the add-on's strict_min_version "
                                                           f"{FIREFOX_MIN_VERSION}.0" if major < FIREFOX_MIN_VERSION else
                                                           "Firefox arm settings are not implemented (the toggles are written "
                                                           "through the Chromium service worker)"))
                elif not (dist / "manifest.json").is_file():
                    entry.update(status="not_run", reason=f"extension build missing at {dist}")
                else:
                    entry["status"] = "pending"
                    runnable.append(key)
                    exes[key] = exe
            meta["browsers"].append(entry)
        meta["browsers"].append({"key": "chromium-linux-container", "browser": "headless Chromium in a Linux container",
                                 "platform": "linux", "status": "not_run",
                                 "reason": "the Stage 13b machinery launches installed Windows browsers (ctypes, taskkill, "
                                           "CREATE_NO_WINDOW, a host supervisor); a Linux container platform needs a separate "
                                           "launcher and was not built within the 30-minute allowance"})
        if not runnable:
            meta.update(status="aborted", reason="no browser could run")
            exit_code = 2
            return exit_code

        blocks = plan_blocks(args.seed, runnable, repeats, arms)
        meta.update(plan=[{k: b[k] for k in ("index", "repeat", "browser", "arm")} for b in blocks])
        state.flush()

        workdir = Path(args.workdir) if args.workdir else Path(tempfile.mkdtemp(prefix="e2e-overhead-"))
        workdir.mkdir(parents=True, exist_ok=True)
        node = shutil.which("node") or "node"
        cert, key, spki = generate_certificate(workdir / "cert", args.openssl)
        busy = [p for p in (e2e.BRIDGE_PORT, e2e.UPSTREAM_BRIDGE_PORT, e2e.DECOY_CONTROL_PORT, e2e.DETECTOR_PORT,
                            e2e.STUDY_CONTROL_PORT, args.receiver_port) if e2e._port_open(p)]
        if busy:
            raise OverheadError(f"loopback ports already in use, refusing to touch another runtime: {busy}")
        runtime_env = {"PRIVOKE_USE_LOCAL_STACK": "true", "PRIVOKE_LOCAL_MODEL_STREAMING_TARGET": args.stack_target,
                       "PRIVOKE_LLM_CHOICE": "streamed"}
        for pair in args.runtime_env:
            name, _, value = pair.partition("=")
            runtime_env[name] = value
        phases: dict = {}

        class Supervisor(xp.Supervisor):
            def start(self) -> None:
                if "dependency_warmup" not in phases:
                    phases["dependency_warmup"] = e2e.warm_runtime_dependencies(self.python, runtime_env)
                e2e.start_supervisor(self, xp, runtime_env)

            def wait_ready(self, timeout: float = e2e.SUPERVISOR_READY_SECONDS) -> bool:
                return xp.wait_for(lambda: e2e._port_open(e2e.UPSTREAM_BRIDGE_PORT) and e2e._port_open(e2e.DETECTOR_PORT), timeout)

        receiver = Receiver(cert, key, args.receiver_port)
        receiver.captures = TimedCaptures()
        supervisor = Supervisor(args.runtime_python, workdir / "supervisor.log")
        tap = e2e.BridgeTap(e2e.UPSTREAM_BRIDGE_PORT, e2e.BRIDGE_PORT, log_path=out / "bridge_tap.jsonl")
        decoy = None
        harness_roots = lambda: {os.getpid()}  # noqa: E731

        def supervisor_ready() -> None:
            if supervisor.process is None or supervisor.process.poll() is not None:
                supervisor.start()
            if not supervisor.wait_ready():
                raise e2e.HarnessError("the local runtime did not become ready within "
                                       f"{e2e.SUPERVISOR_READY_SECONDS:.0f}s; supervisor log: "
                                       f"{e2e.log_tail(workdir / 'supervisor.log')}")

        def runtime_roots() -> set[int]:
            pids = {supervisor.process.pid} if supervisor.process else set()
            return pids | {p for p in (xp.listener_pid(e2e.DETECTOR_PORT), xp.listener_pid(e2e.UPSTREAM_BRIDGE_PORT)) if p}

        guard.own_roots = harness_roots
        ctx = {"xp": xp, "node": node, "workdir": workdir, "spki": spki, "extension_root": extension_root,
               "exe": exes, "fixture_hosts": FIXTURE_HOSTS, "shapes": interfaces, "page_urls": {**page_urls},
               "tap": tap, "receiver": receiver, "probe": probe, "runtime_roots": runtime_roots,
               "supervisor_ready": supervisor_ready, "expected_checksum": expected_checksum}
        env = RealEnv(ctx)

        def execute(block, pre, attempt):
            return execute_block(block, env, guard, prompts, interfaces, args.seed, expected_checksum,
                                 args.max_consecutive_errors)

        try:
            receiver.start()
            tap.start()
            decoy = xp.HeldPort(e2e.DECOY_CONTROL_PORT)
            status = run_blocks(blocks, execute, guard, wait_idle, state.sink, meta, clock,
                                bool(args.wait_for_idle and not args.smoke), deadline.timestamp(), state.done_blocks())
            meta["status"] = "completed" if status == "completed" else "stopped_at_deadline"
            for entry in meta["browsers"]:
                if entry.get("status") == "pending":
                    entry["status"] = "run"
        except (e2e.RunAborted, e2e.HarnessError, e2e.ae.LayerAssertionError) as exc:
            meta.update(status="aborted", reason=f"{type(exc).__name__}: {exc}")
            exit_code = 2
        finally:
            env.close()
            supervisor.stop()
            if decoy:
                decoy.close()
            tap.stop()
            receiver.stop()
            leftover = [p for p in (e2e.BRIDGE_PORT, e2e.UPSTREAM_BRIDGE_PORT, e2e.DECOY_CONTROL_PORT, e2e.DETECTOR_PORT,
                                    e2e.STUDY_CONTROL_PORT, args.receiver_port) if e2e._port_open(p)]
            meta["leftover_ports_after_cleanup"] = leftover
            meta["host_guard_outside"] = {"foreign_host_requests": list(receiver.foreign_hosts),
                                          "unattributed_receiver_posts": len(receiver.unattributed())}
            meta["processes_started"] = ["runtime supervisor (real bridge and detector)", "bridge tap", "synthetic receiver",
                                        "decoy control port", "e2e overhead driver and browser (one block at a time)"]
            meta["host"] = {"platform": platform.platform(), "machine": platform.machine(),
                            "cpu_count": os.cpu_count(), "node": subprocess.run([node, "--version"], capture_output=True,
                                                                               text=True).stdout.strip(),
                            "python_driver": platform.python_version(),
                            "gpu": "present" if probe.gpu_util() is not None else "nvidia-smi absent or failed"}
            meta["extension_build"] = {"dist": xp.tree_hash(extension_root / "dist") if (extension_root / "dist").is_dir() else None}
            meta["dependency_warmup"] = phases.get("dependency_warmup")
            if meta["status"] == "aborted" and (workdir / "supervisor.log").is_file():
                shutil.copy2(workdir / "supervisor.log", out / "supervisor.log")
            if not args.keep_workdir:
                shutil.rmtree(workdir, ignore_errors=True)
        return exit_code
    except HostBusy as exc:
        meta.update(status="not_started", reason=str(exc))
        return 2
    except (e2e.HarnessError, OverheadError) as exc:
        meta.update(status="aborted", reason=f"{type(exc).__name__}: {exc}")
        return 2
    finally:
        meta["finished_utc"] = utc()
        meta["lock"]["released_utc"] = meta["finished_utc"]
        state.flush()


def cmd_build_mix(args) -> int:
    manifest = build_mix(Path(args.out), args.per_class, Path(args.source) if args.source else None)
    print(json.dumps({k: manifest[k] for k in ("mix_sha256", "per_class", "source_sha256")}))
    return 0


def own_container_ids(probe, args) -> set[str]:
    """The exact ids of this run's stack container: explicit ``--own-container-id`` values, else the running
    container of ``--stack-project``'s model-streaming service (matched by compose labels, never by name)."""
    explicit = {i.lower() for i in (args.own_container_id or [])}
    if explicit:
        return explicit
    if not args.stack:
        return set()
    return {i.lower() for i in probe.compose_container_ids(args.stack_project, STACK_SERVICE)}


def stack_commands(out: Path, release_root: Path, project: str = STACK_PROJECT) -> dict:
    """Write the two compose overrides under ``out`` and return the start and stop commands (13b's shape)."""
    out = ensure_out_dir(out)
    release, name = out / "compose.release.yml", out / "compose.name.yml"
    release.write_text(e2e.stack_compose_override(release_root), encoding="utf-8", newline="\n")
    name.write_text(f"services:\n  {STACK_SERVICE}:\n    container_name: {STACK_CONTAINER_NAME}\n    cpuset: \"0-11\"\n",
                    encoding="utf-8", newline="\n")
    prefix = (f'docker compose -p {project} -f docker-compose.prod.yml -f evaluation/compose.localhost.yml '
              f'-f "{release.as_posix()}" -f "{name.as_posix()}"')
    return {"project": project, "container_name": STACK_CONTAINER_NAME,
            "up": f"{prefix} up -d --build --wait --wait-timeout 240 {STACK_SERVICE}",
            "stop": f"{prefix} stop {STACK_SERVICE}"}


def cmd_stack(args) -> int:
    print(json.dumps(stack_commands(Path(args.out), Path(args.release_root), args.stack_project), indent=1))
    return 0


def cmd_guard(args) -> int:
    probe = SystemProbe()
    guard = HostGuard(probe, own_container_ids=lambda: own_container_ids(probe, args), ignore_names=tuple(n.lower() for n in args.guard_ignore_name))
    result = guard.check(args.window)
    print(json.dumps(result, indent=1))
    return 0 if result["passed"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build-mix", help="write the frozen benign/sensitive prompt mix under s13f/")
    b.add_argument("--out", required=True)
    b.add_argument("--per-class", type=int, default=DEFAULT_PER_CLASS)
    b.add_argument("--source", default=None, help="development.jsonl; default the main checkout's locked-public one")
    b.set_defaults(fn=cmd_build_mix)
    g = sub.add_parser("guard", help="print one host-guard reading (exit 1 when it fails)")
    g.add_argument("--window", type=float, default=BLOCK_WINDOW_SECONDS)
    g.add_argument("--guard-ignore-name", action="append", default=[], metavar="EXE")
    g.add_argument("--stack-project", default=STACK_PROJECT)
    g.add_argument("--own-container-id", action="append", default=[])
    g.add_argument("--stack", action=argparse.BooleanOptionalAction, default=True)
    g.set_defaults(fn=cmd_guard)
    st = sub.add_parser("stack", help="write the compose overrides under --out and print the stack start and stop commands")
    st.add_argument("--out", required=True)
    st.add_argument("--release-root", default=str(e2e.DEFAULT_RELEASE_ROOT))
    st.add_argument("--stack-project", default=STACK_PROJECT)
    st.set_defaults(fn=cmd_stack)
    r = sub.add_parser("run")
    r.add_argument("--mix", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--runtime-python", required=True)
    r.add_argument("--browsers", default="chrome,edge,firefox")
    r.add_argument("--arms", default=",".join(ARM_ORDER))
    r.add_argument("--interfaces", default=",".join(DEFAULT_INTERFACES))
    r.add_argument("--repeats", type=int, default=DEFAULT_REPEATS)
    r.add_argument("--seed", type=int, default=DEFAULT_SEED, help="seed of the randomised arm and prompt order (recorded)")
    r.add_argument("--wait-for-idle", action="store_true",
                   help="poll the host guard every 60 s; start after 10 consecutive idle minutes; pause and resume on a mid-run failure")
    r.add_argument("--deadline", default=None, help="ISO time to give up waiting (default 09:00 next morning, local)")
    r.add_argument("--smoke", action="store_true",
                   help="1 arm (last of --arms) x 1 prompt x 1 browser x 1 interface x 1 repeat; guard readings recorded, not enforced; output under smoke/")
    r.add_argument("--guard-ignore-name", action="append", default=[], metavar="EXE",
                   help="process image name (e.g. python.exe) that the foreign-workload check must ignore; recorded")
    r.add_argument("--extension-root", default=None, help="folder holding dist/ and dist-firefox/ (default this checkout's extension/)")
    r.add_argument("--runtime-env", action="append", default=[], metavar="KEY=VALUE")
    r.add_argument("--receiver-port", type=int, default=443)
    r.add_argument("--openssl", default="openssl")
    r.add_argument("--workdir", default=None)
    r.add_argument("--keep-workdir", action="store_true")
    r.add_argument("--lock-held", action="store_true", help="the caller took the host lock with e2e_evasion.py lock acquire --stage 13f-1")
    r.add_argument("--stack", action=argparse.BooleanOptionalAction, default=True)
    r.add_argument("--stack-target", default=e2e.STACK_TARGET)
    r.add_argument("--stack-project", default=STACK_PROJECT,
                   help="compose project of the stack this run started; its container is found by label and recorded by id")
    r.add_argument("--own-container-id", action="append", default=[],
                   help="full id of the stack container (overrides the label lookup); any other running container is foreign")
    r.add_argument("--release-root", default=str(e2e.DEFAULT_RELEASE_ROOT))
    r.add_argument("--expected-checksum", default=None)
    r.add_argument("--max-consecutive-errors", type=int, default=10)
    r.set_defaults(fn=execute_run)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (e2e.HarnessError, e2e.RunAborted, e2e.ae.LayerAssertionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
