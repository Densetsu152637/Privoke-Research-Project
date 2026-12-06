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

Exit codes of ``run``: 0 completed, 2 error or host busy without --wait-for-idle, 3 never idle before the
deadline (not started), 4 stopped at the deadline while paused (partial samples, status stopped_at_deadline),
130 interrupted. A run in the same --out resumes finished blocks only when seed, prompt mix, interface set,
arms and repeats match; otherwise it refuses.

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
import queue
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import time as _real_time  # the real clock info, even when ``time`` is patched in tests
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
GPU_TICK_SECONDS = 5.0
GPU_SETTLE_SECONDS = 1.5  # after the previous send has settled, so the semantic model is idle when the GPU is read
CALIBRATION_PROBES = 7
MAX_CLOCK_DRIFT_MS = 2.0
MAX_EXCLUDED_FRACTION = 0.02
BLOCK_WINDOW_SECONDS = 10.0
QUICK_WINDOW_SECONDS = 3.0
MAX_BLOCK_ATTEMPTS = 20
MAX_DRIFT_TRIPS = 3  # consecutive clock-drift trips of one block before the run aborts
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
    "A0": {"label": "no extension", "layer_selection": "no extension", "extension": False, "request": False, "layers": (), "toggles": None,
           "scope_label": SCOPE_PRODUCT},
    "A1": {"label": "every layer toggle off", "layer_selection": "none (every toggle off, no request)", "extension": True, "request": False, "layers": (),
           "toggles": {"regex": False, "ner": False, "llm": False}, "scope_label": SCOPE_PRODUCT},
    "A2": {"label": "regex and NER", "layer_selection": "regex+ner", "extension": True, "request": True, "layers": ("regex", "ner"),
           "toggles": {"regex": True, "ner": True, "llm": False}, "scope_label": SCOPE_PRODUCT},
    "A3": {"label": "semantic only", "layer_selection": "semantic layer only", "extension": True, "request": True, "layers": ("semantic",),
           "toggles": {"regex": False, "ner": False, "llm": True}, "scope_label": SCOPE_PRODUCT},
    "A4": {"label": "full pipeline", "layer_selection": "regex+ner+semantic", "extension": True, "request": True, "layers": ("regex", "ner", "semantic"),
           "toggles": {"regex": True, "ner": True, "llm": True}, "scope_label": SCOPE_PRODUCT},
}
ARM_ORDER = tuple(ARMS)
LAYER_TO_TOGGLE = {"regex": "regex", "ner": "ner", "semantic": "llm"}
SAMPLE_FIELDS = ("arm", "browser", "platform", "interface", "repeat", "attended", "prompt_id", "prompt_class",
                 "t_submit_ms", "t_receiver_ms", "t_decision_ms", "latency_ms", "latency_kind", "decision",
                 "layers_executed", "request_sent", "cpu_pct", "rss_mb", "cpu_pct_browser", "rss_mb_browser",
                 "cpu_pct_runtime", "rss_mb_runtime",
                 "host_load_before", "error", "block", "scope_label", "layer_selection")
NOT_ESTABLISHED = (
    "Latency of a real provider page, a real provider network path or a real provider response.",
    "Timing of human typing, composition or reading of the warning; the clock starts at the page's fetch call.",
    "A common clock offset between the browser clock and the receiver clock; the constant part cancels in the "
    "difference to arm A0, which is reported beside the raw values.",
    "Cost on machines other than the recorded host, or on a loaded host: every sample was taken idle.",
    "CPU and memory of the harness's own tap and receiver threads; they are in the harness process, not in the "
    "browser or runtime trees that are summed.",
    "The extra loopback hop through the recording tap in A2-A4 (extension to tap to bridge): the tap forwards first "
    "and records off the response path, but the hop itself is in the timed path of every request-sending arm.",
    "External load inside a sub-block is the sum over readable foreign processes; protected system processes are not "
    "attributed (they are listed in the interval record and are neither counted nor a failure).",
    "GPU load that is present only while a send is in flight: GPU is sampled between sends (every 5 s, 0.5 s after the "
    "previous send settled), because the semantic model uses the same GPU during a send.",
    "Residual blind spots of the external-load guard: interval-mean averaging of short bursts; processes that start and "
    "exit inside an interval; unreadable or anti-cheat-protected processes; user work inside vmmem.",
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
    """One process of a snapshot. ``created`` is the creation time (100-ns FILETIME, 0 when unknown) and
    ``readable`` says whether its times could be read (a protected process cannot be)."""

    __slots__ = ("pid", "ppid", "name", "cpu_s", "rss", "created", "readable")

    def __init__(self, pid: int, ppid: int, name: str, cpu_s: float, rss: int, created: int = 0, readable: bool = True) -> None:
        self.pid, self.ppid, self.name, self.cpu_s, self.rss = pid, ppid, name, cpu_s, rss
        self.created, self.readable = created, readable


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
            pid, cpu_s, rss, created, readable = int(entry.th32ProcessID), 0.0, 0, 0, False
            handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
            if handle:
                created_ft, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
                if k32.GetProcessTimes(handle, ctypes.byref(created_ft), ctypes.byref(exited), ctypes.byref(kernel),
                                       ctypes.byref(user)):
                    readable = True
                    created = (created_ft.dwHighDateTime << 32) | created_ft.dwLowDateTime
                    cpu_s = (((kernel.dwHighDateTime << 32) | kernel.dwLowDateTime)
                             + ((user.dwHighDateTime << 32) | user.dwLowDateTime)) / 1e7
                counters = Counters()
                counters.cb = ctypes.sizeof(Counters)
                if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                    rss = int(counters.WorkingSetSize)
                k32.CloseHandle(handle)
            found.append(ProcInfo(pid, int(entry.th32ParentProcessID), entry.szExeFile, cpu_s, rss, created, readable))
            more = k32.Process32NextW(snapshot, ctypes.byref(entry))
        k32.CloseHandle(snapshot)
        return found

    def terminate(self, pid: int, created: int) -> bool:
        """Terminate ``pid`` only if it is still the process of the snapshot (same creation time), via the handle
        that was verified, never by bare PID. Returns whether it was terminated."""
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        handle = k32.OpenProcess(0x1000 | 0x0001, False, pid)  # QUERY_LIMITED_INFORMATION | TERMINATE
        if not handle:
            return False
        try:
            created_ft, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
            if not k32.GetProcessTimes(handle, ctypes.byref(created_ft), ctypes.byref(exited), ctypes.byref(kernel),
                                       ctypes.byref(user)):
                return False
            if ((created_ft.dwHighDateTime << 32) | created_ft.dwLowDateTime) != created:
                return False
            return bool(k32.TerminateProcess(handle, 1))
        finally:
            k32.CloseHandle(handle)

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
    """``roots`` and every process whose ancestry reaches one of them.

    A child counts only if it was created at or after its parent: Windows reuses PIDs, so an orphan
    whose parent died and whose parent's PID now belongs to another process is not a descendant.
    """
    by_pid = {p.pid: p for p in table}
    children: dict[int, list[int]] = {}
    for proc in table:
        children.setdefault(proc.ppid, []).append(proc.pid)
    found, stack = set(roots), list(roots)
    while stack:
        parent = stack.pop()
        for child in children.get(parent, ()):
            c, p = by_pid[child], by_pid.get(parent)
            if p is not None and c.created and p.created and c.created < p.created:
                continue  # older than its supposed parent: the parent's PID was reused
            if child not in found:
                found.add(child)
                stack.append(child)
    return found


# ---------------------------------------------------------------- host guard
def _base_name(name: str) -> str:
    lowered = name.lower()
    return lowered[:-4] if lowered.endswith(".exe") else lowered


GAME_NAMES = ("steam", "steamwebhelper", "epicgameslauncher", "battle.net", "origin", "eadesktop", "riotclientservices",
              "galaxyclient", "upc", "gog galaxy")  # diagnostic only: a readable foreign process with one of these names is reported
INFRA_NAMES = ("vmmem", "vmmemwsl", "vmwp", "wslservice", "wslhost", "docker desktop", "dockerd", "com.docker.backend",
               "com.docker.build", "com.docker.dev-envs", "docker-sandbox")


class HostGuard:
    """Measures the host over a whole interval and judges it against the guard thresholds.

    Three calls cover an interval without gaps: ``begin()`` fixes the baseline (system CPU times,
    process CPU times), ``tick()`` adds a point sample (CPU between ticks, GPU, foreign tools seen)
    and ``collect()`` judges everything since ``begin()``. System CPU is the exact mean over the
    interval (``GetSystemTimes`` deltas), and foreign Python is judged on its per-process CPU-time
    delta over the whole interval, so no second of a 600 s idle wait or of a sub-block goes
    unmeasured. ``check(window)`` is begin, one tick per second, collect.

    ``collect(subtract_own=True)`` (used inside sub-blocks, where the harness's own browser,
    runtime and the Docker VM are legitimately busy) removes the CPU time of the harness's process
    tree and of the Docker infrastructure processes from the system CPU before judging it; it
    reports both numbers. ``gpu_enforced=False`` records GPU as a diagnostic: the semantic model
    runs on the same GPU during A3 and A4, and that use cannot be told from a game's, so GPU is
    enforced between blocks and in the quiet probes around sub-blocks (when the harness is idle)
    and only recorded inside the sub-blocks of the semantic arms.
    """

    def __init__(self, probe, own_roots=lambda: {os.getpid()}, sleep=None, clock=None,
                 own_container_ids=lambda: set(), ignore_names: tuple[str, ...] = (), enforce: bool = True,
                 tick_s: float = GPU_TICK_SECONDS, game_names: tuple[str, ...] = ()) -> None:
        self.probe, self.own_roots = probe, own_roots
        self.sleep = sleep or (lambda seconds: time.sleep(seconds))  # looked up at call time (patchable)
        self.clock = clock or (lambda: time.time())
        self.own_container_ids, self.ignore_names, self.enforce, self.tick_s = own_container_ids, ignore_names, enforce, tick_s
        self.game_names = tuple(n.lower() for n in (game_names or GAME_NAMES))
        self.begin()

    def begin(self) -> None:
        self._cpu0 = self._cpu_last = self.probe.cpu_times()
        self._procs0 = self._table = self.probe.processes()
        self._t0 = self._last_tick = self.clock()
        self._cpu_ticks: list[float] = []
        self._gpu: list[float] = []
        self._seen: dict[int, str] = {}

    def due(self) -> bool:
        return self.clock() - self._last_tick >= self.tick_s

    def tick(self) -> float | None:
        """One point sample; returns the GPU reading (None when there is no GPU or ``nvidia-smi`` failed)."""
        now = self.probe.cpu_times()
        d_idle, d_total = now[0] - self._cpu_last[0], now[1] - self._cpu_last[1]
        self._cpu_ticks.append(100.0 * (1.0 - d_idle / d_total) if d_total > 0 else 0.0)
        self._cpu_last = now
        reading = self.probe.gpu_util()
        if reading is not None:
            self._gpu.append(float(reading))
        self._table = self.probe.processes()
        own = descendants(self._table, set(self.own_roots()))
        for proc in self._table:
            base = _base_name(proc.name)
            if proc.pid not in own and base not in self.ignore_names and (base in RUST_NAMES or base in DOCKER_CLIENT_NAMES):
                self._seen[proc.pid] = proc.name
        self._last_tick = self.clock()
        return None if reading is None else float(reading)

    def collect(self, *, gpu_enforced: bool = True, subtract_own: bool = False) -> dict:
        self.tick()
        elapsed = max(self._last_tick - self._t0, 1e-6)
        d_idle, d_total = self._cpu_last[0] - self._cpu0[0], self._cpu_last[1] - self._cpu0[1]
        system = 100.0 * (1.0 - d_idle / d_total) if d_total > 0 else 0.0
        own = descendants(self._table, set(self.own_roots()))
        before = {p.pid: p.cpu_s for p in self._procs0}
        delta = lambda p: max(0.0, p.cpu_s - before.get(p.pid, 0.0))  # noqa: E731
        harness_s = sum(delta(p) for p in self._table if p.pid in own)
        infra = [{"pid": p.pid, "name": p.name, "cpu_s": round(delta(p), 3), "readable": bool(p.readable)}
                 for p in self._table if p.pid not in own and _base_name(p.name) in INFRA_NAMES]
        infra_s = sum(i["cpu_s"] for i in infra)
        infra_unreadable = sorted({i["name"] for i in infra if not i["readable"]})
        busy_s = (d_total - d_idle) / 1e7
        total_s = d_total / 1e7  # interval length times logical CPUs
        subtraction = 100.0 * max(0.0, busy_s - harness_s - infra_s) / total_s if d_total > 0 else 0.0  # diagnostic only
        # External load inside a sub-block is the CPU-time delta of every readable process that is neither ours nor
        # Docker/WSL infrastructure, over interval x logical CPUs. A user's game or any other user workload is readable
        # without elevation. Protected processes cannot be read and can only be system or VM infrastructure: they are
        # listed, neither counted nor a failure.
        foreign_s = sum(delta(p) for p in self._table
                        if p.readable and p.pid not in own and _base_name(p.name) not in INFRA_NAMES)
        external = 100.0 * foreign_s / total_s if d_total > 0 else 0.0
        unreadable = sorted({p.name for p in self._table if not p.readable and p.pid not in own})
        games = sorted({p.name for p in self._table if p.readable and p.pid not in own and _base_name(p.name) in self.game_names})
        estimate = "foreign_sum" if subtract_own else "system"
        foreign = [{"pid": pid, "name": name, "cpu_pct": 0.0} for pid, name in sorted(self._seen.items())]
        for proc in self._table:
            base = _base_name(proc.name)
            if proc.pid in own or base in self.ignore_names or base not in PYTHON_NAMES:
                continue
            active = max(0.0, proc.cpu_s - before.get(proc.pid, 0.0)) / elapsed * 100.0
            if active > GUARD_PYTHON_ACTIVE_CPU:
                foreign.append({"pid": proc.pid, "name": proc.name, "cpu_pct": round(active, 1)})
        containers = self.probe.docker_containers()
        own_ids = {i.lower() for i in self.own_container_ids()}
        # Only the exact ids this run started or attached to are ours; a same-named container of another project is foreign.
        other = [] if containers is None else [f"{c['name']}({c['id'][:12]})" for c in containers if c["id"].lower() not in own_ids]
        judged_cpu = external if subtract_own else system
        mean_gpu = statistics.fmean(self._gpu) if self._gpu else None
        reasons = []
        if judged_cpu > GUARD_CPU_MAX:
            label = "external cpu (sum over readable foreign processes)" if subtract_own else "system cpu"
            reasons.append(f"{label} {judged_cpu:.1f}% > {GUARD_CPU_MAX:.0f}%")
        if gpu_enforced and mean_gpu is not None and mean_gpu > GUARD_GPU_MAX:
            reasons.append(f"gpu {mean_gpu:.1f}% > {GUARD_GPU_MAX:.0f}%")
        if foreign:
            reasons.append("foreign workload: " + ", ".join(f"{f['name']}({f['pid']})" for f in foreign[:5]))
        if other:
            reasons.append("foreign docker containers (any running container whose id is not this run's recorded stack, "
                           "including same-named ones from other projects): " + ", ".join(other[:5]))
        passed = not reasons
        result = {"passed": passed or not self.enforce, "would_pass": passed, "enforced": self.enforce,
                  "cpu_pct": round(system, 2), "cpu_external_pct": round(external, 2), "cpu_subtraction_pct": round(subtraction, 2),
                  "cpu_judged": "external" if subtract_own else "system", "foreign_cpu_s": round(foreign_s, 3),
                  "cpu_pct_max": round(max(self._cpu_ticks), 2),
                  "harness_cpu_s": round(harness_s, 3), "infra_cpu_s": round(infra_s, 3), "infra": infra,
                  "infra_unreadable": infra_unreadable, "unreadable": unreadable, "game_processes": games,
                  "external_cpu_estimate": estimate,
                  "gpu_pct": None if mean_gpu is None else round(mean_gpu, 2),
                  "gpu_pct_max": round(max(self._gpu), 2) if self._gpu else None, "gpu_checked": bool(self._gpu),
                  "gpu_enforced": gpu_enforced, "foreign_workloads": foreign, "other_containers": other,
                  "docker_checked": containers is not None, "window_s": round(elapsed, 2), "samples": len(self._cpu_ticks),
                  "reasons": reasons, "at_utc": utc(self._t0)}
        self.begin()  # the next interval starts where this one ended
        return result

    def check(self, window_s: float, interval_s: float = 1.0, **options) -> dict:
        """A quiet window: begin, one tick per ``interval_s``, collect."""
        self.begin()
        for _ in range(max(1, int(round(window_s / interval_s)))):
            self.sleep(interval_s)
            self.tick()
        return self.collect(**options)

    @staticmethod
    def load_record(result: dict, probe_kind: str) -> dict:
        """The compact ``host_load_before`` stored in each sample."""
        return {"cpu_pct": result["cpu_pct"], "gpu_pct": result["gpu_pct"], "gpu_checked": result["gpu_checked"],
                "docker_checked": result["docker_checked"],
                "foreign_workloads": len(result["foreign_workloads"]) + len(result["other_containers"]),
                "window_s": result["window_s"], "at_utc": result["at_utc"], "enforced": result["enforced"],
                "probe": probe_kind}


def wait_for_idle(guard: HostGuard, now, sleep, deadline_ts: float, poll_s: float = IDLE_POLL_SECONDS,
                  stable_s: float = IDLE_STABLE_SECONDS, tick_s: float = GPU_TICK_SECONDS) -> dict:
    """Judge consecutive ``poll_s`` intervals, each measured end to end, until ``stable_s`` seconds have passed.

    Each interval is one ``begin`` ... ``collect`` with ticks every ``tick_s`` seconds, so every second of the
    wait is covered (CPU by ``GetSystemTimes`` deltas, foreign workloads by process CPU-time deltas). A failed
    interval resets the streak. ``now`` and ``sleep`` are injected (a fake clock in tests).
    """
    began, streak, polls, failed, last = now(), 0.0, 0, 0, None
    while True:
        if now() >= deadline_ts:
            return {"started": False, "reason": "host never idle before the deadline", "polls": polls,
                    "failed_polls": failed, "waited_s": round(now() - began, 1), "last_reasons": last}
        guard.begin()
        start = now()
        while now() - start < poll_s and now() < deadline_ts:
            sleep(min(tick_s, poll_s - (now() - start)))
            guard.tick()
        if now() - start < poll_s - 1e-6:
            continue  # the deadline cut the interval short; the next pass reports it
        result = guard.collect()
        polls += 1
        if result["passed"]:
            streak += poll_s
            if streak >= stable_s - 1e-6:
                return {"started": True, "polls": polls, "failed_polls": failed, "waited_s": round(now() - began, 1),
                        "idle_for_s": round(streak, 1), "last_reasons": last}
        else:
            streak, failed, last = 0.0, failed + 1, result["reasons"]


# ---------------------------------------------------------------- receiver timestamps
class _Stamped(list):
    """A list whose appends are stamped with the host wall clock (epoch ms)."""

    def __init__(self, clock_ns=None) -> None:
        super().__init__()
        self.clock_ns, self.times = clock_ns or time.time_ns, []

    def append(self, item) -> None:
        self.times.append(self.clock_ns() / 1e6)
        super().append(item)

    def clear(self) -> None:
        super().clear()
        self.times.clear()


class TimedCaptures(_Stamped):
    """The receiver's capture list: each POST is stamped on arrival (after its body was read)."""


class TimedGets(_Stamped):
    """The receiver's GET log, stamped the same way; the clock calibration reads its timestamps."""


def arrivals_for(receiver, send_id: str) -> list[float]:
    with receiver.lock:
        return [ms for capture, ms in zip(receiver.captures, receiver.captures.times) if capture.probe == send_id]


def clock_offset(probes: list[dict], gets: list[str], stamps: list[float]) -> dict:
    """Offset (receiver clock minus page clock) from the probe with the smallest round trip.

    ``probes`` are the page's ``{id, t0, t1}`` (epoch ms before the GET and after its response);
    ``gets``/``stamps`` are the receiver's logged GET paths and arrival times.
    """
    best = None
    for probe in probes:
        arrival = next((ms for path, ms in zip(gets, stamps) if f"c={probe['id']}" in path), None)
        if arrival is None:
            continue
        rtt = probe["t1"] - probe["t0"]
        if best is None or rtt < best["rtt_ms"]:
            best = {"offset_ms": round(arrival - (probe["t0"] + probe["t1"]) / 2.0, 3), "rtt_ms": round(rtt, 3)}
    if best is None:
        raise e2e.HarnessError("clock calibration: the receiver logged none of the page's probes")
    return best


class DeferredTap(e2e.BridgeTap):
    """``BridgeTap`` that forwards and answers first and decodes and records afterwards, off the response path.

    The base tap decodes the request and response (protobuf parsing, hashing, a file write) before it
    sends the reply to the extension, which would be inside the timed path of every A2-A4 sample. Here
    the handler only enqueues the raw exchange; a worker thread records it. ``begin``/``end``/``mark``/
    ``since`` first wait for the queue to drain, so attribution is unchanged. ``upstream_ms`` (the bridge
    round trip) is recorded per entry as before.
    """

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.queue: queue.Queue = queue.Queue()
        self.worker = threading.Thread(target=self._work, name="e2e-tap-recorder", daemon=True)
        # A client that closes its connection while the tap writes the reply is counted (with the host clock and the
        # client port) instead of printing a traceback, so each block can report how many it saw.
        self.aborts: list[dict] = []
        original = self.server.handle_error

        def handle_error(request, client_address) -> None:
            exc = sys.exc_info()[1]
            if isinstance(exc, (ConnectionAbortedError, ConnectionResetError, BrokenPipeError)):
                self.aborts.append({"t_ms": time.time_ns() / 1e6, "port": client_address[1], "type": type(exc).__name__})
                return
            original(request, client_address)
        self.server.handle_error = handle_error

    def _record(self, path, request_body, status, response_body, upstream_ms=None) -> None:  # runs in the handler
        self.queue.put((path, request_body, status, response_body, upstream_ms))

    def _work(self) -> None:
        while True:
            item = self.queue.get()
            try:
                if item is None:
                    return
                e2e.BridgeTap._record(self, *item)
            finally:
                self.queue.task_done()

    def drain(self) -> None:
        self.queue.join()

    def start(self) -> None:
        self.worker.start()
        super().start()

    def stop(self) -> None:
        super().stop()
        self.queue.put(None)
        self.worker.join(timeout=5.0)

    def end(self, send_id: str) -> list[dict]:
        self.drain()
        return super().end(send_id)

    def mark(self) -> int:
        self.drain()
        return super().mark()

    def since(self, mark: int) -> list[dict]:
        self.drain()
        return super().since(mark)


# ---------------------------------------------------------------- samples
def _percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    pos = (len(ordered) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def xp_of(url: str | None) -> str | None:
    """The ``xp`` query value (the send id) of a request url."""
    from urllib.parse import parse_qs, urlsplit
    values = parse_qs(urlsplit(url or "").query).get("xp")
    return values[0] if values else None


def make_sample(block: dict, interface: str, prompt: dict, measurement: dict, host_load: dict,
                expected_checksum: str | None = None, platform_name: str = "windows") -> dict:
    """One sample row. Raises ``LayerMismatchError`` when the arm's layer assertion fails."""
    arm = block["arm"]
    config = check_arm_config(arm)
    expected = tuple(config["layers"])
    reply = measurement.get("reply") or {}
    outcome = reply.get("outcome") or {}
    send_id = measurement.get("send_id")
    if send_id is not None and reply.get("url") and xp_of(reply["url"]) != send_id:
        raise e2e.RunAborted(f"the page sent request {xp_of(reply['url'])!r}, not {send_id!r}: attribution is unsafe")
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
            if response is not None:
                if not response["layers"]:
                    raise e2e.LayerMismatchError(f"arm {arm}: the response executed no layers "
                                                 f"(error {response.get('error')!r}); expected {list(expected)}")
                executed = e2e.assert_executed_layers(response["layers"], expected, expected_checksum,
                                                      response.get("metadata"))
        if tap and tap[-1].get("response") is None:
            errors.append(tap[-1].get("error") or "no_bridge_response")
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
        "cpu_pct_browser": measurement.get("cpu_pct_browser"), "rss_mb_browser": measurement.get("rss_mb_browser"),
        "cpu_pct_runtime": measurement.get("cpu_pct_runtime"), "rss_mb_runtime": measurement.get("rss_mb_runtime"),
        "host_load_before": host_load, "error": ";".join(errors) if errors else None, "block": block["index"],
        "scope_label": config["scope_label"], "layer_selection": config["layer_selection"],
    }


def _probe_summary(result: dict, interface: str, phase: str) -> dict:
    return {"interface": interface, "phase": phase, **{k: result.get(k) for k in (
        "passed", "enforced", "cpu_pct", "cpu_external_pct", "cpu_subtraction_pct", "foreign_cpu_s", "harness_cpu_s",
        "infra_cpu_s", "infra", "infra_unreadable", "unreadable", "game_processes", "external_cpu_estimate", "gpu_pct", "gpu_enforced", "reasons", "at_utc", "window_s")}}


def format_interval_table(record: dict) -> str:
    """A compact per-interval table for the smoke run (diagnostic: nothing here is enforced in smoke)."""
    lines = [f"block {record['block']} {record['browser']} {record['arm']} (interval probes)",
             "  interface            system%  foreign%  foreign_s  subtr%  harness_s  infra_s  estimate     games / unreadable (not counted)"]
    for probe in record["probes"]:
        if probe["phase"] != "interval":
            continue
        games = ",".join(probe.get("game_processes") or []) or "none"
        unreadable = ",".join(probe.get("unreadable") or []) or "none"
        lines.append(f"  {probe['interface']:<20} {probe['cpu_pct']!s:>7}  {probe['cpu_external_pct']!s:>8}  "
                     f"{probe.get('foreign_cpu_s')!s:>9}  {probe.get('cpu_subtraction_pct')!s:>6}  {probe.get('harness_cpu_s')!s:>9}  "
                     f"{probe.get('infra_cpu_s')!s:>7}  {probe.get('external_cpu_estimate')!s:<11}  games: {games}; unreadable: {unreadable}")
    return chr(10).join(lines)


def execute_block(block: dict, env, guard: HostGuard, prompts: list[dict], interfaces: list[str], seed: int,
                  expected_checksum: str | None, max_consecutive_errors: int = 10,
                  quick_window_s: float = QUICK_WINDOW_SECONDS) -> tuple[list[dict], dict]:
    """Run one arm-repeat block through ``env``.

    Per interface sub-block: a quiet pre probe, a clock calibration, the sends with the guard ticking every
    ``tick_s`` seconds between sends, a second calibration, the judgement of the whole sub-block interval and
    a quiet post probe. Any failed judgement raises ``GuardTripped`` (the caller discards the block).
    ``RunAborted`` is raised on a layer mismatch or too many consecutive error rows. The browser is closed
    whatever happens.
    """
    by_id = {p["id"]: p for p in prompts}
    semantic_arm = "semantic" in ARMS[block["arm"]]["layers"]
    samples: list[dict] = []
    record = {"block": block["index"], "browser": block["browser"], "arm": block["arm"], "repeat": block["repeat"],
              "started_utc": utc(), "probes": [], "interfaces": list(interfaces), "calibrations": []}
    consecutive = 0
    try:
        record["launch"] = env.launch(block)
        record["warmup"] = env.warmup(block)
        for interface in interfaces:
            pre = guard.check(quick_window_s)
            record["probes"].append(_probe_summary(pre, interface, "pre"))
            if not pre["passed"]:
                raise GuardTripped("pre_subblock", pre, len(samples))
            load = HostGuard.load_record(pre, "pre-subblock")
            env.open_page(interface)
            before = env.calibrate(interface)
            guard.begin()
            gpu_ticks: list[float] = []
            for prompt_id in prompt_order(seed, block["browser"], block["arm"], block["repeat"], interface, list(by_id)):
                if guard.due():
                    guard.sleep(GPU_SETTLE_SECONDS)  # the previous send already settled; give the model 0.5 s more
                    reading = guard.tick()
                    if reading is not None:
                        gpu_ticks.append(reading)
                        if reading > GUARD_GPU_MAX and getattr(guard, "enforce", True):
                            raise GuardTripped("during_subblock", {"reasons": [f"gpu between sends: {reading:.1f}% > "
                                                                             f"{GUARD_GPU_MAX:.0f}%"]}, len(samples))
                try:
                    send_id = f"o{len(samples):07d}"
                    measurement = env.send(block, interface, by_id[prompt_id], send_id)
                    measurement.setdefault("send_id", send_id)
                    sample = make_sample(block, interface, by_id[prompt_id], measurement, load, expected_checksum)
                except e2e.ae.LayerAssertionError as exc:
                    raise e2e.RunAborted(f"{type(exc).__name__}: {exc}") from exc
                samples.append(sample)
                consecutive = consecutive + 1 if sample["error"] else 0
                if consecutive >= max_consecutive_errors:
                    raise e2e.RunAborted(f"{consecutive} consecutive samples with errors; last: {sample['error']}")
            guard.sleep(GPU_SETTLE_SECONDS)
            interval = guard.collect(gpu_enforced=True, subtract_own=True)
            record["probes"].append({**_probe_summary(interval, interface, "interval"),
                                     "gpu_tick_max": max(gpu_ticks) if gpu_ticks else interval.get("gpu_pct_max"),
                                     "gpu_ticks_between_sends": len(gpu_ticks)})
            after = env.calibrate(interface)
            record["calibrations"].append({
                "interface": interface, "offset_before_ms": before["offset_ms"], "offset_after_ms": after["offset_ms"],
                "drift_ms": round(after["offset_ms"] - before["offset_ms"], 3),
                "rtt_ms": max(before["rtt_ms"], after["rtt_ms"])})
            if not interval["passed"]:
                raise GuardTripped("during_subblock", interval, len(samples))
            drift = record["calibrations"][-1]["drift_ms"]
            if abs(drift) > MAX_CLOCK_DRIFT_MS:
                raise GuardTripped("clock_drift", {"reasons": [f"clock drift {drift} ms exceeds {MAX_CLOCK_DRIFT_MS:.0f} ms"]},
                                   len(samples))
            post = guard.check(quick_window_s)
            record["probes"].append(_probe_summary(post, interface, "post"))
            if not post["passed"]:
                raise GuardTripped("post_subblock", post, len(samples))
        record["foreign"] = env.foreign()
    finally:
        record["tap_aborts"] = env.tap_aborts() if hasattr(env, "tap_aborts") else []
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
        attempt, drift_run = 0, 0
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
                if trip.phase == "clock_drift":
                    # a clock fault, not a busy host: retry at once, and give up after MAX_DRIFT_TRIPS in a row
                    drift_run += 1
                    if drift_run >= MAX_DRIFT_TRIPS:
                        raise e2e.RunAborted(f"clock drift: {drift_run} consecutive drift trips on block {block['index']}") from trip
                    if attempt >= max_attempts:
                        raise e2e.RunAborted(f"block {block['index']} was discarded {attempt} times") from trip
                    continue
                drift_run = 0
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

    def request(self, op: str, timeout: float = 180.0, **fields) -> dict:
        reply = super().request(op, timeout, **fields)
        if "id" not in reply and str(reply.get("error", "")).startswith("driver did not answer"):
            return reply  # a timeout; the caller sees the error
        if reply.get("id") != self.next_id:
            raise e2e.RunAborted(f"driver reply id {reply.get('id')!r} does not match request {self.next_id} ({op}); "
                                 "replies are out of step")
        return reply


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
    """One browser at a time on one lane. ``close`` stops the browser and removes its profile."""

    def __init__(self, ctx: dict) -> None:
        self.ctx = ctx
        self.driver = None
        self.profile: Path | None = None
        self.browser_pid = None
        self.page_urls = ctx["page_urls"]
        self.arm = None

    def launch(self, block: dict) -> dict:
        spec = self.ctx["xp"].BROWSERS[block["browser"]]
        arm = self.arm = ARMS[block["arm"]]
        if block["arm"] == "A0":
            self.ctx["supervisor_stop"]()  # no extension, no product runtime: the baseline runs without a supervisor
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
        self._abort_mark = len(self.ctx["tap"].aborts)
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
        if block["arm"] != "A0":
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

    def calibrate(self, interface: str, probes: int = CALIBRATION_PROBES) -> dict:
        """Receiver clock minus page clock, from GETs the page times (the extension does not intercept GETs)."""
        receiver = self.ctx["receiver"]
        base = self.page_urls[interface]
        ids = [f"{os.urandom(4).hex()}{i}" for i in range(probes)]
        expression = ("(async () => { const out = []; const now = () => performance.timeOrigin + performance.now();"
                      f" for (const id of {json.dumps(ids)}) {{ const t0 = now();"
                      f" await fetch({json.dumps(base)} + '__clock?c=' + id, {{ cache: 'no-store' }}); out.push({{ id, t0, t1: now() }}); }}"
                      " return out; })()")
        reply = self.driver.request("eval", expression=expression)
        value = reply.get("value")
        if not isinstance(value, list):
            raise e2e.HarnessError(f"clock calibration failed in the page: {reply}")
        time.sleep(0.05)
        with receiver.lock:
            gets, stamps = list(receiver.gets), list(receiver.gets.times)
        return clock_offset(value, gets, stamps)

    def tap_aborts(self) -> list[dict]:
        """Connections the extension closed while the tap was replying, since this block's browser was launched."""
        return list(self.ctx["tap"].aborts[getattr(self, "_abort_mark", 0):])

    def foreign(self) -> dict:
        answer = self.driver.request("foreign")
        return {"measured": bool(answer.get("measured")), "requests": list(answer.get("requests", []))}

    def _usage(self) -> tuple[float, dict, dict]:
        table = self.ctx["probe"].processes()
        by_pid = {p.pid: p for p in table}
        browser = descendants(table, {self.browser_pid} if self.browser_pid else set())
        runtime = descendants(table, self.ctx["runtime_roots"]()) if self.arm["extension"] and self.arm["request"] else set()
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
        has_runtime = bool(self.arm["extension"] and self.arm["request"])  # A0 and A1: browser only
        cpu_b, rss_b = cpu(browser0, browser1), rss(browser1)
        cpu_r = cpu(runtime0, runtime1) if has_runtime else None
        rss_r = rss(runtime1) if has_runtime else None
        return {"reply": reply, "send_id": send_id, "tap_entries": entries, "receiver_ms": arrivals_for(receiver, send_id),
                "cpu_pct": round(cpu_b + (cpu_r or 0.0), 2), "rss_mb": round(rss_b + (rss_r or 0.0), 1),
                "cpu_pct_browser": cpu_b, "rss_mb_browser": rss_b, "cpu_pct_runtime": cpu_r, "rss_mb_runtime": rss_r}

    def close(self) -> None:
        if self.driver is not None:
            self.driver.close()
            self.driver = None
        time.sleep(1)
        if self.profile is not None:
            remove_tree(self.profile, self.ctx["cleanup_log"])
            self.profile = None


def remove_tree(path: Path, log: list[str]) -> None:
    """``rmtree`` that logs failures (a locked profile) instead of hiding them."""
    shutil.rmtree(path, onerror=lambda func, target, exc: log.append(f"{target}: {exc[1]}"))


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
EXIT_OK, EXIT_ERROR, EXIT_NOT_STARTED, EXIT_DEADLINE, EXIT_INTERRUPTED = 0, 2, 3, 4, 130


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
        self.meta.setdefault("driver_foreign_requests", []).extend((record.get("foreign") or {}).get("requests", []))
        self.meta["foreign_measured"] = self.meta.get("foreign_measured", True) and bool((record.get("foreign") or {}).get("measured"))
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
        "started_utc", "finished_utc", "status", "lock", "seed", "commands", "pauses", "blocks_completed", "smoke")}]


def resume_key(args, arms, interfaces, repeats: int, mix_sha256: str) -> dict:
    return {"seed": args.seed, "mix_sha256": mix_sha256, "interfaces": sorted(interfaces), "arms": list(arms),
            "repeats": repeats}


def check_resume(out: Path, key: dict) -> None:
    """Refuse to append to existing samples taken with another seed, mix, interface set, arm set or repeat count."""
    meta_path = out / "run_meta.json"
    if not (meta_path.is_file() and (out / "samples.jsonl").is_file()):
        return
    old = json.loads(meta_path.read_text(encoding="utf-8")).get("resume_key")
    if old != key:
        raise OverheadError(f"refusing to resume in {out}: the existing samples were taken with {old}, this run has {key}")


def classify_stop(exc: BaseException) -> tuple[str, str, int]:
    """(status, reason, exit code) of a run that stopped on ``exc``."""
    if isinstance(exc, KeyboardInterrupt):
        return "interrupted", "KeyboardInterrupt", EXIT_INTERRUPTED
    return "aborted", f"{type(exc).__name__}: {exc}", EXIT_ERROR


def stop_children(probe) -> list[dict]:
    """Terminate every process still descended from this one (after cleanup nothing should be left).

    Descent is creation-time checked (see ``descendants``), and each process is terminated through a handle
    reopened and verified against the snapshot's creation time, so a PID that was reused in the meantime is
    skipped, never killed. Returns what was terminated and what was skipped.
    """
    table = probe.processes()
    by_pid = {p.pid: p for p in table}
    alive = descendants(table, {os.getpid()}) - {os.getpid()}
    killed, skipped = [], []
    for pid in sorted(alive):
        proc = by_pid[pid]
        (killed if probe.terminate(pid, proc.created) else skipped).append({"pid": pid, "name": proc.name})
    return {"terminated": killed, "skipped_changed_or_gone": skipped}


def runtime_ports_held(port_open=None) -> list[int]:
    """The supervisor-side loopback ports (bridge upstream, detector, control) that something holds."""
    port_open = port_open or e2e._port_open
    return [p for p in (e2e.UPSTREAM_BRIDGE_PORT, e2e.DETECTOR_PORT, e2e.STUDY_CONTROL_PORT) if port_open(p)]


def ensure_runtime_ports_free(port_open=None) -> None:
    """Never start a supervisor while an old one (or anything else) still holds its ports."""
    held = runtime_ports_held(port_open)
    if held:
        raise e2e.HarnessError(f"runtime ports {held} are still held by an earlier runtime; refusing to start a second supervisor")


def stop_supervisor(supervisor, wait_for, port_open=None, timeout: float = 30.0) -> None:
    """Stop the supervisor and prove its ports are closed; abort the run otherwise (an A0 block would be contaminated)."""
    if supervisor.process is None:
        ensure_runtime_ports_free(port_open)
        return
    supervisor.stop(wait=False)
    wait_for(lambda: not runtime_ports_held(port_open), timeout)
    held = runtime_ports_held(port_open)
    if held:
        raise e2e.HarnessError(f"the runtime did not stop within {timeout:.0f}s: ports {held} are still open")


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
    mix_sha256 = hashlib.sha256(Path(args.mix).read_bytes()).hexdigest()
    if args.smoke:
        arms = parse_arms(args.smoke_arms) if args.smoke_arms else arms[-1:]
        interfaces, repeats = interfaces[:1], 1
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
    key = resume_key(args, arms, interfaces, repeats, mix_sha256)
    check_resume(out, key)
    clock_info = _real_time.get_clock_info("time")

    meta: dict = {"schema": SCHEMA, "kind": "run_meta", "stage": stage, "smoke": bool(args.smoke), "status": "running",
                  "seed": args.seed, "repeats": repeats, "arms": list(arms), "interfaces": interfaces, "resume_key": key,
                  "mix_sha256": mix_sha256,
                  "prompt_ids": [p["id"] for p in prompts], "prompt_classes": {p["id"]: p["class"] for p in prompts},
                  "commands": [" ".join(sys.argv)], "started_utc": utc(), "pauses": [], "browsers": [],
                  "arm_table": {a: {"label": ARMS[a]["label"], "layers": list(ARMS[a]["layers"]),
                                    "scope_label": ARMS[a]["scope_label"], "layer_selection": ARMS[a]["layer_selection"]}
                                for a in arms},
                  "cpu_cap": caps, "container_cpuset": "set by the compose override of the stack (not by this harness)",
                  "lane": 1, "concurrency": 1, "wait_for_idle": bool(args.wait_for_idle),
                  "clock": {"python": platform.python_version(), "time_resolution_s": clock_info.resolution,
                            "implementation": clock_info.implementation},
                  "guard": {"cpu_max_pct": GUARD_CPU_MAX, "gpu_max_pct": GUARD_GPU_MAX, "idle_poll_s": IDLE_POLL_SECONDS,
                            "idle_stable_s": IDLE_STABLE_SECONDS, "block_window_s": BLOCK_WINDOW_SECONDS,
                            "quick_window_s": QUICK_WINDOW_SECONDS, "tick_s": GPU_TICK_SECONDS, "enforced": not args.smoke,
                            "python_active_cpu_pct": GUARD_PYTHON_ACTIVE_CPU,
                            "gpu_inside_subblocks": "enforced on ticks taken between sends, 0.5 s after the previous send settled "
                                                    "(the semantic model is idle then), in every arm",
                            "ignore_names": [n.lower() for n in args.guard_ignore_name]},
                  "lock": {"stage": stage, "path": str(e2e.HostLock(stage).path.name), "pid": os.getpid(),
                           "acquired_utc": acquired_utc, "released_utc": None},
                  "clock_note": "t_submit_ms is performance.timeOrigin+now() in the page; t_receiver_ms is time.time_ns() "
                                "in the receiver; a constant bias cancels in arm minus A0, and each sub-block records the "
                                "receiver-minus-page offset before and after (drift is checked).",
                  "cpu_pct_definition": "percent of one logical core (may exceed 100) used by the browser tree (plus the "
                                        "runtime tree for A2-A4) between the process snapshots taken just before and just "
                                        "after a send, including the 150 ms settle pause",
                  "revision": xp.git("rev-parse", "HEAD"), "branch": xp.git("rev-parse", "--abbrev-ref", "HEAD"),
                  "worktree_dirty": bool(xp.git("status", "--porcelain", "--untracked-files=no"))}
    state = RunState(out, meta)
    if args.smoke:
        plain_sink = state.sink

        def smoke_sink(block, samples, record):
            plain_sink(block, samples, record)
            print(format_interval_table(record), flush=True)
        state.sink = smoke_sink
    meta["previous_sessions"] = previous_sessions(out / "run_meta.json")
    probe = SystemProbe()
    meta["host"] = {"platform": platform.platform(), "machine": platform.machine(), "cpu_count": os.cpu_count(),
                    "python_driver": platform.python_version(), "gpu_present": bool(shutil.which("nvidia-smi"))}
    roots: dict = {"runtime": lambda: set()}
    own_ids = lambda: own_container_ids(probe, args)  # noqa: E731
    guard = HostGuard(probe, lambda: {os.getpid()} | roots["runtime"](), own_container_ids=own_ids,
                      ignore_names=tuple(n.lower() for n in args.guard_ignore_name), enforce=not args.smoke,
                      game_names=GAME_NAMES + tuple(n.lower() for n in args.game_name))
    deadline = parse_deadline(args.deadline, dt.datetime.now().astimezone())
    meta["deadline"] = deadline.isoformat()
    clock = time.time
    workdir_box: dict = {"path": None}
    cleanup_log: list[str] = []
    code = EXIT_ERROR

    def wait_idle() -> dict:
        return wait_for_idle(guard, clock, time.sleep, deadline.timestamp())

    def body() -> int:
        if args.wait_for_idle and not args.smoke:
            waited = wait_idle()
            meta["initial_idle_wait"] = waited
            if not waited["started"]:
                meta.update(status="not_started", reason="host never idle before the deadline: " + str(waited["last_reasons"]))
                return EXIT_NOT_STARTED
        else:
            first = guard.check(BLOCK_WINDOW_SECONDS)
            meta["initial_guard"] = first
            if not first["passed"]:
                meta.update(status="not_started", reason="host guard failed at start: " + "; ".join(first["reasons"]))
                return EXIT_ERROR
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
        for name in browsers_wanted:
            spec = xp.BROWSERS[name]
            entry = {"key": name, "browser": spec["label"], "family": spec["family"], "headless": True, "attended": False,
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
                    runnable.append(name)
                    exes[name] = exe
            meta["browsers"].append(entry)
        meta["browsers"].append({"key": "chromium-linux-container", "browser": "headless Chromium in a Linux container",
                                 "platform": "linux", "status": "not_run",
                                 "reason": "the Stage 13b machinery launches installed Windows browsers (ctypes, taskkill, "
                                           "CREATE_NO_WINDOW, a host supervisor); a Linux container platform needs a separate "
                                           "launcher and was not built within the 30-minute allowance"})
        if not runnable:
            meta.update(status="aborted", reason="no browser could run")
            return EXIT_ERROR

        meta["host"]["node"] = subprocess.run([node, "--version"], capture_output=True, text=True).stdout.strip()             if (node := shutil.which("node") or "node") else None
        meta["extension_build"] = {"dist": xp.tree_hash(extension_root / "dist") if (extension_root / "dist").is_dir() else None}
        blocks = plan_blocks(args.seed, runnable, repeats, arms)
        meta.update(plan=[{k: b[k] for k in ("index", "repeat", "browser", "arm")} for b in blocks])
        state.flush()

        workdir = Path(args.workdir) if args.workdir else Path(tempfile.mkdtemp(prefix="e2e-overhead-"))
        workdir_box["path"] = workdir
        workdir.mkdir(parents=True, exist_ok=True)
        node = shutil.which("node") or "node"
        cert, tls_key, spki = generate_certificate(workdir / "cert", args.openssl)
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

        receiver = Receiver(cert, tls_key, args.receiver_port)
        receiver.captures = TimedCaptures()
        receiver.gets = TimedGets()
        supervisor = Supervisor(args.runtime_python, workdir / "supervisor.log")
        tap = DeferredTap(e2e.UPSTREAM_BRIDGE_PORT, e2e.BRIDGE_PORT, log_path=out / "bridge_tap.jsonl")

        def supervisor_ready() -> None:
            if supervisor.process is None or supervisor.process.poll() is not None:
                ensure_runtime_ports_free()
                supervisor.start()
            if not supervisor.wait_ready():
                raise e2e.HarnessError("the local runtime did not become ready within "
                                       f"{e2e.SUPERVISOR_READY_SECONDS:.0f}s; supervisor log: "
                                       f"{e2e.log_tail(workdir / 'supervisor.log')}")

        def supervisor_stop() -> None:
            stop_supervisor(supervisor, xp.wait_for)

        def runtime_roots() -> set[int]:
            pids = {supervisor.process.pid} if supervisor.process else set()
            return pids | {p for p in (xp.listener_pid(e2e.DETECTOR_PORT), xp.listener_pid(e2e.UPSTREAM_BRIDGE_PORT)) if p}

        roots["runtime"] = runtime_roots
        ctx = {"xp": xp, "node": node, "workdir": workdir, "spki": spki, "extension_root": extension_root,
               "exe": exes, "fixture_hosts": FIXTURE_HOSTS, "shapes": interfaces, "page_urls": {**page_urls},
               "tap": tap, "receiver": receiver, "probe": probe, "runtime_roots": runtime_roots,
               "supervisor_ready": supervisor_ready, "supervisor_stop": supervisor_stop,
               "expected_checksum": expected_checksum, "cleanup_log": cleanup_log}
        env = RealEnv(ctx)

        def execute(block, pre, attempt):
            return execute_block(block, env, guard, prompts, interfaces, args.seed, expected_checksum,
                                 args.max_consecutive_errors)

        with contextlib.ExitStack() as cleanup:  # a callback is registered only after its step succeeded
            try:
                receiver.start()
                cleanup.callback(receiver.stop)
                tap.start()
                cleanup.callback(tap.stop)
                decoy = xp.HeldPort(e2e.DECOY_CONTROL_PORT)
                cleanup.callback(decoy.close)
                cleanup.callback(lambda: supervisor.stop(wait=False))
                cleanup.callback(env.close)
                status = run_blocks(blocks, execute, guard, wait_idle, state.sink, meta, clock,
                                    bool(args.wait_for_idle and not args.smoke), deadline.timestamp(), state.done_blocks())
            except BaseException as exc:  # recorded before the cleanup callbacks run
                if meta["status"] == "running":
                    meta["status"], meta["reason"], _ = classify_stop(exc)
                raise
            finally:
                meta["host_guard_outside"] = {"foreign_host_requests": list(receiver.foreign_hosts),
                                              "unattributed_receiver_posts": len(receiver.unattributed())}
                meta["dependency_warmup"] = phases.get("dependency_warmup")
                if (workdir / "supervisor.log").is_file() and meta["status"] != "completed":
                    shutil.copy2(workdir / "supervisor.log", out / "supervisor.log")
        meta["status"] = "completed" if status == "completed" else "stopped_at_deadline"
        for entry in meta["browsers"]:
            if entry.get("status") == "pending":
                entry["status"] = "run"
        return EXIT_OK if status == "completed" else EXIT_DEADLINE

    try:
        try:
            code = body()
        except (KeyboardInterrupt, e2e.RunAborted, e2e.HarnessError, e2e.ae.LayerAssertionError) as exc:
            meta["status"], meta["reason"], code = classify_stop(exc)
        except Exception as exc:  # an unexpected failure: recorded as aborted with its type, then re-raised
            meta["status"], meta["reason"] = "aborted", f"{type(exc).__name__}: {exc}"
            raise
    finally:
        if workdir_box["path"] is not None and not args.keep_workdir:
            remove_tree(workdir_box["path"], cleanup_log)
        meta["cleanup_failures"] = list(cleanup_log)
        try:
            meta["survivor_processes_killed"] = stop_children(probe)
        except OSError as exc:  # noqa: BLE001
            meta["survivor_processes_killed"] = f"could not list: {exc}"
        meta["leftover_ports_after_cleanup"] = [p for p in (e2e.BRIDGE_PORT, e2e.UPSTREAM_BRIDGE_PORT, e2e.DECOY_CONTROL_PORT,
                                                            e2e.DETECTOR_PORT, e2e.STUDY_CONTROL_PORT, args.receiver_port)
                                                if e2e._port_open(p)] if workdir_box["path"] is not None else []
        meta["processes_started"] = ["runtime supervisor (real bridge and detector)", "bridge tap", "synthetic receiver",
                                    "decoy control port", "e2e overhead driver and browser (one block at a time)"]
        meta["finished_utc"] = utc()
        meta["lock"]["released_utc"] = meta["finished_utc"]
        state.flush()
    return code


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
    r.add_argument("--smoke-arms", default=None, help="arms for --smoke (default: the last of --arms), for example A4")
    r.add_argument("--smoke", action="store_true",
                   help="1 arm (last of --arms) x 1 prompt x 1 browser x 1 interface x 1 repeat; guard readings recorded, not enforced; output under smoke/")
    r.add_argument("--guard-ignore-name", action="append", default=[], metavar="EXE",
                   help="process image name (e.g. python.exe) that the foreign-workload check must ignore; recorded")
    r.add_argument("--game-name", action="append", default=[], metavar="EXE",
                   help="extra game or launcher image name to report (diagnostic only; default list built in)")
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
