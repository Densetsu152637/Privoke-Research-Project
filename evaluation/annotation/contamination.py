"""Contamination checking: normalisation, tokens, n-gram fingerprints, source scans and the text-free index.

Two ways to check prompts against a source tree give the same decisions, because both feed the same ItemMatcher:
  * a raw scan (``scan_source``) reads the prompt-bearing files and feeds each text to the matcher;
  * an index (``build_index`` / ``load_index`` / ``ItemMatcher.feed_index``) holds only stable hashes of what the
    scan saw, so a collaborator without the Git-ignored tree can still run the check.

Decision rules (named constants below): a prompt is flagged 'exact' when its normalised token string equals that of
a source text of at least MIN_SOURCE_TOKENS tokens, and 'near' when, for some source text, the shared n-grams over
the prompt's own n-grams (containment) reach NEAR_JACCARD, or (8-grams only) their Jaccard index does. A prompt uses
NGRAM-grams, or n-grams of its own length when it has fewer than NGRAM but at least MIN_NGRAM_TOKENS tokens; a
shorter prompt is only compared for equality.

Index content (schema INDEX_SCHEMA, JSON, no source text): label, counts, the set of exact-text hashes, one
8-gram hash set per distinct source text (Jaccard and per-text containment need per-text sets), and, for each n
from MIN_NGRAM_TOKENS up to NGRAM - 1, one n-gram hash set for the whole source (a prompt shorter than NGRAM has a
single n-gram, so one union set decides it exactly like the per-text rule). Hashes are blake2b (stable across
processes, unlike ``hash()``): 16 bytes as hex for texts, 8 bytes for n-grams, the latter packed big-endian,
sorted and base64-encoded. Hashes are not encryption: guessable texts could be confirmed against them, so the
index belongs in Git-ignored storage like the data it summarises (the builder enforces that).
"""
from __future__ import annotations

import base64
import csv
import hashlib
import json
import os
import re
import struct
from collections import Counter, defaultdict
from pathlib import Path

NGRAM = 8
NEAR_JACCARD = 0.5
MIN_NGRAM_TOKENS = 3  # a prompt of fewer tokens is only compared for exact equality
MIN_SOURCE_TOKENS = 3  # a source text of fewer tokens is ignored
DEFAULT_MAX_BYTES = 256 * 1024 * 1024
TEXT_SUFFIXES = {".jsonl", ".json", ".csv", ".txt", ".md"}
EXCLUDED_DIR_PREFIX = "s13"  # top-level directories of a source root that hold this study's own output
INDEX_SCHEMA = "privoke-contamination-index-v1"
HASH_ALGORITHM = "blake2b"
TEXT_DIGEST_BYTES = 16
GRAM_DIGEST_BYTES = 8
GRAM_STRUCT = ">Q"
TOKEN_SEPARATOR = "\x1f"


def normalise_text(text):
    return " ".join(str(text).split())


def tokens(text):
    return re.findall(r"\w+", text.lower())


# ------------------------------------------------------------------ stable hashes
def text_hash(toks):
    """Hex digest of a whole normalised text (its tokens joined by a space)."""
    return hashlib.blake2b(" ".join(toks).encode("utf8"), digest_size=TEXT_DIGEST_BYTES).hexdigest()


def gram_hash(gram):
    """Stable 64-bit integer for one n-gram (a sequence of tokens)."""
    digest = hashlib.blake2b(TOKEN_SEPARATOR.join(gram).encode("utf8"), digest_size=GRAM_DIGEST_BYTES).digest()
    return struct.unpack(GRAM_STRUCT, digest)[0]


def gram_set(toks, n):
    """The set of n-gram hashes of a token list (empty when it is shorter than n)."""
    return {gram_hash(toks[i:i + n]) for i in range(len(toks) - n + 1)}


def item_ngram_size(toks):
    """n-gram size for a prompt, or 0 when it is too short for n-gram rules (exact matches only)."""
    n = min(NGRAM, len(toks))
    return n if n >= MIN_NGRAM_TOKENS else 0


def pack_grams(grams):
    ordered = sorted(grams)
    return base64.b64encode(struct.pack(f">{len(ordered)}Q", *ordered)).decode("ascii")


def unpack_grams(blob):
    raw = base64.b64decode(blob)
    return set(struct.unpack(f">{len(raw) // 8}Q", raw))


# ------------------------------------------------------------------ reading source trees
def source_texts(path, max_bytes=DEFAULT_MAX_BYTES):
    """Yield every string from one prompt-bearing file (callers drop those under MIN_SOURCE_TOKENS tokens)."""
    suffix = path.suffix.lower()

    def walk(node):
        if isinstance(node, str):
            yield node
        elif isinstance(node, dict):
            for value in node.values():
                yield from walk(value)
        elif isinstance(node, list):
            for value in node:
                yield from walk(value)

    try:
        if path.stat().st_size > max_bytes:
            return
        if suffix == ".jsonl":
            with path.open(encoding="utf8", errors="replace") as handle:
                for line in handle:
                    line = line.strip()
                    if line:
                        try:
                            yield from walk(json.loads(line))
                        except ValueError:
                            yield line
        elif suffix == ".json":
            try:
                yield from walk(json.loads(path.read_text(encoding="utf8", errors="replace")))
            except ValueError:
                return
        elif suffix == ".csv":
            with path.open(newline="", encoding="utf8", errors="replace") as handle:
                for record in csv.reader(handle):
                    yield from record
        else:
            for paragraph in re.split(r"\n\s*\n", path.read_text(encoding="utf8", errors="replace")):
                yield paragraph
    except OSError:
        return


def source_files(root, excluded=frozenset()):
    """Text files under ``root`` (sorted), skipping top-level EXCLUDED_DIR_PREFIX* directories and ``excluded`` files."""
    root = Path(root)
    if root.is_file():
        yield root
        return
    for current, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if not (Path(current) == root and d.lower().startswith(EXCLUDED_DIR_PREFIX)))
        for name in sorted(files):
            file = Path(current) / name
            if file.suffix.lower() in TEXT_SUFFIXES and file.resolve() not in excluded:
                yield file


def scan_source(root, excluded=frozenset(), max_bytes=DEFAULT_MAX_BYTES, stats=None):
    """Yield the token list of every scanned source text; fill ``stats`` with files, texts and skipped_large_files."""
    stats = stats if stats is not None else {}
    stats.update(files=0, texts=0, skipped_large_files=0)
    for file in source_files(root, excluded):
        if file.stat().st_size > max_bytes:
            stats["skipped_large_files"] += 1
            continue
        stats["files"] += 1
        for text in source_texts(file, max_bytes):
            toks = tokens(text)
            if len(toks) >= MIN_SOURCE_TOKENS:
                stats["texts"] += 1
                yield toks


# ------------------------------------------------------------------ matching
class ItemMatcher:
    """Compares prompts (``rows`` with id and text) with source fingerprints; ``flagged`` maps id -> reason."""

    def __init__(self, rows, threshold=NEAR_JACCARD):
        self.threshold = threshold
        self.flagged = {}
        self.by_text = defaultdict(list)  # text hash -> ids
        self.item_grams = {}  # id -> number of its n-grams (0: exact matches only)
        self.indices = defaultdict(lambda: defaultdict(set))  # n -> gram hash -> ids
        for row in rows:
            self._register(row["id"], tokens(row["text"]))

    def _register(self, item, toks):
        self.by_text[text_hash(toks)].append(item)
        n = item_ngram_size(toks)
        if not n:
            self.item_grams[item] = 0
            return
        grams = gram_set(toks, n)
        self.item_grams[item] = len(grams)
        for g in grams:
            self.indices[n][g].add(item)

    @property
    def ngram_sizes(self):
        return sorted(self.indices)

    def match_exact(self, digest):
        for item in self.by_text.get(digest, ()):
            self.flagged[item] = "exact"

    def match_grams(self, n, grams):
        """One source text's n-gram set (or, for n below NGRAM, the union over the whole source)."""
        index = self.indices.get(n)
        if not index:
            return
        hits = Counter(item for g in grams for item in index.get(g, ()))
        for item, shared in hits.items():
            contained = shared / self.item_grams[item] >= self.threshold
            jaccard = n == NGRAM and shared / (self.item_grams[item] + len(grams) - shared) >= self.threshold
            if contained or jaccard:
                self.flagged.setdefault(item, "near")

    def feed_tokens(self, toks):
        """Raw scan: one source text."""
        self.match_exact(text_hash(toks))
        for n in self.ngram_sizes:
            if len(toks) >= n:
                self.match_grams(n, gram_set(toks, n))

    def feed_index(self, index):
        """Index scan: every fingerprint the index holds for one source."""
        for digest in index["exact"]:
            self.match_exact(digest)
        for blob in index["text_grams"]:
            self.match_grams(NGRAM, unpack_grams(blob))
        for n, blob in index["short_grams"].items():
            self.match_grams(int(n), unpack_grams(blob))


def scan_raw_source(matcher, label, root, excluded=frozenset(), max_bytes=DEFAULT_MAX_BYTES):
    """Feed a source tree to the matcher; return its manifest entry."""
    stats = {}
    for toks in scan_source(root, excluded, max_bytes, stats):
        matcher.feed_tokens(toks)
    return {"source": label, "kind": "scan", "path": str(root), **stats}


def scan_index_source(matcher, label, path, max_bytes=DEFAULT_MAX_BYTES):
    """Feed an index file to the matcher; return its manifest entry (counts and the index file's sha256)."""
    index = load_index(path, label, max_bytes)
    matcher.feed_index(index)
    return {"source": label, "kind": "index", "path": str(path), "sha256": file_sha256(path),
            "files": index["files"], "texts": index["texts"], "skipped_large_files": index["skipped_large_files"]}


def contamination_scan(rows, sources, excluded=frozenset(), max_bytes=DEFAULT_MAX_BYTES, threshold=NEAR_JACCARD,
                       indexes=None):
    """Return ({id: reason}, sources_checked). ``sources``: label -> tree; ``indexes``: label -> index file."""
    matcher = ItemMatcher(rows, threshold)
    checked = [scan_raw_source(matcher, label, root, excluded, max_bytes) for label, root in sources.items()]
    checked += [scan_index_source(matcher, label, path, max_bytes) for label, path in (indexes or {}).items()]
    return matcher.flagged, checked


# ------------------------------------------------------------------ the index
def file_sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def build_index(label, root, excluded=frozenset(), max_bytes=DEFAULT_MAX_BYTES):
    """Fingerprint a source tree with the raw scan's rules; the result holds no source text."""
    stats = {}
    exact, text_sets = set(), set()
    short = {n: set() for n in range(MIN_NGRAM_TOKENS, NGRAM)}
    for toks in scan_source(root, excluded, max_bytes, stats):
        exact.add(text_hash(toks))
        if len(toks) >= NGRAM:
            text_sets.add(pack_grams(gram_set(toks, NGRAM)))
        for n, union in short.items():
            union.update(gram_set(toks, n))
    return {"schema": INDEX_SCHEMA, "label": label, "ngram": NGRAM, "min_ngram_tokens": MIN_NGRAM_TOKENS,
            "min_source_tokens": MIN_SOURCE_TOKENS, "hash": HASH_ALGORITHM, "max_bytes": max_bytes, **stats,
            "exact": sorted(exact), "text_grams": sorted(text_sets),
            "short_grams": {str(n): pack_grams(union) for n, union in short.items()}}


def write_index(index, path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(index, sort_keys=True) + "\n", encoding="utf8")


def check_index(index, label, max_bytes=DEFAULT_MAX_BYTES):
    """Exit unless the index matches this module's rules, the scan's size limit and the label it is used for.

    The size limit decides which files the build skipped, so an index built with another --max-bytes would not reach
    the raw scan's decisions."""
    expected = {"schema": INDEX_SCHEMA, "ngram": NGRAM, "min_ngram_tokens": MIN_NGRAM_TOKENS,
                "min_source_tokens": MIN_SOURCE_TOKENS, "hash": HASH_ALGORITHM, "max_bytes": max_bytes}
    for key, value in expected.items():
        if index.get(key) != value:
            raise SystemExit(f"contamination index for '{label}' has {key}={index.get(key)!r}, expected {value!r}; rebuild it")
    if index.get("label") != label:
        raise SystemExit(f"contamination index was built for source '{index.get('label')}', not '{label}'")
    return index


def load_index(path, label, max_bytes=DEFAULT_MAX_BYTES):
    try:
        index = json.loads(Path(path).read_text(encoding="utf8"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"cannot read contamination index {path}: {type(exc).__name__}")
    return check_index(index, label, max_bytes)
