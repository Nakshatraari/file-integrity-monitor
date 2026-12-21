#!/usr/bin/env python3
"""File Integrity Monitor — detect added / modified / deleted files.

Records a baseline of SHA-256 hashes for a directory tree and later
verifies the tree against it, reporting anything that was added,
modified, or deleted. Baselines can be HMAC-SHA256 signed so that
tampering with the baseline itself is detected (fail-closed).

Usage:
    python3 fim.py baseline <directory> <baseline.json> [--sign]
    python3 fim.py verify   <directory> <baseline.json> [--require-signature]
    python3 fim.py watch    <directory> <baseline.json> [--interval 5]
    python3 fim.py keygen   <key-file>

Exit codes (stable, script-friendly):
    0 = clean / success
    1 = changes detected
    2 = usage, I/O, signature, or incomplete-scan error

Standard library only. Requires Python 3.10+.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Optional, Sequence

__version__ = "1.0.0"

BASELINE_VERSION = 2
DEFAULT_IGNORES: tuple[str, ...] = (".git/*", "__pycache__/*", "*.pyc", ".DS_Store")
DEFAULT_KEY_ENV = "FIM_HMAC_KEY"
IGNORE_FILENAME = ".fimignore"
CHUNK_SIZE = 65536

EXIT_CLEAN = 0
EXIT_CHANGES = 1
EXIT_ERROR = 2


class FimError(Exception):
    """A user-facing error that maps to exit code 2."""


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------

@dataclass
class ScanError:
    """One path that could not be scanned; collected, never fatal by itself."""

    path: str
    kind: str  # e.g. "permission", "unreadable", "unstable", "broken-symlink", "cycle"
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"path": self.path, "kind": self.kind, "message": self.message}


@dataclass
class ScanResult:
    entries: dict[str, dict[str, Any]] = field(default_factory=dict)
    errors: list[ScanError] = field(default_factory=list)
    hashed: int = 0        # files actually read and hashed
    cache_hits: int = 0    # files whose hash was reused from the cache
    skipped_symlinks: int = 0

    @property
    def hashes(self) -> dict[str, str]:
        return {rel: entry["sha256"] for rel, entry in self.entries.items()}


@dataclass
class _Candidate:
    rel: str               # POSIX-style relative path (portable baselines)
    full: str              # filesystem path
    size: int
    mtime_ns: int
    is_symlink: bool = False
    target: Optional[str] = None


# --------------------------------------------------------------------------
# Hashing
# --------------------------------------------------------------------------

def hash_file(path: str, chunk_size: int = CHUNK_SIZE) -> str:
    """SHA-256 of a file, streamed in chunks so memory use is O(1)."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _symlink_digest(target: str) -> str:
    """Hash of a symlink's target path, domain-separated from file hashes."""
    return hashlib.sha256(b"symlink\x00" + target.encode("utf-8", "surrogateescape")).hexdigest()


def _hash_task(task: tuple[str, str]) -> tuple[str, Optional[dict[str, Any]], Optional[dict[str, str]]]:
    """Hash one file. Top-level so ProcessPoolExecutor can pickle it.

    Returns (rel, entry, error). Detects files that change mid-scan by
    comparing size/mtime before and after hashing.
    """
    rel, full = task
    try:
        before = os.stat(full)
        digest = hash_file(full)
        after = os.stat(full)
    except PermissionError as exc:
        return rel, None, {"path": rel, "kind": "permission", "message": str(exc)}
    except FileNotFoundError as exc:
        return rel, None, {"path": rel, "kind": "unreadable", "message": str(exc)}
    except OSError as exc:
        return rel, None, {"path": rel, "kind": "unreadable", "message": str(exc)}
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        return rel, None, {
            "path": rel,
            "kind": "unstable",
            "message": "file changed while it was being hashed; re-run to get a stable result",
        }
    entry = {
        "type": "file",
        "sha256": digest,
        "size": after.st_size,
        "mtime_ns": after.st_mtime_ns,
    }
    return rel, entry, None


# --------------------------------------------------------------------------
# Ignore patterns
# --------------------------------------------------------------------------

def is_ignored(rel: str, name: str, patterns: Sequence[str], is_dir: bool = False) -> bool:
    """Match ignore patterns; later patterns win, ``!`` negates.

    A pattern matches against the POSIX relative path or the bare name.
    A trailing ``/`` restricts the pattern to directories.
    """
    ignored = False
    for raw in patterns:
        pattern = raw.strip()
        if not pattern or pattern.startswith("#"):
            continue
        negate = pattern.startswith("!")
        if negate:
            pattern = pattern[1:]
        dir_only = pattern.endswith("/")
        if dir_only:
            pattern = pattern.rstrip("/")
            if not is_dir:
                continue
        if (
            fnmatch.fnmatch(rel, pattern)
            or fnmatch.fnmatch(name, pattern)
            or fnmatch.fnmatch(rel, pattern + "/*")
        ):
            ignored = not negate
    return ignored


def read_ignore_file(path: str) -> list[str]:
    patterns: list[str] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                patterns.append(line)
    return patterns


# --------------------------------------------------------------------------
# Scanning
# --------------------------------------------------------------------------

def _collect_candidates(
    directory: str,
    ignores: Sequence[str],
    symlink_policy: str,
    exclude_paths: frozenset[str],
    result: ScanResult,
) -> list[_Candidate]:
    """Walk the tree collecting files to hash; records symlink entries and
    walk errors into ``result`` as it goes."""
    candidates: list[_Candidate] = []
    visited_dirs: set[tuple[int, int]] = set()  # (st_dev, st_ino) cycle guard

    def walk(dir_full: str, dir_rel: str) -> None:
        try:
            st = os.stat(dir_full)
        except OSError as exc:
            result.errors.append(ScanError(dir_rel or ".", "unreadable", str(exc)))
            return
        key = (st.st_dev, st.st_ino)
        if key in visited_dirs:
            result.errors.append(
                ScanError(dir_rel or ".", "cycle", "directory cycle detected; not descending again")
            )
            return
        visited_dirs.add(key)
        try:
            with os.scandir(dir_full) as it:
                children = sorted(it, key=lambda e: e.name)
        except PermissionError as exc:
            result.errors.append(ScanError(dir_rel or ".", "permission", str(exc)))
            return
        except OSError as exc:
            result.errors.append(ScanError(dir_rel or ".", "unreadable", str(exc)))
            return

        for child in children:
            rel = f"{dir_rel}/{child.name}" if dir_rel else child.name
            full = child.path
            if os.path.abspath(full) in exclude_paths:
                continue
            try:
                is_link = child.is_symlink()
                # is_dir() follows symlinks; a broken link raises on stat below.
                is_dir = child.is_dir(follow_symlinks=True)
            except OSError:
                is_link, is_dir = child.is_symlink(), False

            if is_ignored(rel, child.name, ignores, is_dir=is_dir):
                continue

            if is_link and symlink_policy == "skip":
                result.skipped_symlinks += 1
                continue
            if is_link and symlink_policy == "record":
                try:
                    target = os.readlink(full)
                    lst = os.lstat(full)
                except OSError as exc:
                    result.errors.append(ScanError(rel, "unreadable", str(exc)))
                    continue
                result.entries[rel] = {
                    "type": "symlink",
                    "sha256": _symlink_digest(target),
                    "target": target,
                    "size": lst.st_size,
                    "mtime_ns": lst.st_mtime_ns,
                }
                continue

            if is_dir:
                walk(full, rel)
                continue

            # Regular file (or a symlink under the "follow" policy).
            try:
                st = os.stat(full)  # follows symlinks
            except FileNotFoundError as exc:
                kind = "broken-symlink" if is_link else "unreadable"
                result.errors.append(ScanError(rel, kind, str(exc)))
                continue
            except OSError as exc:
                result.errors.append(ScanError(rel, "unreadable", str(exc)))
                continue
            candidates.append(
                _Candidate(rel=rel, full=full, size=st.st_size, mtime_ns=st.st_mtime_ns,
                           is_symlink=is_link)
            )

    walk(directory, "")
    return candidates


def scan_detailed(
    directory: str,
    ignores: Sequence[str] = DEFAULT_IGNORES,
    symlink_policy: str = "record",
    workers: int = 1,
    cache: Optional[dict[str, dict[str, Any]]] = None,
    exclude_paths: Iterable[str] = (),
) -> ScanResult:
    """Scan a directory tree into entries + collected errors.

    ``workers`` > 1 hashes in parallel with a process pool (hashing is
    CPU-bound; threads would contend on the GIL). ``workers`` = 0 means
    one process per CPU. ``cache`` maps rel path -> {size, mtime_ns,
    sha256}; a file whose size and mtime both match the cache is not
    re-read. That is a deliberate speed/integrity trade-off: a file
    modified while preserving size and mtime would be missed, so use
    no-cache verification for high-assurance checks.
    """
    if symlink_policy not in ("record", "skip", "follow"):
        raise FimError(f"unknown symlink policy: {symlink_policy}")
    result = ScanResult()
    excludes = frozenset(os.path.abspath(p) for p in exclude_paths)
    candidates = _collect_candidates(directory, ignores, symlink_policy, excludes, result)

    to_hash: list[tuple[str, str]] = []
    for cand in candidates:
        cached = (cache or {}).get(cand.rel)
        if (
            cached is not None
            and cached.get("size") == cand.size
            and cached.get("mtime_ns") == cand.mtime_ns
            and isinstance(cached.get("sha256"), str)
        ):
            result.entries[cand.rel] = {
                "type": "file",
                "sha256": cached["sha256"],
                "size": cand.size,
                "mtime_ns": cand.mtime_ns,
            }
            result.cache_hits += 1
        else:
            to_hash.append((cand.rel, cand.full))

    if to_hash:
        effective = workers if workers > 0 else (os.cpu_count() or 1)
        if effective > 1 and len(to_hash) > 1:
            with ProcessPoolExecutor(max_workers=min(effective, len(to_hash))) as pool:
                outcomes = list(pool.map(_hash_task, to_hash))
        else:
            outcomes = [_hash_task(task) for task in to_hash]
        for rel, entry, error in outcomes:
            if error is not None:
                result.errors.append(ScanError(**error))
            elif entry is not None:
                result.entries[rel] = entry
                result.hashed += 1

    result.entries = dict(sorted(result.entries.items()))
    result.errors.sort(key=lambda e: e.path)
    return result


def scan(directory: str, ignores: Sequence[str] = DEFAULT_IGNORES) -> dict[str, str]:
    """Map every file under ``directory`` (relative path) to its SHA-256.

    Backwards-compatible simple API; use :func:`scan_detailed` for
    errors, caching, parallelism, and symlink policy control.
    """
    return scan_detailed(directory, ignores=ignores).hashes


# --------------------------------------------------------------------------
# Diffing
# --------------------------------------------------------------------------

def diff(baseline: dict[str, str], current: dict[str, str]) -> dict[str, list[str]]:
    """Compare two path->hash maps. Returns added/modified/deleted lists."""
    return {
        "added": sorted(set(current) - set(baseline)),
        "deleted": sorted(set(baseline) - set(current)),
        "modified": sorted(
            p for p in set(baseline) & set(current) if baseline[p] != current[p]
        ),
    }


def diff_entries(
    baseline: dict[str, dict[str, Any]], current: dict[str, dict[str, Any]]
) -> dict[str, list[str]]:
    """Compare baseline/current entry maps. A path is modified when its
    content hash, type, or symlink target changed. Metadata-only changes
    (e.g. mtime touched, content identical) are intentionally not flagged."""
    modified = []
    for path in set(baseline) & set(current):
        b, c = baseline[path], current[path]
        if (
            b.get("sha256") != c.get("sha256")
            or b.get("type", "file") != c.get("type", "file")
            or b.get("target") != c.get("target")
        ):
            modified.append(path)
    return {
        "added": sorted(set(current) - set(baseline)),
        "deleted": sorted(set(baseline) - set(current)),
        "modified": sorted(modified),
    }


# --------------------------------------------------------------------------
# Baseline document, signing, cache
# --------------------------------------------------------------------------

def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_baseline(entries: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return {
        "version": BASELINE_VERSION,
        "tool": f"file-integrity-monitor {__version__}",
        "algorithm": "sha256",
        "created_at": _utc_now(),
        "entries": entries,
    }


def load_baseline(path: str) -> dict[str, Any]:
    """Load a baseline document. Accepts the legacy v1 flat
    ``{path: hash}`` format and normalizes it to v2 entries."""
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except FileNotFoundError:
        raise FimError(f"baseline not found: {path}")
    except json.JSONDecodeError as exc:
        raise FimError(f"baseline is not valid JSON ({path}): {exc}")
    if not isinstance(doc, dict):
        raise FimError(f"baseline has unexpected format: {path}")
    if "entries" not in doc:
        # Legacy v1: flat path -> hash map.
        if not all(isinstance(v, str) for v in doc.values()):
            raise FimError(f"baseline has unexpected format: {path}")
        return {
            "version": 1,
            "algorithm": "sha256",
            "created_at": None,
            "entries": {p: {"type": "file", "sha256": h} for p, h in doc.items()},
        }
    if not isinstance(doc["entries"], dict):
        raise FimError(f"baseline entries have unexpected format: {path}")
    return doc


def _canonical_payload(doc: dict[str, Any]) -> bytes:
    """Deterministic bytes covered by the signature: everything except the
    signature itself, serialized with sorted keys and no whitespace."""
    payload = {k: v for k, v in doc.items() if k != "signature"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_document(doc: dict[str, Any], key: bytes) -> dict[str, Any]:
    signature = hmac.new(key, _canonical_payload(doc), hashlib.sha256).hexdigest()
    doc["signature"] = {"algorithm": "HMAC-SHA256", "value": signature}
    return doc


def verify_signature(doc: dict[str, Any], key: bytes) -> bool:
    sig = doc.get("signature")
    if not isinstance(sig, dict) or sig.get("algorithm") != "HMAC-SHA256":
        return False
    expected = hmac.new(key, _canonical_payload(doc), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, str(sig.get("value", "")))


def resolve_key(
    key_file: Optional[str], key_env: Optional[str], explicit: bool
) -> Optional[bytes]:
    """Resolve the HMAC key from a file or environment variable.

    Precedence: --key-file, then the named env var (--key-env, default
    FIM_HMAC_KEY). Returns None when no key is configured and none was
    explicitly requested; raises FimError when an explicitly requested
    key source is missing/empty (fail closed, never silently unsigned).
    """
    if key_file:
        try:
            with open(key_file, "rb") as fh:
                key = fh.read().strip()
        except OSError as exc:
            raise FimError(f"cannot read key file {key_file}: {exc}")
        if not key:
            raise FimError(f"key file is empty: {key_file}")
        return key
    env_name = key_env or DEFAULT_KEY_ENV
    value = os.environ.get(env_name)
    if value:
        return value.encode("utf-8")
    if explicit:
        raise FimError(
            f"signing requested but no key found: set ${env_name} or pass --key-file"
        )
    return None


def cache_path_for(baseline_path: str) -> str:
    return baseline_path + ".cache.json"


def load_cache(path: str, key: Optional[bytes]) -> tuple[dict[str, dict[str, Any]], Optional[str]]:
    """Load the incremental cache. Returns (entries, warning).

    When a key is available the cache must carry a valid HMAC signature;
    an unsigned or tampered cache is ignored (full rehash) rather than
    trusted. Without a key the cache is unsigned and purely an
    optimization — see the README threat model.
    """
    if not os.path.exists(path):
        return {}, None
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        entries = doc["entries"]
        if not isinstance(entries, dict):
            raise ValueError("entries is not an object")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return {}, f"ignoring unreadable cache {path}: {exc}"
    if key is not None and not verify_signature(doc, key):
        return {}, f"ignoring cache {path}: signature missing or invalid (rehashing everything)"
    return entries, None


def save_cache(path: str, entries: dict[str, dict[str, Any]], key: Optional[bytes]) -> None:
    cache_entries = {
        rel: {"size": e["size"], "mtime_ns": e["mtime_ns"], "sha256": e["sha256"]}
        for rel, e in entries.items()
        if e.get("type", "file") == "file" and "size" in e and "mtime_ns" in e
    }
    doc: dict[str, Any] = {"version": 1, "updated_at": _utc_now(), "entries": cache_entries}
    if key is not None:
        sign_document(doc, key)
    _atomic_write_json(path, doc)


def _atomic_write_json(path: str, doc: dict[str, Any]) -> None:
    tmp = f"{path}.tmp{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


# --------------------------------------------------------------------------
# CLI plumbing
# --------------------------------------------------------------------------

def _collect_ignores(args: argparse.Namespace) -> list[str]:
    patterns: list[str] = list(DEFAULT_IGNORES)
    if not args.no_ignore_file:
        default_ignore = os.path.join(args.directory, IGNORE_FILENAME)
        if os.path.isfile(default_ignore):
            patterns.extend(read_ignore_file(default_ignore))
    if args.ignore_file:
        try:
            patterns.extend(read_ignore_file(args.ignore_file))
        except OSError as exc:
            raise FimError(f"cannot read ignore file {args.ignore_file}: {exc}")
    patterns.extend(args.ignore or [])
    return patterns


def _warn(args: argparse.Namespace, message: str) -> None:
    if not getattr(args, "quiet", False):
        print(f"Warning: {message}", file=sys.stderr)


def _verbose(args: argparse.Namespace, message: str) -> None:
    if getattr(args, "verbose", False):
        print(message, file=sys.stderr)


def _key_for(args: argparse.Namespace, signing_requested: bool) -> tuple[Optional[bytes], bool]:
    """Return (key, explicit) where explicit means the user asked for signing
    on the command line (flag or key source), which implies fail-closed."""
    explicit = signing_requested or bool(args.key_file) or bool(args.key_env)
    key = resolve_key(args.key_file, args.key_env, explicit=explicit)
    if key is not None and len(key) < 16:
        _warn(args, "HMAC key is shorter than 16 bytes; use `fim.py keygen` for a strong key")
    return key, explicit


def _scan_for(args: argparse.Namespace, key: Optional[bytes]) -> ScanResult:
    cache_entries: Optional[dict[str, dict[str, Any]]] = None
    if args.cache:
        cache_entries, warning = load_cache(cache_path_for(args.baseline), key)
        if warning:
            _warn(args, warning)
    result = scan_detailed(
        args.directory,
        ignores=_collect_ignores(args),
        symlink_policy=args.symlinks,
        workers=args.workers,
        cache=cache_entries,
        # The baseline and its cache never report themselves as changes,
        # even when stored inside the watched directory.
        exclude_paths=[args.baseline, cache_path_for(args.baseline)],
    )
    _verbose(
        args,
        f"Scanned {len(result.entries)} entries "
        f"({result.hashed} hashed, {result.cache_hits} cache hits, "
        f"{result.skipped_symlinks} symlinks skipped, {len(result.errors)} errors)",
    )
    return result


def _update_cache(args: argparse.Namespace, result: ScanResult, key: Optional[bytes]) -> None:
    if not args.cache:
        return
    try:
        save_cache(cache_path_for(args.baseline), result.entries, key)
    except OSError as exc:
        _warn(args, f"could not write cache: {exc}")


def _print_errors(errors: list[ScanError]) -> None:
    for err in errors:
        print(f"ERROR    {err.path}: {err.kind}: {err.message}", file=sys.stderr)


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def cmd_baseline(args: argparse.Namespace) -> int:
    key, _ = _key_for(args, signing_requested=args.sign)
    result = _scan_for(args, key)
    if result.errors and not args.allow_errors:
        _print_errors(result.errors)
        print(
            f"Refusing to write an incomplete baseline ({len(result.errors)} scan errors). "
            "Fix them or pass --allow-errors.",
            file=sys.stderr,
        )
        return EXIT_ERROR
    doc = build_baseline(result.entries)
    signed = False
    if args.sign:
        assert key is not None  # _key_for raised otherwise
        sign_document(doc, key)
        signed = True
    _atomic_write_json(args.baseline, doc)
    _update_cache(args, result, key)
    if args.json_output:
        print(json.dumps({
            "status": "baseline-written",
            "directory": args.directory,
            "baseline": args.baseline,
            "files": len(result.entries),
            "signed": signed,
            "errors": [e.to_dict() for e in result.errors],
            "summary": {"hashed": result.hashed, "cache_hits": result.cache_hits},
        }, indent=2))
    elif not args.quiet:
        suffix = " (HMAC-SHA256 signed)" if signed else ""
        print(f"Baseline written: {len(result.entries)} files -> {args.baseline}{suffix}")
        if result.errors:
            _print_errors(result.errors)
    return EXIT_ERROR if result.errors else EXIT_CLEAN


def perform_verify(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    """Run one verification. Returns (report, exit_code); prints nothing.

    Signature failures raise FimError (exit 2, fail closed) before any
    scanning happens, so a tampered baseline can never produce a
    reassuring "clean" result.
    """
    key, explicit_key = _key_for(args, signing_requested=args.require_signature)
    doc = load_baseline(args.baseline)
    signature_present = isinstance(doc.get("signature"), dict)
    signature_verified = False
    require = args.require_signature or explicit_key
    if require and not signature_present:
        raise FimError(
            "baseline has no signature but signing is required; refusing to verify"
        )
    if signature_present:
        if key is not None:
            if not verify_signature(doc, key):
                raise FimError(
                    "baseline signature is INVALID — the baseline was modified "
                    "after signing or the key is wrong; refusing to verify"
                )
            signature_verified = True
        elif require:
            raise FimError("baseline is signed but no key is available to verify it")
        else:
            _warn(args, "baseline is signed but no key was provided; signature not checked")

    result = _scan_for(args, key)
    # Paths that could not be scanned are *unknown*, not deleted: exclude
    # them from the diff so an unreadable file is never misreported.
    error_paths = {e.path for e in result.errors}
    baseline_entries = {
        p: e for p, e in doc["entries"].items() if p not in error_paths
    }
    changes = diff_entries(baseline_entries, result.entries)
    total = sum(len(v) for v in changes.values())
    _update_cache(args, result, key)

    if result.errors and not args.allow_errors:
        status, code = "incomplete", EXIT_ERROR
    elif total:
        status, code = "changes", EXIT_CHANGES
    else:
        status, code = "clean", EXIT_CLEAN

    report = {
        "status": status,
        "directory": args.directory,
        "baseline": args.baseline,
        "checked_at": _utc_now(),
        "signature": {"present": signature_present, "verified": signature_verified},
        "summary": {
            "files_checked": len(result.entries),
            "added": len(changes["added"]),
            "modified": len(changes["modified"]),
            "deleted": len(changes["deleted"]),
            "errors": len(result.errors),
            "total_changes": total,
            "hashed": result.hashed,
            "cache_hits": result.cache_hits,
        },
        "changes": changes,
        "errors": [e.to_dict() for e in result.errors],
    }
    return report, code


def _print_verify_report(args: argparse.Namespace, report: dict[str, Any]) -> None:
    if args.json_output:
        print(json.dumps(report, indent=2))
        return
    if report["errors"]:
        _print_errors([ScanError(**e) for e in report["errors"]])
    if args.quiet:
        return
    total = report["summary"]["total_changes"]
    if total == 0 and not report["errors"]:
        print("OK: no changes detected.")
        return
    for kind in ("added", "modified", "deleted"):
        for path in report["changes"][kind]:
            print(f"{kind.upper():8s} {path}")
    if total:
        print(f"{total} change(s) detected.")
    if report["errors"]:
        print(
            f"{len(report['errors'])} path(s) could not be scanned; "
            "verification is incomplete.",
            file=sys.stderr,
        )


def cmd_verify(args: argparse.Namespace) -> int:
    report, code = perform_verify(args)
    _print_verify_report(args, report)
    return code


def watch_loop(
    args: argparse.Namespace,
    iterations: Optional[int] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    emit: Callable[[str], None] = print,
) -> int:
    """Poll-verify on an interval, emitting a timestamped line whenever the
    change state differs from the previous check (plus the first check).

    ``iterations`` bounds the loop (used by tests and demos); None polls
    until Ctrl-C, which is handled cleanly and returns 0. A finite run
    returns the last verification exit code.
    """
    previous_state: Optional[str] = None
    last_code = EXIT_CLEAN
    count = 0
    try:
        while iterations is None or count < iterations:
            count += 1
            report, last_code = perform_verify(args)
            state = json.dumps(
                {"changes": report["changes"], "errors": report["errors"]}, sort_keys=True
            )
            if state != previous_state or args.verbose:
                stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                if args.json_output:
                    emit(json.dumps(report))
                elif report["summary"]["total_changes"] == 0 and not report["errors"]:
                    emit(f"[{stamp}] OK: no changes detected.")
                else:
                    details = ", ".join(
                        f"{kind} {path}"
                        for kind in ("added", "modified", "deleted")
                        for path in report["changes"][kind]
                    )
                    errors = (
                        f"; {len(report['errors'])} scan error(s)" if report["errors"] else ""
                    )
                    emit(
                        f"[{stamp}] {report['summary']['total_changes']} change(s): "
                        f"{details}{errors}"
                    )
                previous_state = state
            if iterations is None or count < iterations:
                sleep_fn(args.interval)
    except KeyboardInterrupt:
        emit("Watch stopped.")
        return EXIT_CLEAN
    return last_code


def cmd_watch(args: argparse.Namespace) -> int:
    if args.interval <= 0:
        raise FimError("--interval must be positive")
    if not args.quiet and not args.json_output:
        print(
            f"Watching {args.directory} every {args.interval:g}s against "
            f"{args.baseline} (Ctrl-C to stop)",
            file=sys.stderr,
        )
    return watch_loop(args, iterations=args.iterations)


def cmd_keygen(args: argparse.Namespace) -> int:
    if os.path.exists(args.keyfile) and not args.force:
        raise FimError(f"{args.keyfile} already exists; pass --force to overwrite")
    key = secrets.token_hex(32)  # 256 bits of entropy
    fd = os.open(args.keyfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (key + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    try:
        os.chmod(args.keyfile, 0o600)
    except OSError:
        pass  # e.g. filesystems without POSIX permissions
    if not args.quiet:
        print(f"HMAC key written to {args.keyfile} (permissions 0600). Keep it secret and "
              "store it separately from the baseline.")
    return EXIT_CLEAN


# --------------------------------------------------------------------------
# Argument parsing
# --------------------------------------------------------------------------

def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("directory", help="directory tree to monitor")
    parser.add_argument("baseline", help="baseline JSON file")
    parser.add_argument("--ignore", action="append", metavar="PATTERN",
                        help="extra ignore glob (repeatable); prefix with ! to un-ignore")
    parser.add_argument("--ignore-file", metavar="PATH",
                        help=f"file of ignore patterns (default: <directory>/{IGNORE_FILENAME} if present)")
    parser.add_argument("--no-ignore-file", action="store_true",
                        help=f"do not auto-load <directory>/{IGNORE_FILENAME}")
    parser.add_argument("--symlinks", choices=("record", "skip", "follow"), default="record",
                        help="record: hash the link target path (default); "
                             "skip: ignore symlinks; follow: hash target contents")
    parser.add_argument("--workers", type=int, default=1, metavar="N",
                        help="parallel hashing processes (default 1; 0 = one per CPU)")
    parser.add_argument("--cache", action=argparse.BooleanOptionalAction, default=True,
                        help="incremental cache next to the baseline (default on; "
                             "--no-cache forces a full rehash)")
    parser.add_argument("--key-file", metavar="PATH", help="file containing the HMAC key")
    parser.add_argument("--key-env", metavar="VAR",
                        help=f"environment variable holding the HMAC key (default {DEFAULT_KEY_ENV})")
    parser.add_argument("--allow-errors", action="store_true",
                        help="proceed despite unreadable/unstable paths (default: exit 2)")
    parser.add_argument("-q", "--quiet", action="store_true", help="suppress normal output")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="print scan statistics to stderr")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fim",
        description="File integrity monitor: SHA-256 baselines with optional "
                    "HMAC signing, parallel hashing, and watch mode.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("baseline", help="record a baseline of the directory")
    _add_common(p)
    p.add_argument("--sign", action="store_true",
                   help="HMAC-SHA256 sign the baseline (key via --key-file or $FIM_HMAC_KEY)")
    p.add_argument("--json", dest="json_output", action="store_true",
                   help="machine-readable JSON report")
    p.set_defaults(func=cmd_baseline)

    p = sub.add_parser("verify", help="verify the directory against a baseline")
    _add_common(p)
    p.add_argument("--require-signature", action="store_true",
                   help="fail closed (exit 2) unless the baseline signature verifies")
    p.add_argument("--json", dest="json_output", action="store_true",
                   help="machine-readable JSON report")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("watch", help="poll-verify repeatedly and report changes")
    _add_common(p)
    p.add_argument("--require-signature", action="store_true",
                   help="fail closed (exit 2) unless the baseline signature verifies")
    p.add_argument("--json", dest="json_output", action="store_true",
                   help="emit one JSON report per state change")
    p.add_argument("--interval", type=float, default=5.0, metavar="SECONDS",
                   help="polling interval (default 5)")
    p.add_argument("--iterations", type=int, default=None, metavar="N",
                   help="stop after N checks (default: until Ctrl-C)")
    p.set_defaults(func=cmd_watch)

    p = sub.add_parser("keygen", help="generate a random HMAC key file (0600)")
    p.add_argument("keyfile", help="path to write the key to")
    p.add_argument("--force", action="store_true", help="overwrite an existing key file")
    p.add_argument("-q", "--quiet", action="store_true", help="suppress normal output")
    p.set_defaults(func=cmd_keygen)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "directory", None) is not None and not os.path.isdir(args.directory):
        print(f"Not a directory: {args.directory}", file=sys.stderr)
        return EXIT_ERROR
    if getattr(args, "workers", 1) < 0:
        print("--workers must be >= 0", file=sys.stderr)
        return EXIT_ERROR
    try:
        return int(args.func(args))
    except FimError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except BrokenPipeError:
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
