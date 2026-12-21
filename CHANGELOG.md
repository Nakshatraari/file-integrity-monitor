# Changelog

## 1.0.0

- HMAC-SHA256 signed baselines (`--sign`, `--require-signature`, `keygen`);
  verification fails closed on missing/invalid signatures.
- Parallel hashing with `--workers` (process pool) and an incremental
  size+mtime cache next to the baseline (`--no-cache` to force rehash).
  The cache is HMAC-signed whenever a key is configured.
- `watch` command: polling verification with timestamped, de-duplicated
  change reports and clean Ctrl-C handling.
- Symlink policies (`--symlinks record|skip|follow`), directory-cycle
  detection, and per-path error collection (unreadable/unstable files are
  reported, never crash the scan, and are never misreported as deleted).
- `.fimignore` support with negation, plus `--ignore` / `--ignore-file`.
- Machine-readable `--json` reports, `--quiet` / `--verbose` modes.
- Baseline format v2 (entries with type/size/mtime, atomic writes);
  legacy flat v1 baselines still verify.
- Packaging (`pyproject.toml`, `fim` console entry point), CI across
  Python 3.10–3.12 on Linux and Windows, benchmark script.

## 0.1.0

- Initial version: SHA-256 baseline/verify CLI with exit codes 0/1/2.
