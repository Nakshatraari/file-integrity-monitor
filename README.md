# File Integrity Monitor

A dependency-free Python CLI that detects file tampering: it records a
**SHA-256 baseline** of a directory tree, optionally **HMAC-signs** the
baseline so tampering with the baseline itself is caught, and later
verifies the tree — reporting added, modified, and deleted files with
script-friendly exit codes.

Built as a portfolio project to explore applied cryptography, systems
programming, and defensive tooling. It is a local tool, **not a deployed
product**, and it makes no claims beyond what the tests demonstrate.

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)
![Tests: 34](https://img.shields.io/badge/tests-34-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

## Why

"Has anything in this directory changed since I last trusted it?" comes
up everywhere: verifying a release artifact, checking a web root for
defacement, auditing config files on a server, or confirming a backup
restore is intact. Comparing timestamps or file sizes is not enough —
an attacker (or a buggy deploy script) can preserve both. Content
hashing answers the question properly, and signing the baseline closes
the obvious loophole: *what stops someone from just editing the
baseline to match their modified files?*

## Features

- **Signed baselines** — HMAC-SHA256 over a canonical serialization of
  the baseline; verification **fails closed** (exit 2) on a missing or
  invalid signature when signing is required. Key via `--key-file`,
  `$FIM_HMAC_KEY`, or generated with `fim.py keygen` (256-bit, `0600`).
- **Parallel hashing** — `--workers N` fans hashing out to a process
  pool (hashing is CPU-bound; threads would fight the GIL).
- **Incremental cache** — unchanged files (same size + mtime) skip
  rehashing on repeat verifies; the cache is HMAC-signed whenever a key
  is configured, and a tampered cache is ignored, never trusted.
  `--no-cache` forces a full rehash for high-assurance checks.
- **Watch mode** — polling verification with timestamped,
  de-duplicated change reports and clean Ctrl-C handling.
- **Robust scanning** — symlink policies (`record` / `skip` / `follow`),
  directory-cycle detection, unreadable and mid-scan-changing files are
  collected as errors instead of crashing (and are never misreported as
  "deleted").
- **Ignore rules** — `.fimignore` in the monitored directory plus
  `--ignore` / `--ignore-file`, with `!` negation (see
  [`.fimignore.example`](.fimignore.example)).
- **Machine-readable output** — `--json` reports for CI/cron,
  `--quiet` / `--verbose` modes, stable exit codes: `0` clean,
  `1` changes, `2` error/incomplete.
- **Zero dependencies** — Python 3.10+ standard library only.

## Quickstart

No install needed:

```bash
python3 fim.py baseline ./site baseline.json          # record known-good state
python3 fim.py verify   ./site baseline.json          # check later
echo $?                                               # 0 clean / 1 changes / 2 error
```

Or install the `fim` command:

```bash
pip install .
fim --help
```

### Signed workflow (recommended)

```bash
python3 fim.py keygen fim.key                                          # keep this secret, store separately
python3 fim.py baseline ./site baseline.json --sign --key-file fim.key
python3 fim.py verify   ./site baseline.json --require-signature --key-file fim.key
```

Real output from a demo tree (`index.html`, `assets/style.css`, `VERSION`):

```console
$ python3 fim.py keygen fim.key
HMAC key written to fim.key (permissions 0600). Keep it secret and store it separately from the baseline.

$ python3 fim.py baseline site baseline.json --sign --key-file fim.key
Baseline written: 3 files -> baseline.json (HMAC-SHA256 signed)

$ python3 fim.py verify site baseline.json --require-signature --key-file fim.key
OK: no changes detected.

# ... someone defaces the homepage ...
$ python3 fim.py verify site baseline.json --require-signature --key-file fim.key
MODIFIED index.html
1 change(s) detected.        # exit code 1

# ... so they rewrite the hash inside baseline.json to cover their tracks ...
$ python3 fim.py verify site baseline.json --require-signature --key-file fim.key
Error: baseline signature is INVALID — the baseline was modified after signing or the key is wrong; refusing to verify
                              # exit code 2 — fails closed, never prints "OK"
```

### JSON report (for CI / cron)

```bash
python3 fim.py verify ./site baseline.json --require-signature --key-file fim.key --json
```

```json
{
  "status": "changes",
  "directory": "site",
  "baseline": "baseline.json",
  "checked_at": "2026-12-21T00:00:36Z",
  "signature": { "present": true, "verified": true },
  "summary": {
    "files_checked": 3, "added": 1, "modified": 0, "deleted": 1,
    "errors": 0, "total_changes": 2, "hashed": 1, "cache_hits": 2
  },
  "changes": { "added": ["extra.txt"], "deleted": ["VERSION"], "modified": [] },
  "errors": []
}
```

### Watch mode

```console
$ python3 fim.py watch site baseline.json --require-signature --key-file fim.key --interval 5
Watching site every 5s against baseline.json (Ctrl-C to stop)
[2026-12-21 00:00:36] OK: no changes detected.
[2026-12-21 00:00:37] 1 change(s): modified assets/style.css
```

Watch only prints when the state *changes* (plus the first check), so a
long-running watch doesn't spam identical lines.

## Threat model

**Protected against** (with a signed baseline and a secret key stored
separately from it):

- Files added, modified, or deleted after the baseline was taken —
  including edits that preserve file size and timestamps (with
  `--no-cache`; see the cache trade-off below).
- Tampering with the baseline itself: editing entries, stripping the
  signature, or verifying with the wrong key all fail closed.
- Symlink retargeting (default `record` policy hashes the link target).
- Cache poisoning: when a key is configured, an unsigned/tampered cache
  is detected and ignored.

**Not protected against:**

- An attacker who obtains the HMAC key — HMAC is symmetric, so anyone
  who can verify can also forge. (Asymmetric signatures would fix this
  at the cost of key-management complexity; see Design decisions.)
- An attacker with write access who simply deletes the baseline/key or
  stops the tool from running. Detection is not prevention.
- Changes that happen and are reverted between checks. Watch mode
  narrows the window; it is polling, not filesystem-event monitoring.
- **Cache trade-off:** with the incremental cache on (the default), a
  same-size edit with the mtime restored is missed, because the file is
  never re-read. This is tested and documented behavior, not a bug —
  use `--no-cache` when integrity matters more than speed.

## Architecture

```mermaid
flowchart LR
    subgraph CLI["fim.py — CLI (argparse)"]
        B[baseline]
        V[verify]
        W[watch]
        K[keygen]
    end
    B --> S[Scanner]
    V --> S
    W --> V
    S -->|"walk + ignore rules<br/>symlink policy"| C[Candidates]
    C -->|"size+mtime match"| CACHE[(Incremental cache<br/>HMAC-signed if key set)]
    C -->|"hash (1..N processes)"| H[SHA-256<br/>64 KiB chunks]
    H --> E[Entries]
    CACHE --> E
    E --> D[Diff vs baseline]
    BASE[(baseline.json<br/>+ HMAC signature)] -->|"verify signature<br/>first — fail closed"| D
    D --> R[Report<br/>text / JSON, exit 0/1/2]
```

Key components, all in one readable module (`fim.py`):

| Component | Responsibility |
|---|---|
| `scan_detailed()` | Tree walk, ignore matching, symlink policy, cache lookup, parallel hashing, error collection |
| `_hash_task()` | Hash one file; stat-before/stat-after detects mid-scan changes. Top-level so the process pool can pickle it |
| `diff_entries()` | Pure function: added/modified/deleted from two entry maps |
| `sign_document()` / `verify_signature()` | HMAC-SHA256 over canonical JSON (sorted keys, no whitespace), constant-time compare |
| `load_cache()` / `save_cache()` | Incremental cache with signature checking |
| `perform_verify()` | One verification → `(report, exit_code)`; signature checked before scanning |
| `watch_loop()` | Polling with state de-duplication; injectable sleep/emit for tests |

Baselines are written atomically (temp file + `os.replace`) so a crash
mid-write can't leave a corrupt baseline. Relative paths are stored
POSIX-style, so a baseline created on one OS verifies on another.
Legacy flat `{path: hash}` baselines from v0.1 still verify.

## Design decisions

- **SHA-256 over size/mtime:** an attacker can preserve size and
  timestamps; a cryptographic hash changes if one byte changes. MD5/SHA-1
  were rejected — both have practical collision attacks.
- **Chunked streaming reads (64 KiB):** memory use is O(1) regardless of
  file size; the bottleneck is disk I/O, then CPU per byte hashed.
- **Process pool over threads:** hashing is CPU-bound, so threads would
  contend on the GIL. Processes cost startup/pickling overhead, which is
  why `--workers` defaults to 1 and parallelism is opt-in — it pays off
  on many/large files, not small trees (see Benchmarks).
- **HMAC over public-key signatures:** one symmetric key is far simpler
  to generate, store, and explain, and fits the single-owner use case
  ("I verify my own baseline"). The cost: verifiers can forge. If
  multiple parties needed to verify without signing power, Ed25519
  would be the upgrade path.
- **Canonical JSON for signing:** the signature covers a deterministic
  serialization (sorted keys, fixed separators, everything except the
  signature field), so reformatting the file doesn't break verification
  but changing any value does. Comparison uses `hmac.compare_digest`
  to avoid timing leaks.
- **Fail closed everywhere:** signing requested but no key → error, not
  a silently unsigned baseline. Signature invalid → refuse to verify
  rather than print a reassuring "OK". Incomplete scan (unreadable
  files) → exit 2, and baselines refuse to be written incomplete unless
  `--allow-errors` is explicit.
- **Errors are data, not crashes:** one unreadable file shouldn't abort
  a 10,000-file scan — but it also must not be reported as "deleted,"
  so errored paths are excluded from the diff and surfaced separately.

## Benchmarks

```bash
python3 benchmarks/benchmark.py --files 200 --size-kb 256 --workers 4
```

Example run on the development machine (4 CPUs, Python 3.12; your
numbers will differ — disk and page cache dominate):

```console
sequential (workers=1)                   0.049s   (200 hashed, 0 cache hits)
parallel   (workers=4)                   0.039s   (200 hashed, 0 cache hits)
incremental (warm cache)                 0.002s   (0 hashed, 200 cache hits)

Parallel speedup vs sequential: 1.26x
Warm-cache speedup vs sequential: 21.34x
```

Honest reading: at this scale everything is page-cache-resident, so
parallelism gains little; the cache is the big win for repeat verifies,
at the documented integrity trade-off.

## Testing

```bash
python3 -m unittest discover -s tests -v
```

34 tests, standard-library `unittest`, no network. Coverage highlights:
signing tamper cases (edited entries, stripped signature, wrong key,
explicit-key-implies-required), cache correctness *and* its documented
miss case, signed-cache poisoning, all three symlink policies, error
collection (permission, broken link, mid-scan mutation), incomplete-scan
exit codes, `.fimignore` negation, JSON report shape, parallel vs
sequential equivalence, watch state de-duplication and Ctrl-C handling,
legacy baseline compatibility, and CLI exit-code round-trips. CI runs
the suite on Python 3.10–3.12, Linux and Windows, plus a signed
tamper-detection smoke test.

## Usage reference

```text
fim.py baseline <dir> <baseline.json> [--sign] [options]
fim.py verify   <dir> <baseline.json> [--require-signature] [--json] [options]
fim.py watch    <dir> <baseline.json> [--interval SECONDS] [--iterations N] [options]
fim.py keygen   <key-file> [--force]

Common options:
  --key-file PATH        file containing the HMAC key
  --key-env VAR          env var holding the key (default FIM_HMAC_KEY)
  --workers N            parallel hashing processes (0 = one per CPU)
  --cache / --no-cache   incremental cache (default on)
  --symlinks POLICY      record (default) | skip | follow
  --ignore PATTERN       extra ignore glob, repeatable (! negates)
  --ignore-file PATH     ignore patterns file (default: <dir>/.fimignore)
  --allow-errors         proceed despite unreadable/unstable paths
  -q / -v                quiet / verbose (scan stats to stderr)
```

Exit codes: `0` clean/success · `1` changes detected · `2` usage, I/O,
signature, or incomplete-scan error. That makes it compose with cron
and CI: alert on non-zero, parse `--json` for details.

## Limitations & future work

- Polling watch mode; filesystem events (inotify/FSEvents) would be
  lower-latency but platform-specific.
- Symmetric HMAC only; Ed25519 signing would separate sign/verify power.
- No extended-attribute, ownership, or permission monitoring — content
  and symlink targets only.
- Single-module design is deliberate for readability; a larger tool
  would split scanner/crypto/reporting into a package.

## Interview talking points

- Why content hashing beats mtime/size, and why SHA-256 over MD5/SHA-1.
- The baseline-tampering loophole and how HMAC + fail-closed
  verification closes it; canonical serialization; constant-time compare.
- HMAC vs asymmetric signatures: who can forge, key management cost.
- Process pool vs threads for CPU-bound hashing (GIL), and why
  parallelism is opt-in (pickling/startup overhead vs file size).
- The cache speed/integrity trade-off, including the exact attack it
  permits and how signed caches limit cache poisoning.
- Designing for failure: error collection vs crashing, "unknown ≠
  deleted," atomic baseline writes, exit-code contract for automation.

Questions to be able to answer before putting this on a resume:

1. Walk through what happens, step by step, on `verify --require-signature`.
2. What exactly does the HMAC cover, and why must serialization be canonical?
3. A file is renamed but unchanged — what does the report say, and why?
4. How would you verify a 100 GB tree quickly? Where does time actually go?
5. What breaks if the key file sits next to the baseline on the same disk?
6. Why can an unreadable file not simply be reported as deleted?

## Resume bullets (truthful)

- Built a dependency-free Python file-integrity monitor (SHA-256
  baselines, HMAC-signed with fail-closed verification) with parallel
  process-pool hashing, an incremental signed cache, symlink policies,
  watch mode, and JSON reporting for CI/cron automation.
- Wrote 34 unit tests covering signature-tamper, cache-poisoning,
  symlink, and error-handling cases; CI across Python 3.10–3.12 on
  Linux/Windows.

## License

MIT — see [LICENSE](LICENSE).
