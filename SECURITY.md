# Security notes

This is a portfolio/learning project, not a hardened security product.
The README's threat-model section describes exactly what it does and
does not protect against. In short:

- A signed baseline detects tampering with the baseline **only if** the
  HMAC key is kept secret and stored separately from the baseline.
- The incremental cache trades integrity for speed (a same-size edit
  with a restored mtime is missed). Use `--no-cache` for
  high-assurance verification.
- It detects changes at verify/watch time; it cannot prevent them.

If you find a bug in the signing or verification logic, please open an
issue describing it (no real keys or baselines, please).
