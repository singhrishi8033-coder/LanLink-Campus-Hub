# LanLink v1.2 — Security Review (self-assessment)

Scope: server (`src/`), web app, build scripts. Method: code review plus the automated suites in `test/` (128 checks, all passing at release). This is a **self-assessment, not an independent penetration test**.

## Fixed since v1.0
| Area | v1.0 problem | v1.1 |
|---|---|---|
| Admin lockout | Anyone could lock ADMIN01 by failing logins | Lock keyed by account **and IP**; victim on another IP unaffected (tested) |
| Default admin | Fixed `Admin@123` | Random one-time password, forced change; legacy default detected and forced to change |
| Hashing | PBKDF2 65,536 iterations, hashing under locks | PBKDF2-SHA256 600k, outside locks, constant-time unknown-user path, old hashes upgraded at login |
| Slow clients | Unbounded headers; a thread per long-poll | 8 KB line / 64 headers / 32 KB / 10 s deadline; parked long-polls; per-IP cap; bounded queue |
| Vault | Plaintext temp files, key beside data, I/O under global lock | Chunked AES-GCM (LLV2), no plaintext temp, key in `keys/` (optional passphrase), I/O outside locks, hub-wide cap |
| Audit | Unkeyed SHA-256 chain (forgeable, truncation undetected) | Keyed HMAC chain + signed head anchor |
| Tokens in URLs | `?token=` for downloads | Header only; 90 s IP-bound download tickets |
| CORS | `*` | None (same-origin) |
| Misc | Verbose 500s, path handling | Generic 500s, canonical-path static serving, honeypot paths, split read/write rate limits |
| Account | No 2FA, no password change | TOTP (RFC 6238 vector tested), change-password, session revoke |

## Verified by tests
Lockout isolation; IP-bound tokens; RBAC; RFC 6238 vector and replay guard; audit edit, truncation and forged-chain detection; ticket IP binding; 431/411/405 handling; no CORS header; `?token=` rejected; forced-change guard; renamed executables rejected over HTTP; multi-chunk encryption, chunk truncation/reorder detection; no plaintext on disk; stalled upload not blocking others; 12 parked long-polls on a 4-thread pool not blocking requests.

## v1.2 additions
- 1 GB uploads: verified by streaming a 600 MB file through a server limited to 96 MB of heap and downloading it back byte-identical. Limits: 4 simultaneous uploads, 20 KB/s minimum after 60 s, 256 MB disk reserve.
- Custom themes are colour values only, matched against strict patterns (no `url()`, no unknown keys, no CSS injection, contrast ≥ 3:1); 15 automated checks plus a headless-browser run.

## Not verified / residual risk
- If a client declares more than 1 GB, or the server rejects a file after it has started sending, the connection may be closed before the error is read (the browser then shows a network error). The web app checks the size first to avoid this.
- Very large uploads were tested on loopback only, not over real Wi-Fi.
- User-enumeration timing equalisation comes from code design; it was **not measured**.
- Android app and PowerShell/.bat scripts: untested.
- The web UI was smoke-tested in headless Chromium (login, post, poll, upload/download, 2FA setup, forced password change); the OTP login prompt, edit, drag-drop and CSV export were not exercised in a browser.
- Distributed guessing from many IPs; physical/host compromise; a malicious admin; HTTP without TLS.
- Uploaded files are type-checked by extension and signature only (no malware scanning).
- A rejected large upload may be cut off before the client reads the error (the server stops reading the body).
