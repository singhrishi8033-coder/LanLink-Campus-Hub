# Changelog

## 1.2.0.0
- Max file size raised from 50 MB to **1 GB** (per-user quota default 2 GB, hub quota 20 GB). Safeguards: 4 concurrent uploads hub-wide (503 when busy), minimum upload speed, free-disk reserve, client-side size check, thumbnails only for images ≤ 8 MB.
- **Themes:** 8 built-ins and user-uploaded JSON themes (validated; colours only; stored per device). Replaces the old light/dark toggle.

## 1.1.0.0 — Hardened
Security: lockout per account+IP, random first-run admin password, PBKDF2 600k, header limits, parked long-polls, per-IP cap, chunked streaming vault (LLV2), key moved to `keys/`, keyed HMAC audit chain with signed anchor, download tickets, atomic persistence, hub-wide quota, invite code, display-name rules, room PIN cap, no CORS, honeypots, generic errors.
Features: TOTP 2FA, change password, message edit, @mentions, unread badges, polls/RSVP, admin security dashboard, upload progress/drag-drop/expiry, UDP discovery.
Android (untested): multi-file chooser, offline overlay, same-host lock, cert pinning (TOFU), discovery button, backup disabled.
Tests: 128 checks in four suites; CI workflow.
Docs: corrected v1.0 overclaims (its "36/36 tests" were `main()` programs, a signed APK was not shipped, and the UI does use escaped `innerHTML`).
