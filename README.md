# LanLink v1.2.1 — Secure Offline Campus LAN Hub

**Zero-Dependency Pure Java 17+ Real-Time Campus Chat, Noticeboard, Polls & AES-256-GCM Encrypted File Vault**  
*Built for Java Programming (`UCSE25A 302`) — B.Tech. CSE (Cyber Security), Semester III*  
**Rashtriya Raksha University (RRU), Bhopal Campus** | Guided by **Prof. Daniya Khan, Assistant Professor**

---

## Team Contributors

| # | Team Member | Role | Core Contributions |
| :-: | :--- | :--- | :--- |
| 1 | **Rishi Singh** ([@singhrishi8033-coder](https://github.com/singhrishi8033-coder)) | **Team Lead & Core Security Architect** | System architecture, zero-dependency HTTP hub, PBKDF2 auth & RBAC kernel, Smart QR LAN IP sharing, integration & final 143/143 verification |
| 2 | **Kamal Kurechiya** ([@kamalkurechiya454-stack](https://github.com/kamalkurechiya454-stack)) | **UI/UX & Client Security Engineer** | Offline PWA frontend, custom room wallpapers, 1-tap Gen-Z emoji reactions, 8 built-in + custom JSON themes, Windows 11 verification |
| 3 | **Jay Bhavsar** ([@NotJarvis09](https://github.com/NotJarvis09)) | **Secure File Vault & Crypto Engineer** | AES-256-GCM encrypted file vault, magic-byte `FileSignatureValidator`, double-extension & symlink escape defense, quotas, OpenJDK 21 verification |
| 4 | **Aaradhya Chouhan** ([@aaradhyachouhan25-beep](https://github.com/aaradhyachouhan25-beep)) | **Real-Time Engine & DoS Engineer** | Non-blocking parked HTTP long-polling (`EventBroadcaster`), thread-pool DoS protection, disappearing-message TTL sweeper, manual UI verification |
| 5 | **Neeraj Mahto** ([@Neerajcdx](https://github.com/Neerajcdx)) | **Android Client & VAPT Hardening Lead** | Companion signed Android WebView APK (`LanLink-v1.2.2.apk` with QR Scan & Deep-Link Redirect), VAPT audit, v1.2 hardening (Account+IP lockout, TOTP 2FA, LLV2 chunked vault, keyed HMAC audit, Polls/RSVP) |

---

## Key Features & Security Hardening

- **Zero External Java JARs:** Compiles and runs offline on any machine with JDK 17+ (`javac` + `java`).
- **Hardened Authentication:** PBKDF2-HMAC-SHA256 (600,000 iterations), constant-time unknown-user verification, random first-run `ADMIN01` password with forced rotation, Account+IP isolated brute-force lockout, and RFC 6238 TOTP 2FA.
- **Chunked AES-256-GCM File Vault (LLV2):** Streams files up to 1 GB in 64 KiB authenticated chunks with zero plaintext temp files, magic-byte executable blocking, double-extension & symlink rejection, per-user/hub quotas, and 90-second IP-bound download tickets.
- **Real-Time Collaboration & Offline Social UI:** Multi-room chat (`General`, `Study`, `Notice`, PIN-protected rooms), live Polls/RSVP, `@mentions`, 1-tap Gen-Z emoji reactions, custom chat wallpapers, 8 built-in + validated custom JSON themes, and Smart QR LAN sharing.
- **Tamper-Evident Audit Log & DoS Shield:** Keyed HMAC-SHA256 hash chain with signed head anchor, Admin Security Dashboard with one-click session revocation & CSV export, parked non-blocking long-polling, slow-loris 10s deadline, and per-IP connection caps.
- **Companion Android App (`LanLink-v1.2.2.apk`):** Compiled & v2/v3-signed APK featuring in-app **Scan QR**, automatic **camera QR deep-link redirect** (`Open with LanLink`), UDP **Find hub** auto-discovery, TOFU self-signed HTTPS pinning, and multi-file upload.

---

## Quick Start

### Windows (PowerShell / Command Prompt)
```powershell
cd LanLink-v1-Secure
.\run.bat
```

### Linux / macOS
```bash
cd LanLink-v1-Secure
chmod +x run.sh run-tests.sh
./run.sh
```

---

## Automated Verification (143 / 143 Checks Passing)

```powershell
cd LanLink-v1-Secure
.\run-tests.bat
node test\web\themes.test.js
```

| Test Suite | Result | Coverage |
| :--- | :---: | :--- |
| `CoreSecurityTest` | **37 / 37 PASS** | PBKDF2 600k, Account+IP lockout, RFC 6238 TOTP, IP-bound tokens, RBAC, HMAC audit chain |
| `FileServiceSecurityTest` | **31 / 31 PASS** | LLV2 AES-256-GCM chunked crypto, magic-byte & double-extension blocking, symlink guard, quotas |
| `ConcurrencyAndDoSTest` | **5 / 5 PASS** | Multi-threaded burst posts, rate limiter, disappearing-message TTL, PIN brute-force cap |
| `HttpSecurityTest` | **55 / 55 PASS** | HTTP 431/411/405 guards, no-CORS, download tickets, 12 parked long-polls, Polls, 2FA, UDP discovery |
| `test/web/themes.test.js` | **15 / 15 PASS** | 8 built-in themes, custom JSON theme sanitizer, CSS injection blocking |

---

## Project Deliverables
- Academic Project Report: [`docs/LanLink-v1.2.1-Project-Documentation.docx`](docs/LanLink-v1.2.1-Project-Documentation.docx)
- 28-Slide Team Presentation: [`docs/LanLink-v1.2.1-Team-Presentation.pptx`](docs/LanLink-v1.2.1-Team-Presentation.pptx)
- Signed Android Companion APK: [`LanLink-v1.2.2.apk`](LanLink-v1.2.2.apk)
