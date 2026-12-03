# CyberSight Security Architecture & Threat Model

## 1. Security Invariants

CyberSight is designed with defense-in-depth principles:

1. **Zero External Internet Dependencies**: Operates 100% offline; zero telemetry exfiltration, zero external CDN dependencies at runtime.
2. **Strict Filesystem Boundary**: All file operations constrained to the permitted workspace via `app/file_security.py` using canonical path validation.
3. **Argon2id Password Security**:
   - Time cost: 2
   - Memory cost: 65536 KiB (64 MiB)
   - Parallelism: 2
   - Constant-time verification on both valid and invalid usernames to prevent timing-based user enumeration.
4. **Anti-CSRF Protection**:
   - Custom session-bound CSRF token validation (`app/csrf.py`) enforced on all state-changing `POST` requests.
5. **HTTP Security Headers**:
   - `Content-Security-Policy`: Restricts scripts, styles, and image sources.
   - `X-Frame-Options`: `SAMEORIGIN` (prevents clickjacking).
   - `X-Content-Type-Options`: `nosniff`.
   - `Referrer-Policy`: `strict-origin-when-cross-origin`.
   - `Permissions-Policy`: Blocks geolocation, camera, and microphone.
6. **Input Sanitization & Injection Prevention**:
   - Regex validation on object identifiers, technique IDs, and path IDs.
   - Zero dynamic shell execution or eval based on user input.
   - JSON structured storage (immune to SQL injection).
