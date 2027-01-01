# Threat Model & Security Controls

- **SSRF & DNS Rebinding Protection**: `scopePolicy.ts` + `scanner.py` block loopback, RFC1918 private, link-local, cloud metadata (`169.254.169.254`), embedded credentials, and unsafe NAT64 (`64:ff9b::/96` wrapping private IPv4).
- **Auth & Secrets**: Production `requireAuth` fails closed (`401`); `/forgot-password` stores SHA-256 token hashes and never returns tokens; `/mfa/verify` enforces RFC 6238 TOTP.
- **No Shell Injection**: External scanner tools execute via `subprocess.run(..., shell=False)` / `execFile` argument arrays.
- **Evidence Integrity**: Layer-1 raw outputs and Layer-2 artifacts/reports are SHA-256 hashed and stored in protected `storage/`.
