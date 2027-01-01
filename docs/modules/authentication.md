# Authentication Module Specification
- Local development single-user mode (`NODE_ENV !== 'production'`).
- Production mode fails closed (`401 UNAUTHORIZED`) requiring session cookie/Bearer token.
- Password resets store SHA-256 token hashes with 30s rate limiting and never expose tokens in API responses.
- MFA uses RFC 6238 TOTP verification (`/mfa/enroll`, `/mfa/verify`).
