# Secure Scope & Authorization Module Specification
- Canonicalizes URLs, rejects embedded credentials, enforces allowed hosts/paths/exclusions.
- Blocks loopback, RFC1918 private, link-local, cloud metadata (`169.254.169.254`), and unsafe NAT64 (`64:ff9b::/96`) destinations.
