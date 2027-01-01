# Scanner Engine Module Specification
- Executes 13+ URL-based security tools and passive checks via `apps/scanner/scanner.py` and `securescope_scanner`.
- Includes same-origin bounded Website Page Crawler (up to 10 internal pages).
- Supports isolated single-tool re-testing (`--only-tool`) and records `tool_executions` & `tool_execution_attempts`.
