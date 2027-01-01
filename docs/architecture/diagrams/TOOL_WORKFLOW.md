# Secure Scope — Security Tool Execution Workflow

This document sits at the project root (`c:\Project\TOOL_WORKFLOW.md`) and explains **how every security tool works**, **what each tool tests**, and **how vulnerabilities are normalized and displayed**. Detailed Mermaid diagrams are stored in:
- [Diagrams/SYSTEM_WORKFLOW.md](file:///c:/Project/Diagrams/SYSTEM_WORKFLOW.md) (End-to-End System Workflow, Two-Layer Sequence Diagram, Authorization & SSRF Flow)
- [Diagrams/TOOLS_PROCESS_FLOW.md](file:///c:/Project/Diagrams/TOOLS_PROCESS_FLOW.md) (16-Tool Execution Order, Single-Tool Re-test Flow, Output Mapping)
- [Diagrams/DATA_AND_MODULE_FLOW.md](file:///c:/Project/Diagrams/DATA_AND_MODULE_FLOW.md) (Module Navigation Flow, Finding Lifecycle State Machine, PDF/Certificate Attestation Flow, Database ER Diagram)

---

## End-to-End Tool Execution Flow

```mermaid
flowchart TD
  A["1. User Enters URL in Websites & Scope"] --> B{"2. Authorized + Safe Target?"}
  B -->|"No / Private IP / Loopback"| X["Blocked & Logged"]
  B -->|"Yes"| C["3. Fresh Isolated Session (SS-YYYYMMDD-XXXX)"]
  C --> D["4. Python Scanner Orchestrator (scanner.py)"]

  D --> T1["dnspython + dnsx (DNS A/AAAA/TXT/MX/NS)"]
  D --> T2["testssl.sh + TLS Inspector (Protocols, Ciphers, Expiry)"]
  D --> T3["cURL / HTTP Fetch + MDN Observatory (Security Headers & Cookies)"]
  D --> T4["Wappalyzer + WhatWeb (Tech Stack Fingerprinting)"]
  D --> T5["Google Lighthouse Rubric (Mixed Content & Insecure Refs)"]
  D --> T6["Subfinder + OWASP Amass (Domain-Scoped Asset Enum)"]
  D --> T7["Nuclei (Template Checks -> JSONL)"]
  D --> T8["Wapiti (Web App Scan -> JSON, requires approval)"]
  D --> T9["Nmap (Top-100 TCP Ports, single host, requires approval)"]

  T1 & T2 & T3 & T4 & T5 & T6 & T7 & T8 & T9 --> N["5. Normalize, Deduplicate & Redact Secrets"]
  N --> L1["Layer 1: Raw Scanner JSON + SHA-256 (raw_scan_outputs)"]
  N --> L2["Layer 2: Standardized Findings + CVSS + Rank (findings)"]
  L2 --> UI["6. Display in Websites & Scope, Dashboard, Analytics & PDF Reports"]
```

---

## Tool-by-Tool Breakdown (What Each Tests & What Vulnerabilities It Shows)

| # | Tool | Mode | What It Tests | Vulnerabilities / Observations Shown |
|---|---|---|---|---|
| 1 | **Python 3 Passive Engine + cURL** | Passive | HTTP status, redirect chain, CORS (`Access-Control-Allow-Origin`), `Set-Cookie` attributes, server banners, `/.well-known/security.txt` | Permissive CORS (`CORS-WILDCARD-CREDS`), missing `Secure`/`HttpOnly`/`SameSite` cookie flags (`COOKIE-MISSING-FLAGS`), unencrypted HTTP (`HTTP-CLEARTEXT`), server banners (`INFO-TECH-BANNER`), missing `security.txt`. |
| 2 | **MDN HTTP Observatory Rubric** | Passive | HTTP security headers | Missing HSTS (`HDR-MISSING-HSTS`), missing CSP (`HDR-MISSING-CSP`), missing Clickjacking protection (`HDR-MISSING-CLICKJACKING`), missing `X-Content-Type-Options: nosniff` (`HDR-MISSING-NOSNIFF`), missing `Referrer-Policy`, missing `Permissions-Policy`. |
| 3 | **Google Lighthouse (Passive Rubric)** | Passive | HTTPS page HTML for mixed content & insecure form actions | Mixed content / `http://` asset or form references on an `https://` origin (`LH-MIXED-CONTENT`). |
| 4 | **dnspython** | Passive | `A`, `AAAA`, `TXT`, `MX`, `NS` DNS record resolution | Populates target DNS inventory and validates public IP routing before any network fetch. |
| 5 | **dnsx** | Passive | Live host & DNS response verification | Confirms live DNS resolution and fallback `dnsx` records. |
| 6 | **Subfinder** | Passive | Domain-scoped passive subdomain discovery | Discovered subdomains under the root domain (`EXT-SUBFINDER-ENUM`) to highlight shadow/unmonitored assets. |
| 7 | **OWASP Amass** | Passive | Bounded passive external asset mapping | Mapped external domain assets (`EXT-AMASS-ENUM`). |
| 8 | **Wappalyzer & WhatWeb** | Passive | Headers, HTML meta/scripts, CDN/WAF, framework & server signatures | Detected technology stack (e.g., `Cloudflare`, `Vercel`, `Next.js`, `React`, `WordPress`, `Server` banners). |
| 9 | **testssl.sh & TLS Inspector** | Passive | TLS handshake protocol version, cipher suite, certificate trust & expiration | Deprecated TLS (`TLS-DEPRECATED-PROTO`), expired or expiring certificate (`TLS-CERT-EXPIRED`, `TLS-CERT-EXPIRING`), invalid CA chain (`TLS-CERT-INVALID`). |
| 10 | **Nuclei** | Passive / Standard | Curated template checks (`-jsonl`) | Parses matched template findings (`NUCLEI-*`) with severity and remediation. |
| 11 | **Wapiti** | Active (Opt-In) | Bounded web application vulnerability & anomaly scan (`-f json`) | Parses discovered `vulnerabilities` and `anomalies` (`WAPITI-*`) into normalized findings. |
| 12 | **Nmap** | Active (Opt-In) | Single-host top-100 TCP port check (`-Pn -sT --top-ports 100 --open`) | Reports open TCP ports (`EXT-NMAP-OPEN-PORTS`) so unexpected exposed services can be restricted. |
| 13 | **SPF / DMARC DNS Auditor** | Passive | `TXT` / `_dmarc` DNS records for email spoofing protections | Flags missing SPF or DMARC policies (`DNS-MISSING-SPF`, `DNS-MISSING-DMARC`). |
| 14 | **robots.txt Exposure Checker** | Passive | Fetches `/robots.txt` for sensitive disallowed paths | Flags exposed admin/backup/env hints in `robots.txt`. |
| 15 | **HTTP->HTTPS Redirect Checker** | Passive | Verifies whether `http://` redirects cleanly to `https://` | Flags cleartext HTTP without HTTPS redirect. |

---

## Where Results Are Shown
1. **Websites & Scope**: Immediately shows **URL Details**, **Tools Executed on This URL**, **Severity Summary Cards**, **Coverage %**, and **Session Findings & What Needs to Be Improved**.
2. **Security Dashboard**: Shows **Risk Level Gauge**, **Findings Donut**, **Latest System Vulnerabilities**, **Top System Vulnerabilities & Improvements Needed**, **Integrated Testing Tools**, and **Scan Jobs**.
3. **Analytics & Remediation**: Shows **Coverage Breakdown** (Completed, Failed, Skipped = Not Assessed, Excluded), **Categories**, **"What's Missing" Intelligence**, and **One-Click Retest**.
4. **Findings & AI Analysis**: Inspect any finding (`FIND-0001`), view **Layer-1 Raw JSON** and **Layer-2 Redacted Evidence**, run **AI Explain**, and update validation/retest status.
5. **Reports & Attestation**: Download **Detailed PDF/HTML**, **Concise PDF/HTML**, **1-Page Certificate**, or **JSON**, and verify **SHA-256** integrity.
