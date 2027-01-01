# Secure Scope — Security Tools Process Flow

## 1. Complete Tool Execution Order & Data Mapping
```mermaid
flowchart LR
  Start["Approved Target URL"] --> P1["1. cURL / HTTP Fetch"]
  P1 --> P2["2. MDN HTTP Observatory"]
  P2 --> P3["3. Google Lighthouse (Passive)"]
  P3 --> P4["4. Wappalyzer (Tech Stack)"]
  P4 --> P5["5. dnspython (DNS Records)"]
  P5 --> P6["6. SPF / DMARC DNS Auditor"]
  P6 --> P7["7. robots.txt Exposure Checker"]
  P7 --> P8["8. HTTP->HTTPS Redirect Checker"]
  P8 --> P9["9. dnsx (Live DNS)"]
  P9 --> P10["10. Subfinder (Subdomains)"]
  P10 --> P11["11. OWASP Amass (Asset Map)"]
  P11 --> P12["12. WhatWeb (Fingerprinting)"]
  P12 --> P13["13. testssl.sh (TLS/SSL)"]
  P13 --> P14["14. Nuclei (Templates)"]
  P14 --> A1["15. Wapiti (Active Web Scan - Opt-In)"]
  A1 --> A2["16. Nmap (Top-100 TCP Ports - Opt-In)"]
  A2 --> Norm["Normalize + Deduplicate + Redact Secrets"]
```

## 2. Single-Tool Re-test Flow (For Skipped or Failed Tools)
```mermaid
sequenceDiagram
  participant User
  participant UI as Websites & Scope UI
  participant API as Node.js API
  participant Py as Python Scanner
  participant DB as Database

  User->>UI: Click "Re-test" on a non-completed tool
  UI->>API: POST /api/v1/scan-jobs/:jobId/retry-tool { tool }
  API->>DB: Load Scan Job & Scope Profile
  API->>Py: Re-run scanner.py within approved scope
  Py-->>API: Updated Tool Status, Findings & Coverage
  API->>DB: Update Scan Job, Findings & Activity Log
  API-->>UI: Refresh Tool Table & Session Findings
```

## 3. Where Each Tool's Output Appears
1. **cURL / HTTP Fetch, MDN HTTP Observatory, Google Lighthouse, HTTP->HTTPS Redirect Checker**: HTTP status, headers, cookies, CORS, mixed content, cleartext redirect -> **Websites & Scope** (`URL Details` + `Vulnerability List`) & **Security Dashboard** (`Top System Vulnerabilities & Improvements Needed`).
2. **dnspython, SPF / DMARC DNS Auditor, dnsx, Subfinder, OWASP Amass**: DNS `A`/`AAAA`/`TXT`/`MX`/`NS` records, SPF/DMARC policy checks, live IPs, subdomains -> **Websites & Scope** (`URL Details` DNS Records & `Vulnerability List`).
3. **robots.txt Exposure Checker**: Checks `robots.txt` for sensitive disallowed paths (`/admin`, `/backup`, `/.env`) -> **Findings & AI Analysis** + **Security Dashboard**.
4. **Wappalyzer, WhatWeb**: Server, CDN/WAF, frameworks -> **Technologies** row in `URL Details` table.
5. **testssl.sh + TLS Inspector**: TLS protocol, cipher, certificate expiry -> **TLS Protocol** row & TLS findings.
6. **Nuclei, Wapiti, Nmap**: Template matches, web app anomalies, open TCP ports -> **Findings & AI Analysis** + **Security Dashboard**.
