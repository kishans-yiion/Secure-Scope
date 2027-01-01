# Secure Scope — System Workflow & Architecture Diagrams

## 1. End-to-End System Workflow
```mermaid
flowchart TD
  U["User Opens Secure Scope (Single-User Workspace)"] --> W["Websites & Scope: Enter Target URL"]
  W --> V{"URL, DNS, IP & Authorization Check"}
  V -->|"Blocked (Private IP / Unapproved)"| B["Blocked & Logged in Activity Logs"]
  V -->|"Approved"| S["Create Fresh Isolated Session (SS-YYYYMMDD-XXXX)"]
  S --> Q["Queue Scan Job + Run All Passive & Approved Active Tools"]
  Q --> L1["Layer 1: Preserve Raw JSON + SHA-256"]
  Q --> L2["Layer 2: Normalize, Deduplicate & Redact Secrets"]
  L2 --> R1["Websites & Scope: 1. URL Details -> 2. Vulnerability List -> 3. Tools Executed (+ Re-test)"]
  L2 --> R2["Security Dashboard: Risk Gauge + Target Summary + Top Vulnerabilities + Scan Jobs"]
  L2 --> R3["Analytics & Remediation: Coverage Breakdown + Categories + What's Missing + One-Click Retest"]
  L2 --> R4["Findings & AI Analysis: Filters + Inspect All + AI Explain + Status/Retest Update"]
  L2 --> R5["Reports & Attestation: Detailed PDF + Concise PDF + 1-Page Certificate + AI Explain Report + SHA-256 Verify"]
```

## 2. Two-Layer Evidence & Reporting Process Flow
```mermaid
sequenceDiagram
  participant User
  participant UI as React UI
  participant API as Node.js API
  participant Py as Python Scanner (scanner.py)
  participant DB as SQLite / PostgreSQL

  User->>UI: Paste URL + Confirm Authorization + Start Scan
  UI->>API: POST /api/v1/quick-scan
  API->>API: Canonicalize URL + Check DNS/IP (SSRF Block)
  API->>DB: Save Website, Scope, Audit & Scan Job
  API->>Py: Execute scanner.py (argument array, shell=False)
  Py-->>API: JSON (URL Details, Tool Logs, Findings, Risk, Coverage)
  API->>DB: Store Layer 1 (raw_scan_outputs) + Layer 2 (findings, evidence_artifacts)
  API->>DB: Log Activity & Create Completion Notification
  API-->>UI: Polling detects completed job
  UI-->>User: Show URL Details, Vulnerability List, Tools Table & Dashboard
```

## 3. Authorization, Scope & SSRF Enforcement Flow
```mermaid
flowchart TD
  In["Target URL Input"] --> Fmt{"Valid http/https URL<br/>& No Embedded Credentials?"}
  Fmt -->|"No"| Err1["Reject: Invalid URL or Unsafe Credentials"]
  Fmt -->|"Yes"| Auth{"Authorization Confirmed?"}
  Auth -->|"No"| Err2["Reject: Authorization Required (C-01)"]
  Auth -->|"Yes"| DNS["Resolve Hostname (IPv4 / IPv6)"]
  DNS --> Priv{"Loopback, Private, Link-Local<br/>or Cloud Metadata IP?"}
  Priv -->|"Yes"| Err3["Block SSRF Target & Log Security Event (C-02)"]
  Priv -->|"No"| Scope{"Host & Path Within<br/>Approved Scope?"}
  Scope -->|"No"| Err4["Block Out-of-Scope Target / Redirect"]
  Scope -->|"Yes"| Mode{"Active Scan Approved?<br/>(Wapiti Full / Nmap)"}
  Mode -->|"Passive Only"| Pass["Run Passive Checks Only"]
  Mode -->|"Opt-In Approved"| Act["Run Passive + Bounded Active Tools"]
```
