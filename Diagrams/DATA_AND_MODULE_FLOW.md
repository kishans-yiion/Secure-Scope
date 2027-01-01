# Secure Scope — Module, Lifecycle, Reporting & Data Flows

## 1. UI Navigation & Module Data Flow
```mermaid
flowchart LR
  WS["Websites & Scope<br/>(URL Entry, URL Details, Vuln List, Tools + Re-test)"] --> SD["Security Dashboard<br/>(Risk Gauge, Summary, Top Vulns, Scan Jobs)"]
  SD --> AR["Analytics & Remediation<br/>(Coverage Breakdown, Categories, What's Missing, Retest)"]
  AR --> FA["Findings & AI Analysis<br/>(Severity/Status Filters, Inspect All, AI Explain)"]
  FA --> RA["Reports & Attestation<br/>(PDFs, 1-Page Certificate, AI Explain Report, SHA-256 Verify)"]
  WS --> NF["Notifications<br/>(Process Status, Failure Details, Clear All)"]
  WS --> AL["Activity Logs<br/>(Full Audit Trail, Delete Latest / All)"]
  SD --> UP["User Profile<br/>(Single-User Workspace Settings)"]
```

## 2. Finding Validation & Retest Lifecycle
```mermaid
stateDiagram-v2
  [*] --> open : Scanner Normalizes Finding
  open --> in_progress : Reviewer Assigns / Starts Fix
  in_progress --> fixed_pending_verification : Developer Applies Fix
  fixed_pending_verification --> closed_verified : Retest Passed
  fixed_pending_verification --> open : Retest Failed (Recurring)
  closed_verified --> [*]
```

## 3. PDF Report, Certificate & SHA-256 Attestation Flow
```mermaid
flowchart TD
  A["Completed Audit + Normalized Findings"] --> B["POST /api/v1/audits/:id/reports"]
  B --> C["Build Structured Report Payload<br/>(Scope, Coverage, Findings, Rank ≠ CVSS, Limitations)"]
  C --> D["Compute SHA-256 Integrity Hash"]
  D --> E["Store Report + Hash in reports Table"]
  E --> F1["Detailed Technical Report (HTML/PDF)"]
  E --> F2["Concise Leadership PDF (Rank + Top Fixes)"]
  E --> F3["1-Page Security Assessment Certificate"]
  E --> F4["AI Explain Report (Grounded Advisory Summary)"]
  E --> V["Verify Integrity: Compare Uploaded Hash vs Stored SHA-256"]
```

## 4. Database Entity-Relationship Diagram
```mermaid
erDiagram
  websites ||--o{ scope_profiles : "has"
  websites ||--o{ audits : "assessed_by"
  scope_profiles ||--o{ audits : "governs"
  audits ||--o{ scan_jobs : "executes"
  scan_jobs ||--o{ raw_scan_outputs : "preserves_layer1"
  audits ||--o{ findings : "normalizes_layer2"
  findings ||--o{ evidence_artifacts : "backed_by"
  audits ||--o{ reports : "generates"
  audits ||--o{ notifications : "triggers"
  websites ||--o{ activity_logs : "records"
```
