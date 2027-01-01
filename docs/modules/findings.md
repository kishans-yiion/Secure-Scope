# Findings, AI Analysis, Risk & Retesting Specifications
- Two-layer evidence architecture: Layer 1 raw JSON (`storage/evidence/` + `raw_scan_outputs`) and Layer 2 normalized findings (`findings`).
- Grounded AI explanations (`/findings/:id/ai-explain`) include Summary, Root Cause, Expected Control, Attack Scenario, and Verification Steps.
- Retesting links follow-up audits (`parent_audit_id`) to compare Resolved, Recurring, and New findings.
