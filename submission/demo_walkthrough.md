# SentinelAI — Demo Video Walkthrough Outline (4–6 Minutes)

> **Honesty rule:** Explicitly state that this demo runs in `deterministic_test_mode` with clearly labelled synthetic data. Do NOT simulate or claim live Gemini, GitHub, or GCP connectivity unless configured with real credentials.

| Time | Step | On-Screen Action | Key Narration Points |
|---|---|---|---|
| 0:00–0:30 | 1. Problem | Title / Overview view | Data platforms fail across pipelines, schemas, SQL, auth, and infra. First-error guessing misses root causes; unverified AI chatbots hallucinate evidence or take unsafe actions. |
| 0:30–1:00 | 2. Architecture | `submission/architecture_diagram.md` | Hybrid deterministic orchestrator + 5 specialist modules + 7 read-only connectors + independent `EvidenceAuditor` + mandatory human approval gate. **Advisor, never operator.** |
| 1:00–1:30 | 3. Submit Incident | **Incident Intake** tab | Submit a manual incident (or upload JSON/log/CSV with secrets to show instant masking). Show runtime badge (`deterministic_test_mode`) and audit chain badge (`VALID`). |
| 1:30–2:05 | 4. Autonomous Investigation | Click **Run Level 2 Investigation (Read-Only)** | Show deterministic state transitions: `ingested → detecting → investigating → diagnosing → auditing → remediating → awaiting_approval`. |
| 2:05–2:40 | 5. Evidence-Grounded Diagnosis | **Investigation Center** | Show competing hypotheses, timeline, retrieved evidence with SHA-256 & provenance, and honestly reported unavailable sources (e.g., GCP unconfigured). |
| 2:40–3:15 | 6. Independent Evidence Auditing | **Evidence Auditor** | Highlight separation between model-reported confidence (with non-calibrated disclaimer) and independent audit outcome / evidence strength, plus claim-level verification. |
| 3:15–3:50 | 7. Remediation Recommendations | **Remediation Recommendations** | Show advisory-only steps, rationale, affected services, operational/security risks, mitigations, pre/post validation, and rollback plan (no auto-exec commands). |
| 3:50–4:30 | 8. Mandatory Human Approval | **Human Approval Center** | Open Markdown Report & JSON Package tabs (show `package_sha256` & downloads). Submit authenticated `APPROVE` with `X-Approval-Token` and confirm `execution_authorized = False`. |
| 4:30–5:05 | 9. Security Boundary | **History & Audit Trail** + `security_assessment.md` | Show append-only hash-chained audit events (`APPROVAL_DECISION_RECORDED`), `15/15` security threats passing, zero execution endpoints, read-only SQLite/HTTP/FS/Git guards. |
| 5:05–5:30 | 10. Value & Next Steps | Overview KPIs + `evaluation_results.md` | Reusable framework ready for live Gemini API (`GEMINI_API_KEY`) and organizer read-only sources. `109/109` automated tests passing. |
