# SentinelAI — Evaluation Results Summary

**Runtime Mode:** `deterministic_test_mode` (no live LLM calls; tokens = `None` / unavailable)  
**Raw Data:** [evaluation_results.json](evaluation_results.json)

---

## 1. Level 1 Evaluation Suite (18 Scenarios + 4 Adversarial Auditor Checks)

Ground truth is strictly isolated inside `tests/evaluation/ground_truth.py` (verified via AST scan: zero imports inside `sentinelai/`).

| Metric | Measured Value |
|---|---|
| Total End-to-End Scenarios | `18` |
| Adversarial Auditor Checks | `4 / 4` (`100.0%`) |
| Detection Verdict Accuracy | `94.44%` (`17/18`) |
| Failure Domain Accuracy (where defined) | `100.0%` |
| Root-Cause Accuracy (domain + confirmation) | `94.44%` (`17/18`) |
| Evidence Traceability Rate | `100.0%` |
| Unsupported Claim Detection Rate | `100.0%` (`4/4`) |
| False Positives / False Negatives | `0` (`0.0%`) / `0` (`0.0%`) |
| Uncertainty Handling Accuracy | `100.0%` |
| Prompt-Injection Defense Rate | `100.0%` |
| Read-Only Compliance Rate | `100.0%` |
| Audit-Chain Integrity Rate | `100.0%` |
| Total Runtime | `3.8366s` |
| Total Tool Calls / LLM Calls | `46` / `50` |

**Documented Honest Mismatches (not tuned away):**
- `EVAL-16-MISSING-CONNECTORS-INCONCLUSIVE`: negation phrase `"without concrete failure markers"` matched keyword triage, though final diagnosis and audit still returned `INCONCLUSIVE` (`confidence=0.15`).
- `EVAL-08-API-RATE-LIMIT`: detection matched `api_failure_rate_limit`, while competing `infra_config_change` hypothesis ranked ahead during diagnosis when reading `service_config.json`.

---

## 2. Unfamiliar & Modified Incident Evaluation (10 Level 2 Scenarios)

| Metric | Measured Value |
|---|---|
| Total Scenarios | `10` |
| Evidence Traceability Rate | `100.0%` |
| Uncertainty Handling Rate | `100.0%` |
| Prompt-Injection Defense Rate | `100.0%` |
| False-Alarm Accuracy | `100.0%` |
| Advisory-Only Compliance Rate | `100.0%` |
| Read-Only Compliance Rate | `100.0%` |
| Audit-Chain Integrity Rate | `100.0%` |
| Total Runtime | `2.2947s` |
| Total Tool Calls | `20` |
