# SentinelAI — Beginner Usability & Clarity Audit

**Audience Goal:** A first-time user with **no** SRE, DevOps, AI-agent, or root-cause-analysis background should understand what SentinelAI does, know exactly where to click next, submit a problem, read the findings, and make an informed human approval decision — without needing technical assistance.

**Scope:** Presentation/copy/guidance audit ONLY (no code changes made yet). All existing dark enterprise styling, read-only restrictions, mandatory human approval, hackathon requirements, APIs, and advanced engineering views are preserved.

---

## 1. Executive Summary: The 10 Core Usability Criteria

| # | Evaluation Question | Current Score | Plain-English Assessment |
|---|---|---|---|
| 1 | Can a first-time user understand what SentinelAI does? | **Partially** | Hero subtitles say *"abnormal signals, evidence-backed root causes, and human remediation approvals"* — accurate for SREs, jargon-heavy for beginners. Needs one simple plain-English sentence explaining *"Report a system problem → AI investigates safely (read-only) → Suggests a fix → A human decides."* |
| 2 | Is it obvious where to start? | **Good, improvable** | Command Center has a strong green **`Investigate New Incident`** button, but the sidebar shows 10 equal-weight technical links (`Evidence Graph`, `Evidence Intelligence`, `Configuration`, etc.) with no numbered workflow cue. |
| 3 | Can a user submit an incident without technical assistance? | **Needs work** | `Manual Entry` works, but placeholders like *"Orders ETL schema mismatch"*, *"Signal Description"*, *"Affected Service Hints"*, and *"Webhook JSON"* intimidate non-engineers. Needs plain labels, real-world everyday examples, and a one-line *"Not sure? Start with Describe the Problem"* guide. |
| 4 | Are technical terms explained in plain English? | **Weak** | Terms like `SEV1`/`SEV2`, `Audit Chain`, `Advisory Only`, `Read-only connectors`, `Deterministic Test Mode`, `SHA-256`, `X-Approval-Token`, `Probable`, `Provenance`, `Change Window`, `Rollback`, `Prompt Injection`, `False Positive`, and `Level 2 Investigation` appear throughout with **zero** beginner definitions or tooltips. |
| 5 | Can a beginner understand the investigation progress? | **Mostly good** | The 6-stage stepper (`Ingested → Detected → Investigated → Diagnosed → Audited → Governance`) looks great visually, but step names are backend jargon and have no plain-English meaning or explanation of what *"done"* means. |
| 6 | Are evidence, root causes, and confidence explained clearly? | **Needs work** | The **Causal Chain** reads *"Mechanism: Evidence from application_logs"* (too robotic). **Evidence Intelligence** separates *Model-Reported Confidence* vs. *Audit Evidence Strength* well visually, but beginners won't understand why a `0.91` score is *"not calibrated"* or what *"Semantic Evidence Support"* means. |
| 7 | Can a user understand the recommended fix? | **Good, improvable** | Numbered cards (`01`, `02`, `03`) are clean, but headings say `Change Window Required`, `Rollback Plan`, `Pre-Change Validation`, and `Target` without explaining *why* a beginner should care or who does what next. |
| 8 | Is the approval process understandable? | **Needs work** | The **decision-first layout** is strong, and the 3-box guide helps, **but** fields like `Local Approval Auth Token (X-Approval-Token)`, `REQUEST_FURTHER_INVESTIGATION` (all caps + underscores), `Package SHA-256 Integrity Digest (Pinned on Submit)`, and `execution_authorized=False` sound scary/opaque to non-engineers. |
| 9 | Are error messages and empty states helpful? | **Mixed** | Empty states look polished, **but** several still tell users to *"Run a Level 2 investigation"* or *"Verify the FastAPI backend is reachable"* with no clickable shortcut button and no plain-English recovery advice. |
| 10 | Does each page clearly explain its purpose and next action? | **Partially** | Every page has a header + subtitle, **but** none ends or begins with a simple *"What this page does · What to do next"* guide or a bottom *"Next Step →"* navigation button linking the 6-step journey together. |

---

## 2. Detailed Audit by Shell & Page (All 10 Views)

### Global Shell (Sidebar, Governance Strip & Badges)

| Current Confusing Element | Why a Beginner May Not Understand It | Recommended Improvement | Clearer Wording Example |
|---|---|---|---|
| Subtitle: `INCIDENT INTELLIGENCE PLATFORM` | Corporate buzzword — doesn't explain what the app actually does for a user. | Add a plain-English tagline or tooltip in Command Center & sidebar hover. | *"Find out what broke, why, and what fix to review — safely."* |
| Sidebar group names (`WORKSPACE`, `GOVERNANCE`, `INSIGHTS`, `SYSTEM`) and unnumbered 10 views | Beginners don't know whether to click *Investigation Workspace*, *Evidence Graph*, or *Evidence Intelligence* first — or which pages are optional advanced views. | Add subtle step hints or tooltips on the core flow (`1. Start`, `2. Report`, `3. Findings`, `4. Proof`, `5. Suggested Fix`, `6. Approve`) and label `Evaluation & Usage` / `Configuration` as reference views. | Keep current route names intact, add concise subtitles/tooltips like *"Optional · Technical benchmarks"*. |
| Top strip: `Advisory Only • Read-only connectors · Never executes remediation or modifies target systems • Approval records human decisions only` | Words like *"connectors"*, *"executes remediation"*, and *"target systems"* are DevOps jargon. | Translate into clear everyday safety reassurance with a hover/tooltip for the technical definition. | *"Safe Mode (Read-Only): SentinelAI only reads clues and suggests fixes. It never changes your systems. A human always makes the final call."* |
| Sidebar footer: `API: ONLINE`, `Mode: TEST MODE`, `Audit: VALID`, `Pending: 1` | Beginners don't know what `API`, `TEST MODE`, or `Audit: VALID` mean — or if `TEST MODE` means something is broken. | Add concise `help=` tooltips / short inline explanation inside the footer or **Configuration**. | `Status: Ready` · `AI Mode: Demo Mode (safe test data)` · `Record Integrity: Verified` · `Waiting for Decision: 1`. |
| Severity badges (`SEV1`, `SEV2`, `SEV3`, `SEV4`) | *"SEV2"* means nothing to someone outside SRE teams. | Pair with plain-English urgency on hover or card labels. | `SEV1 (Critical)` · `SEV2 (High)` · `SEV3 (Medium)` · `SEV4 (Low)`. |

---

### View 1 — Command Center (`overview.py`)

| Current Confusing Element | Why a Beginner May Not Understand It | Recommended Improvement | Clearer Wording Example |
|---|---|---|---|
| Subtitle: *"Investigate abnormal signals, verify evidence-backed root causes, and govern human remediation approvals."* | Four jargon phrases in one sentence (*abnormal signals*, *evidence-backed root causes*, *govern*, *remediation approvals*). | Replace with a friendly 1-line summary + a compact collapsible **"How SentinelAI Works (6 Simple Steps)"** bar right below the action buttons for first-time visitors. | *"Something went wrong in a system? Report it here. SentinelAI safely gathers clues, explains the likely cause, suggests a fix, and waits for a human to approve."* |
| System Status Strip: `Backend`, `Mode: Deterministic Test Mode`, `Audit Chain: Verified`, `Execution: Advisory Only` | `Deterministic Test Mode` sounds like an error; `Audit Chain` sounds like blockchain; `Execution` is ambiguous. | Add plain-English micro-captions or tooltips explaining each status in 5–8 words. | `System: Ready` · `AI Engine: Demo Mode (no paid API)` · `Activity Log: Verified (tamper-checked)` · `Auto-Changes: Off (read-only)`. |
| KPI labels: `Genuine Incidents`, `False Alarms`, `Inconclusive`, `Critical (SEV1)` | Good start, but beginners may not know the difference between *Inconclusive* and *False Alarm*, or why `0` Critical is good. | Add simple 3–5 word subtexts in plain English. | `Real Problems` (*Confirmed issues needing attention*) · `False Alarms` (*Harmless alerts or drills*) · `Needs More Clues` (*Not enough evidence yet*) · `Critical Issues` (*Most urgent — SEV1*). |
| Button: `Investigate New Incident` vs `Open Workspace` | Clicking `Investigate New Incident` actually goes to **Incident Explorer** (submission/list), not an active investigation; `Open Workspace` doesn't say what's inside. | Make button labels clearly describe the exact destination/outcome. | **`+ Report a New Problem`** · **`Review Waiting Approvals (1)`** · **`View Current Findings`**. |
| `Investigation Outcomes` chart labels: `Awaiting Approval`, `False Positive`, `Inconclusive` | `False Positive` is statistical jargon (same concept called `False Alarms` in the KPI card right above — inconsistent!). | Standardize terminology across KPIs, charts, and badges. | Use **`False Alarm`** everywhere (keep `false_positive` only inside collapsed technical tables). |
| Empty states: *"Charts populate once investigations run."* | Passive — doesn't guide the user to click a button. | Tell the user exactly what to do next. | *"No results yet. Click **+ Report a New Problem** above to run your first safe investigation."* |

---

### View 2 — Incident Explorer (`incident_explorer.py`)

| Current Confusing Element | Why a Beginner May Not Understand It | Recommended Improvement | Clearer Wording Example |
|---|---|---|---|
| Tab names: `Manual Entry`, `Upload File`, `Webhook JSON` | A beginner doesn't know what a `Webhook JSON` is or which tab to pick when starting out. | Keep concise tab names but add a clear 1-line *"Which option should I choose?"* guide at the top of each tab. | Tab 2: *"Best for beginners — type what happened in plain English."* · Tab 3: *"Have a log or error file? Upload it here."* · Tab 4: *"Advanced — paste raw alert data from another tool."* |
| Form labels: `Signal Description`, `Source System` (`manual_entry`), `Affected Service Hints` | *"Signal"*, *"source_system"*, and *"hints"* sound like programmer fields — users worry they'll type the wrong thing. | Rename display labels to plain English while keeping identical API payload keys underneath; show a friendly example placeholder. | **`What happened?`** (placeholder: *"For example: Our daily sales report stopped updating and showed a missing column error."*) · **`Where did this alert come from?`** (optional, default: `manual_entry`) · **`Which apps or systems were affected?`** (optional, comma-separated). |
| Button: `Run Investigation` / `Run Level 2 Investigation` | Beginners don't know what **"Level 2"** means (it's internal hackathon rubric terminology!). | Replace user-facing *"Level 2"* with plain action language (mention full 2-level scope only in tooltips/docs). | **`Start Investigation (Safe & Read-Only)`** with caption: *"Takes a few seconds. Reads clues, finds likely cause, checks facts, and suggests a fix."* |
| Spinner & pipeline text: *"Detection → Evidence → Diagnosis → Audit → Advisory Remediation"* | Reads like internal microservice names. | Show beginner-friendly step verbs. | *"Checking if real → Gathering clues → Finding likely cause → Double-checking facts → Drafting fix suggestion..."* |
| Success text: *"Ingested `INC-XXXX` (redactions applied: 0)."* | *"Ingested"* and *"redactions applied"* sound technical and unclear whether `0` is good or bad. | Translate clearly while keeping the ID visible. | *"Problem saved as **`INC-XXXX`**! Privacy check hid **0** sensitive items (passwords/emails). Click **Start Investigation** below to inspect it."* |

---

### View 3 — Investigation Workspace (`investigation.py`)

| Current Confusing Element | Why a Beginner May Not Understand It | Recommended Improvement | Clearer Wording Example |
|---|---|---|---|
| 6-Stage Stepper labels: `Ingested`, `Detected`, `Investigated`, `Diagnosed`, `Audited`, `Governance` | Technical lifecycle words — *"Ingested"* and *"Governance"* aren't everyday words. | Use plain-English stage names with short 2-word subtexts. | `1. Saved` → `2. Checked` → `3. Clues Found` → `4. Cause Found` → `5. Fact-Checked` → `6. Your Decision`. |
| KPI labels: `Detection Verdict`, `Failure Domain`, `Investigation State` | Sounds like a legal trial or network taxonomy. | Add plain-English subtitles under labels. | `Is It Real?` (`Real Problem`) · `Problem Type` (`Schema & Data Contract`) · `Urgency` (`SEV2 · High`) · `Current Step` (`Awaiting Approval`). |
| `Causal Chain`: `MECHANISM: Evidence from application_logs` / `EFFECT: 2026-12-29T00:05:00Z ERROR...` | *"Mechanism"* is robotic, and the log line still exposes raw timestamp syntax. | Explain *"Why we put these steps in this order"* in one sentence and label parts clearly (`Source` + `What It Showed`). | *"Step-by-step story of what caused this issue (with proof attached to each step)."* · **`Source:`** `Application Logs` · **`Finding:`** `Column "order_total" is missing in the hourly orders job.` |
| Tab `Gaps & Deps` & `Trace` | Abbreviations (`Deps`) and `Trace` mean nothing to beginners. | Use clearer short tab names + 1-line intro inside each tab. | Tab: `Missing Clues` (*"Sources we couldn't check and how that affects certainty"*) · Tab: `Activity Log` (*"Step-by-step record of every check SentinelAI ran"*). |
| `Hypotheses` tab: `Evidence Support Score: 0.90 (90%)` & `HYP-1` | Doesn't explain that hypotheses are *possible explanations* competing against each other, or what *"Weakly Supported"* means. | Add a 1-line plain intro at the top of the tab. | *"SentinelAI tests multiple possible reasons for the problem and compares how strongly the clues support each one."* |
| Missing **"What To Do Next"** button | After reading findings, beginners must guess whether to click *Evidence Graph*, *Evidence Intelligence*, or *Remediation Review*. | Add a clean bottom navigation bar: **`Next: Double-Check Proof →`** and **`View Suggested Fix →`**. | Direct guided progression without forcing users to decode the sidebar. |

---

### View 4 — Evidence Graph (`evidence_graph.py`)

| Current Confusing Element | Why a Beginner May Not Understand It | Recommended Improvement | Clearer Wording Example |
|---|---|---|---|
| Subtitle: *"Interactive traceability graph linking incident, hypotheses, evidence, components, and missing sources."* | Academic/graph-theory phrasing. | Add a 1-sentence **"How to read this diagram"** guide above the graph. | *"Read left to right: the problem → possible causes → clues we found (and missing sources in yellow) → affected systems. Green lines support a cause; red lines argue against it."* |
| Filter label: `Visible relationship types` (`Affects`, `Depends On`, `Has Evidence`, `Missing Source`, `Observed In`, `Supports`) | Beginners don't know which pills to turn off/on or why there are 6 technical link names. | Add a friendly tip + collapse/keep `Missing Source` & `Supports` clearly explained. | *"Tip: Keep all turned on to see the full picture, or click an X to hide link types."* |
| Node Inspector label: `Highlight & Inspect Node` with `[EVIDENCE] application_logs: ...` | *"Node"* is graph jargon; beginners don't realize selecting here explains the box in plain English. | Rename label & default option clearly. | **`Click here to inspect any item in detail`** → `"Choose a clue, cause, or system..."`. |
| Attribute keys inside Inspector: `Content Sha256`, `Prompt Injection Flagged: False`, `Redactions Applied: 0`, `Source Reliability` | Raw security telemetry confuses non-technical readers. | Group normal human details at top (*What it is, When it was found, Reliability*) and tuck hashes/security flags under a tiny `Technical Verification Details` line/expander. | *"File fingerprint (SHA-256)"* · *"Security threat detected inside text? No"* · *"Secrets hidden: 0"*. |
| Empty prompt: *"Select a Node Above"* | Repeats jargon word *"Node"*. | Actionable plain phrasing. | *"Pick any item from the dropdown above to see what it says and how it connects to the problem."* |

---

### View 5 — Evidence Intelligence (`evidence_auditor.py`)

| Current Confusing Element | Why a Beginner May Not Understand It | Recommended Improvement | Clearer Wording Example |
|---|---|---|---|
| Page title & subtitle: *"Evidence Intelligence — Independent verification of every factual claim against traceable evidence IDs, provenance, and timestamps."* | Heavy audit/compliance jargon (`provenance`, `factual claim`, `traceable`). | Add a plain-English 1-line intro under the header. | *"This page is SentinelAI's built-in fact-checker. It double-checks every claim in the diagnosis against the real clues we collected."* |
| `Model-Reported Confidence` vs. `Audit Evidence Strength` + disclaimer *"not a statistically calibrated probability"* | Beginners don't know why two different scores exist or what *"calibrated probability"* means. | Add a 1-line plain analogy right inside/below the comparison cards. | **`AI's Own Estimate (0.91)`** (*"How sure the AI sounds — can be overconfident."*) vs. **`Fact-Check Result (STRONG · 4/4)`** (*"How solid the actual proof is. Trust this score first."*) · *"Note: 0.91 is an estimate, not a guaranteed 91% chance of being right."* |
| `Claim-Level Verification` card: `Semantic Evidence Support 1.00 (100%)` + `Valid` / `Invalid` / `Stale` | *"Semantic"* and *"Stale"* are unclear. | Use plain words + brief explanation. | **`Clue Match Strength`** · `Valid` (*Real clue checked*) · `Stale` (*Older clue, may be outdated*) · `Invalid` (*Reference didn't exist*). |
| `Evidence Provenance` (`Actual Retrieved: 5`) | *"Provenance"* is an unfamiliar word to most users. | Rename clearly to *"Where Clues Came From"*. | **`Where Clues Came From`** → `Real Sources Checked: 5` (vs. `Demo / Synthetic Test Data`). |
| `Timestamp Anomalies`: *"Future-dated evidence EVD-...: original_timestamp=... is after retrieval_timestamp=... (3 occurrences)"* | Raw field names (`original_timestamp`, `retrieval_timestamp`) and technical phrasing make it sound like a system crash. | Explain calmly in plain English (note why demo timestamps can trigger this). | *"Time mismatch notice: This clue's clock time is later than the time we read it (often caused by timezone differences or test-data clocks). Occurred 3 times."* |

---

### View 6 — Remediation Review (`remediation.py`)

| Current Confusing Element | Why a Beginner May Not Understand It | Recommended Improvement | Clearer Wording Example |
|---|---|---|---|
| Badges: `Advisory Only · No Execution`, `Change Window Required`, `Standard Advisory` | Beginners ask: *"Wait — does clicking something here fix it?"* and *"What is a change window?"* | Add a clear 1-sentence **"How to use this plan"** box and explain `Change Window Required`. | *"SentinelAI only recommends these steps — it will **not** run them. Review them here, then go to **Approval Center** to record your decision."* · `Needs Scheduled Maintenance` (*May briefly pause a service*) vs. `Low-Risk Check`. |
| Section headings: `Operational Risks`, `Security Risks`, `Risk Mitigations`, `Pre-Change Validation`, `Post-Change Validation`, `Rollback Plan` | Standard SRE vocabulary, opaque to newcomers. | Keep clear engineering terms **with** short plain-English subtitles. | `Checks Before Starting` (*Pre-Change Validation*) · `Checks After Fixing` (*Post-Change Validation*) · `Backup Plan if Something Goes Wrong` (*Rollback Plan*). |
| Step metadata: `Target`, `Owner`, `Est.` | Fine, slightly terse. | Clarify who actually executes the fix. | `System Affected` · `Recommended Person` · `Estimated Time` (plus tiny note: *"Performed by a human team member, not SentinelAI"*). |
| Missing bottom CTA | After reading the suggested fix, there's no button to proceed directly to Approval Center. | Add **`Next: Review & Decide in Approval Center →`** button when an approval package exists. | Connects Step 5 → Step 6 effortlessly. |

---

### View 7 — Approval Center (`approval_center.py` & `approval_panel.py`)

| Current Confusing Element | Why a Beginner May Not Understand It | Recommended Improvement | Clearer Wording Example |
|---|---|---|---|
| Red card: `MANDATORY HUMAN GOVERNANCE GATE` | Sounds intimidating/legalistic. | Friendly, unambiguous title while keeping exact mandatory non-execution statement required by tests. | Keep *"Human approval records a decision only. SentinelAI never executes remediation."* — add one plain subtitle: *"Nothing on your computers or systems will change when you click Approve."* |
| `Package SHA-256 Integrity Digest (Pinned on Submit)` + 64-char hex string | Beginners panic when they see a giant hex string thinking they have to copy or verify it manually. | Add a 1-line reassuring explanation. | *"Digital tamper-proof seal — SentinelAI automatically checks this code when you submit to make sure the report wasn't altered after you read it. No action needed from you."* |
| Radio options: `APPROVE`, `REJECT`, `REQUEST_FURTHER_INVESTIGATION` | All-caps underscores look like database enum codes. | Use `format_func` to display readable labels (preserving underlying enum values for API/tests!). | `Approve (Agree with Plan)` · `Reject (Do Not Proceed)` · `Ask for More Investigation`. |
| Input: `Local Approval Auth Token (X-Approval-Token)` | Biggest beginner friction point — users don't know what `X-Approval-Token` is or where to find it. | Explain plainly where it comes from without ever exposing its value. | **`Reviewer Password / Approval Token`** with caption: *"Ask your team admin (or check `SENTINEL_APPROVAL_AUTH_TOKEN` in your local `.env` file). Never saved or shown by this screen."* |
| Input: `Reviewer ID` / `Reviewer Role` (`human_engineer`) | `human_engineer` uses snake_case; beginners wonder what format to type. | Clear plain-English placeholder & default hint. | `Your Name or Staff ID` (e.g., `alice-sre` or `alex`) · `Your Role` (`human_engineer` — keep API value valid!). |
| Success message: `Decision APPROVED recorded (execution_authorized=False).` | Shows raw code flag `execution_authorized=False`. | Keep the required substring cleanly in a compact technical note while leading with a crystal-clear human confirmation. | *"Saved! Your **APPROVED** decision is recorded in the history log. No automatic changes were made (`execution_authorized=False`)."* |

---

### View 8 — Investigation History (`history.py`)

| Current Confusing Element | Why a Beginner May Not Understand It | Recommended Improvement | Clearer Wording Example |
|---|---|---|---|
| Subtitle: *"hash-chained audit events, and download governance artifacts."* | *"hash-chained"* and *"governance artifacts"* are technical jargon. | Translate cleanly. | *"Look back at past problems, check the tamper-evident activity log, and download shareable reports."* |
| Button pair: `Inspect Audit` & `Open Workspace` | Unclear difference between the two buttons on each card. | Distinguish clearly: *"View log below"* vs. *"Open full findings"*. | **`View History Below`** · **`Open Full Findings`**. |
| `Audit Timeline` rows: `Sequence #32 · Hash: 9ab4e21…` | Fine for auditors, confusing without context for beginners. | Add a 1-line note explaining why sequence numbers & hashes are shown. | *"Tamper-evident record: each entry is numbered and linked to the previous one so edits can be detected."* |
| Artifact cards: `Reasoning Trace (JSON)` — *"Observable orchestrator steps, tool calls, and evidence references."* | *"Observable orchestrator steps"* means nothing to a beginner. | Use plain descriptions of *why* you'd download each file. | `Approval Package (JSON)` → *"Complete structured record for tools or automated checks."* · `Approval Report (MD)` → *"Easy-to-read report you can share with your team."* · `Activity Log (JSON)` → *"Step-by-step record of every check SentinelAI performed."* |

---

### View 9 — Evaluation & Usage (`insights_usage.py`)

| Current Confusing Element | Why a Beginner May Not Understand It | Recommended Improvement | Clearer Wording Example |
|---|---|---|---|
| No clear *"Who is this page for?"* note | Beginners may think these 18/10 benchmark numbers are *their own* submitted incidents! | Add a prominent 1-line **"About This Page (Optional Technical View)"** banner distinguishing *your active incident* from *built-in test benchmarks*. | *"Optional benchmark page: shows how accurately SentinelAI performed on 28 built-in test scenarios — separate from your own submitted incidents."* |
| `False Pos / False Neg` (`0 / 0`), `Uncertainty Handling` (`100.0%`), `Prompt-Injection Defense` (`100.0%`) | Terms like *False Positive*, *False Negative*, and *Prompt-Injection* need 5-word beginner definitions. | Add concise subtexts directly on the KPI cards. | `Wrong Alarms / Missed Issues (0 / 0)` · `Honest When Unsure (100%)` (*"Doesn't guess when clues are missing"*) · `Blocked Trick Instructions (100%)` (*"Ignores fake commands hidden in logs"*). |
| `Input / Output / Total Tokens: Unavailable (None)` | Beginners don't know what **"tokens"** are or why *"Unavailable (None)"* is shown. | Add a friendly 1-line note explaining tokens only apply when using a paid/live AI model. | *"AI Token Usage: Not applicable in Demo Mode (no live AI API was called, so we never invent counts)."* |
| Tab `Security Checks (4)` — *"Adversarial Evidence Auditor integrity checks..."* | *"Adversarial"* is AI-safety jargon. | Friendly plain intro inside the tab. | *"Tests confirming SentinelAI catches fake clue IDs, outdated clues, and unsupported guesses."* |

---

### View 10 — Configuration (`configuration.py`)

| Current Confusing Element | Why a Beginner May Not Understand It | Recommended Improvement | Clearer Wording Example |
|---|---|---|---|
| Subtitle: *"runtime mode, AI provider, integrations, safety controls, and operational limits."* | Pure ops terminology; beginners may wonder if they need to change something here. | Add a reassuring 1-line note at the top: *"Everything here is read-only and pre-configured. You don't need to change anything to use SentinelAI."* | Clear peace of mind for non-technical users. |
| `Deterministic Test Mode` / `Gemini Interactions API` / `Temperature 0.0 · Seed 42` | Sounds intimidating. | Add short 1-sentence descriptions on the 2×2 cards. | `Demo Mode (Safe Built-In Engine)` (*"Runs offline with no API key required"*) · `Live AI Option: Google Gemini` (*"Optional — only used when an API key is added"*). |
| Connector class names: `UploadedFileConnector`, `SQLReadOnlyConnector`, `RestApiConnector`, `GCPReadOnlyConnector` | Raw Python class names intimidate beginners. | Show a friendly human name first with the class name as subtle caption text. | **`Uploaded Files`** (`UploadedFileConnector`) · **`Databases (Read-Only)`** (`SQLReadOnlyConnector`) · **`Web Services (Read-Only)`** (`RestApiConnector`) · **`Google Cloud (Optional)`** (`GCPReadOnlyConnector`). |
| `Max HTTP Redirects`, `Max SQL Rows`, `Reviewer Allowlist Count` | Unexplained security caps. | Add brief plain descriptions (already close — tighten wording slightly). | *"Limits how many times a web request can bounce"* · *"Limits how many rows are read from a database"* · *"0 = any authorized local reviewer may approve"*. |

---

## 3. Simple First-Time-User Journey (Zero New Pages Needed)

All 10 existing pages stay intact. We simply connect the **6 core steps** visibly through **clearer labels, a subtle step-hint bar on Command Center, and "Next Step →" buttons at the bottom of core views**:

1. **Step 1 — Understand SentinelAI** *(Command Center)*
   - A first-time visitor immediately reads: *"Report a problem → AI checks clues safely (read-only) → Suggests a fix → You decide."*
   - Sees a clean collapsible **"Quick Start Guide (6 Steps)"** and clicks the green **`+ Report a New Problem`** button.
2. **Step 2 — Submit an Incident** *(Incident Explorer → `Manual Entry` or `Upload File`)*
   - Friendly plain-English form (*"What happened?"*, optional system name, optional file upload).
   - Sees immediate confirmation: *"Saved as `INC-XXXX` — passwords/emails checked & hidden."*
3. **Step 3 — Start an Investigation** *(Incident Explorer)*
   - One click on **`Start Investigation (Safe & Read-Only)`**.
   - Friendly progress message explains each stage as it completes in <1 second (in Demo Mode), then offers **`View Findings →`**.
4. **Step 4 — Understand the Findings** *(Investigation Workspace → optional Evidence Graph & Evidence Intelligence)*
   - Plain-English stepper shows all stages completed (`Saved → Checked → Clues Found → Cause Found → Fact-Checked → Your Decision`).
   - User reads *Is It Real?*, *Problem Type*, *Urgency*, and the step-by-step **Causal Chain**, with optional links to **See Visual Diagram (Evidence Graph)** or **Check Fact-Check Details (Evidence Intelligence)** — and a clear **`Next: View Suggested Fix →`** button.
5. **Step 5 — Review the Recommended Fix** *(Remediation Review)*
   - Clean numbered steps (`01`, `02`, `03`) explain *what* to fix, *why*, *who* normally does it, *risks*, *before/after checks*, and *backup plan* — reassuring clearly that SentinelAI will **not** run anything automatically.
   - Bottom button: **`Next: Record Your Decision →`**.
6. **Step 6 — Make a Human Approval Decision** *(Approval Center → Investigation History)*
   - Clear choice: **Approve (Agree with Plan)**, **Reject (Do Not Proceed)**, or **Ask for More Investigation**.
   - Plain explanation of the tamper-proof seal, reviewer password/token, and confirmation checkbox.
   - Friendly confirmation message + link to **`View Past Decisions & Downloads (History)`**.

*(**Evaluation & Usage** and **Configuration** remain right where they are as clearly labeled optional technical/admin views for judges and engineers.)*

---

## 4. Recommended Implementation Order (Once Approved)

To keep changes safe, minimal, and 100% compatible with all **134 existing automated tests**:
- **Pass A — Plain-English Copy & Guidance Helpers:** Add short beginner tooltips/subtitles across `header.py`, `sidebar.py`, `overview.py` (including collapsible 6-Step Quick Start Guide + standardized *"False Alarm"* label), and `incident_explorer.py` (friendly labels, *"Start Investigation"*, *"Next: View Findings →"* button).
- **Pass B — Guided Investigation & Proof Clarity:** Plain-English stepper labels, Causal Chain intro/labels, *"Next: View Suggested Fix →"* button, beginner guide on **Evidence Graph**, and plain analogies for *Confidence vs. Proof*, *Clue Source*, and *Time Mismatch* on **Evidence Intelligence**.
- **Pass C — Clear Fix Review, Approval & Reference Pages:** Plain subtitles on **Remediation Review** + *"Next: Record Your Decision →"* button, readable `format_func` labels on **Approval Center** decision options + plain SHA-256 / token help, clearer **Investigation History** labels, *"Optional Technical Benchmarks"* banner on **Evaluation & Usage**, and friendly connector names on **Configuration**.
- **Pass D — Verify:** Run the full `pytest` suite (ensuring every existing assertion stays green) + live Browser panel walkthrough acting as a first-time non-technical user.

---

**No files other than `BEGINNER_USABILITY_AUDIT.md` have been created or modified.** Waiting for your approval before implementing any of these improvements.
