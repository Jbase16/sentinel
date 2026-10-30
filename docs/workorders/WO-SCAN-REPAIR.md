# Work Order — Scan Pipeline Repair & State-of-Project Assessment

**To:** Codex (implementer)
**From:** Jason (operator / sole land authority), via Claude (review/verification)
**Repo:** `~/Developer/sentinelforge`
**Baseline:** working tree on top of `2df8104` (the byte-frozen acceptance subject — see §6)
**Status:** diagnosis done + two surgical fixes already applied in the working tree; this WO asks you to verify, complete the repair, and produce a state-of-project report.

---

## 0. What Sentinel is (so we're aligned on the goal)

Sentinel is an **authorized security-assessment automation tool** for bug-bounty / permission-scoped engagements. The intended end-to-end flow is:

> **URL (in-scope target) → scope & authorization verification → automated assessment → reproducible, submission-quality vulnerability report.**

The product is a native macOS SwiftUI app (`ui/`, `SentinelForge.app`) that spawns and supervises a Python backend (`uvicorn core.server.api:app`). The Python core — **Strategos** (mission orchestrator), **Vanguard** (preflight), the scanner engine, the **narrator**/reasoning layer, the **TaskRouter → EvidenceLedger** canonical read-model, and the finding-promotion pipeline — is the live product. (The only genuinely retired pieces are the two external **Go** scanner binaries, `gobuster` / `feroxbuster`; see §3.)

**The goal this WO serves:** not just "scans run again," but a dependable path to the URL→validated-report flow above, with scope/authorization gating preserved end to end.

---

## 1. Session summary — what was broken and where

Three distinct failures were found this session. All three are grounded in the repo and the Xcode runtime log from live scans (targets were operator-chosen; treat all targets as in-scope/authorized only).

### 1a. Dead backend / auth mismatch (FIXED — scheme)
The app was launching under the **`SentinelForge-Acceptance`** scheme, whose `EnvironmentVariables` set `SENTINEL_DATA_DIR=/tmp/sentinelforge-acceptance-state` plus the full acceptance apparatus (`SENTINEL_ACCEPTANCE_MODE=1`, 8× `SENTINELFORGE_BEHAVIOR_*=1`, the VAL CA bundle). Consequence: the spawned backend adopted the token in `/tmp/...`, while the GUI read `~/.sentinelforge/api_token`. Divergent data dirs → divergent tokens → `401 AUTH_001` on every call → the backend was effectively unusable while the app was open ("auth mismatch — check api_token").

**Fix applied:** the clean **`SentinelForge`** scheme now sets `SENTINEL_API_PORT=8766` (8765 is occupied by an unrelated local service) and leaves `SENTINEL_DATA_DIR` unset, so the backend uses `~/.sentinelforge` and adopts the same token the GUI sends. Confirmed: backend boots healthy on `127.0.0.1:8766`, DB at `~/.sentinelforge/sentinel.db`, auth succeeds, scans dispatch.

### 1b. UI silently discards every scan result (FIXED — Swift)
Backend `core/epistemic/ledger.py:397` (`evidence_views()`) emits each evidence view's `"id"` as `observation.id` — a **string** (`obs-…`). The Swift model `EvidenceSummary.id` in `ui/Sources/Models/FindingModels.swift:228` was a non-optional **`Int`**. Every `GET /v1/scans/results` therefore threw `DecodingError.typeMismatch` at `evidence[0].id`, which aborts the **entire** decode, so `AppState` dropped the whole payload — findings, issues, evidence, counts. Visible symptom: scans "complete" but the UI shows nothing. This is the core "no working scan" complaint.

**Fix applied:** `EvidenceSummary.id` changed `Int → String`. Verified the field is decode-only (never used as a number, not `Identifiable`, no `ForEach` id, no arithmetic) and all sibling fields on `SentinelResults` are optional / have `?? 0` fallbacks, so no cascade.

### 1c. Retired Go tools still dispatched (FIXED — modes)
`core/scheduler/modes.py` `get_overlay()` returned `{}` for the default `ScanMode.STANDARD`, so nothing disabled `gobuster`/`feroxbuster` outside Bug Bounty mode. Strategos dispatched them; they failed `exit 126` (binaries not installed). Non-fatal noise, but it meant retired tools were still in the roster.

**Fix applied:** added `BASE_OVERLAY` disabling both in **every** mode, reusing the same `ToolOverlay(disabled=True)` path Bug Bounty mode already relies on (enforced at `core/scheduler/registry.py` `_filter_by_mode`). Syntax-checked.

---

## 2. Working-tree state you inherit

```
 M core/scheduler/modes.py                         # fix 1c
 M ui/.../xcschemes/SentinelForge.xcscheme         # fix 1a
 M ui/Sources/Models/FindingModels.swift           # fix 1b
 M ui/.../xcschemes/SentinelForge-Acceptance.xcscheme   # incidental Xcode metadata rewrite only (version 1.7→1.3, dropped empty nodes) — env vars UNCHANGED
?? docs/OCB_*_BUILD.md                             # pre-existing untracked build notes
?? docs/workorders/WO-SCAN-REPAIR.md               # this file
```

Start from this tree (do **not** revert the three fixes). Re-verify each against the repo before building on them — they are Claude's edits, not yours.

---

## 3. What is NOT yet known — your investigation targets

The fixes above restore the *plumbing*. They do **not** establish that the assessment pipeline is actually producing results. The following are open and are the heart of this WO:

### 3a. Zero findings on real targets — genuine or a promotion gap?
Across the logged scans, tools ran and the EvidenceLedger recorded observations (2–7 per scan), the narrator emitted "proposals" (e.g. "18 proposals, 2 next steps"), yet **0 canonical findings** and **surface = 0** throughout; the run terminated with "No significant findings." Determine whether this is:
- expected for those particular targets, or
- a **promotion-pipeline gap**: observations/proposals are recorded but never promoted to canonical findings, or
- a **parsing/surface gap**: tool output isn't being converted into surface/findings.

Trace the full observation → proposal → canonical-finding promotion path (EvidenceLedger, TaskRouter, narrator/reasoning, the promotion gate and any thresholds). This can only be judged now that 1b lets results actually render — **re-run first.**

### 3b. Client/server results-contract drift (beyond the one field)
The Swift `EvidenceSummary` declares keys (`raw_preview`, `raw_bytes`, `finding_count`, `summary`, `metadata`) that **do not exist** in `evidence_views()` output (which emits `evidence_id`, `type`, `session_id`, `target`, `tool`, `tool_args`, `exit_code`, `blob_hash`, `commitment`, `identity_digest`, `operation_family_id`, `operation_instance_id`, `operation_outcome`). They currently decode as `nil` because they're optional, but the drift is a smell. Audit the **whole** `/v1/scans/results` contract: `SentinelResults`, `FindingDTO`, `ScanSummary`, `ResultsSummary`, `Killchain`, `EvidenceSummary` vs the actual backend payload. Report every mismatch and decide the canonical shape (backend is source of truth for ids).

### 3c. Dispatch path vs. the mode filter
Confirm the roster Strategos actually deploys ("Deploying N tools: […]", from `core/cortex/narrative_templates.py:86`) flows through `ToolRegistry.get_tools_for_intent` / `_filter_by_mode` (which honors the `disabled` overlay). If any dispatch path bypasses the mode filter, the 1c fix won't fully suppress the Go tools — identify and close that path, or confirm there is none. The re-run is the ground truth.

### 3d. Build/source parity
Confirm the running backend venv and the Swift build match current source (a stale build is an alternative explanation for retired tools appearing). State how to guarantee a clean rebuild of both halves.

---

## 4. Deliverables — the final report we need

Produce a single report (markdown in `docs/`), structured as:

1. **Project overview (as-built).** The real architecture and the URL→report data flow, module by module (Strategos, Vanguard, scanner engine, narrator/reasoning, TaskRouter, EvidenceLedger, canonical read-model, server routers, Swift UI contract). Explicitly mark **live vs. retired** components. This is the "where are we really" baseline.
2. **Failure-point map.** Ranked, each grounded with `file:line`. Cover: the results contract (§3b), the finding-promotion pipeline (§3a), the tool/mode system (§3c), env/config fragility (the data-dir/token split and the `8765` default-port collision), and the client/server boundary generally.
3. **Remediation plan.** Ordered, concrete, file-level, with a verification step per item. It must achieve **both**: (a) working end-to-end scans surfaced in the UI, and (b) a genuine path toward the goal — a dependable URL→validated-report flow for authorized engagements (including what makes a report "submission-quality": reproduction steps, evidence provenance, scope compliance, severity rationale).
4. **Verification protocol.** Exactly how to prove a scan works end to end against an operator-authorized target: what to run, what the UI should show, and the acceptance bar for a produced report.

---

## 5. Constraints (hard)

- **Authorized scope only.** Sentinel runs against targets the operator is authorized to test (bug-bounty program scope or explicit written permission). The repair must **preserve** scope/authorization gating — Vanguard preflight, the egress `same_origin_authorizer` / `EgressBroker`, and the policy enforcer — never weaken or bypass them. No change should broaden what the tool will touch without an authorization check.
- **Verify against the REAL repo.** Do not trust this WO's or anyone's summary; re-derive from the actual code and a live re-run.
- **No attribution trailers.** Do **not** add `Co-Authored-By` or "Generated with" lines to any commit or PR.
- **Respect the freeze (see §6).** Do not alter the acceptance/VAL apparatus semantics or the frozen-subject contract without Jason's explicit decision; keep the VAL acceptance lab uncoupled from the product.
- **Jason is sole land authority.** Propose and stage; Jason reviews and lands. Keep decisions presented as simple approve/not.

---

## 6. Open decision for Jason (flag, don't resolve)

Repo HEAD is `2df8104`, the **byte-frozen acceptance subject** used by the native acceptance / VAL-CAP runs (whose gate requires `git diff 2df8104` to be empty save untracked `docs/*BUILD.md`). The three product fixes now dirty that tree, so acceptance runs would fail the freeze check as-is. Before landing product repairs, Jason needs to decide the track:

- **(A)** Product-repair work lives on a dedicated branch; `main`/`2df8104` stays frozen for acceptance; or
- **(B)** The freeze is re-baselined to a new subject SHA that includes these fixes, and the acceptance pre-attestations are updated accordingly.

Codex: surface this in the report with a recommendation, but do not choose for him.

---

## 7. Quick-start for the re-run (verify 1a–1c before anything else)

1. In Xcode select the **`SentinelForge`** scheme (not `-Acceptance`), rebuild, relaunch (this respawns the backend so the `modes.py` change loads).
2. Run a scan against an authorized target.
3. Expect: results pane populates (evidence/findings render — 1b); the `Deploying …` line and dispatch no longer include `gobuster`/`feroxbuster`, and the `exit code 126` error is gone (1c); backend healthy on `8766` with no `401` (1a).
4. Then begin §3 — with results finally visible, determine whether findings are genuinely 0 or the promotion pipeline needs work.
