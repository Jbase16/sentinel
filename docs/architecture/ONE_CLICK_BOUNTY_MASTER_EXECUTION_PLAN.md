# Sentinel One-Click Bounty Master Execution Plan

Status: authoritative program index, current-state ledger, and forward execution order

R5D10 source baseline: clean `main` at
`cb3e9267d887e68007b804277b00f50929ba7786`.
R5D1 through R5D9 retain their suite-proved bounded contracts at that base. R5D10 adds
strict durable inner-receipt evidence, a default-off local replay-leak promotion and
recovery service, original-session canonical results, authenticated status/promotion
surfaces, and phase-only capability selection in the ordinary Scan API. Its evidence
root is refused before target dispatch when any effective production evidence path
resolves inside a Git worktree. Promotion, status, retry, and startup reconciliation
operate only on retained local evidence and add zero target requests. The integrated
R5D10 checkpoint passed `465` tests; the final durability checkpoint passed `58` tests.
The complete repository test surface is green on this host through two complementary
invocations. The unmarked suite ran with:

```text
.venv/bin/python -m pytest -q -m 'not subprocess_spawn'
```

Result: `3355 passed, 1 skipped, 26 deselected, 3 warnings in 36.03s`.

Every real-process specimen ran in a fresh interpreter without collecting the rest of
the repository, with:

```text
.venv/bin/python -m pytest -q -m subprocess_spawn \
  tests/integration/test_session_safety.py \
  tests/unit/intel/test_token_store.py \
  tests/unit/test_behavior_capability_consumption_store.py \
  tests/unit/test_behavior_capability_execution_receipt_store.py \
  tests/unit/test_behavior_capability_effect_promotion.py \
  tests/unit/test_behavior_capability_effect_crash_recovery.py \
  tests/unit/test_epistemic_cas.py \
  tests/unit/test_teardown_deadline.py \
  tests/unit/test_verify_r5d10_evidence.py
```

Result: `26 passed, 115 deselected in 16.39s`. Full-tree collection contains `3382`
items: the first invocation selects `3356` and deselects the exact `26`-item
`subprocess_spawn` set; the second invocation selects and runs those `26`. Its `115`
deselected unmarked items already ran in the first invocation. Together the commands
cover the complete repository surface with no marked test left unrun. The
cross-process and verifier specimens still spawn real, separate processes; only their
suite scheduling changed. The resulting tree is suite-proved. This advances only the
`Suite-proved` evidence label and changes no production behavior, frozen R5D10
contract, execution authority, target traffic, or lab, native, live, external-target,
report, submission, or payout claim.

`OCB-S17` native acceptance completed on 2026-09-06 for Sentinel `cb3e926` only.
Accepted local operator-native artifact SHA-256
`c12399451df489228af180f4555631a6b1b9d02b966271ae015e8980fdcd9a5e` carries the
bounded `native_proven` label. It does not attest the changed R5D10 build.
The earlier R5C9 candidate-package and runtime-handoff premises remain abandoned. The
accepted prior-SHA native evidence remains separately bound to
`ocb/s16-native-journey` at Sentinel `5f03c35`.

R5D10 exact-build native acceptance completed on 2026-09-17 for Sentinel
`f45e037475d312c22f8915f35e2dc34bede777f5`. Accepted local operator-native artifact
SHA-256 `2168dcd1b32d93bf2a027d124cb98d878eabd29fec250b182f75dc2e5697c6ef`, run
`val-r5d10-native-20260917034132`, carries the bounded `native_proven` label for that
Sentinel SHA only. It is local operator-native evidence and is not live-observed,
external-target, report, submission, or payout proof. It does not itself renew
`OCB-S17`; that renewal completed separately on 2026-09-17 (recorded next).

`OCB-S17` acceptance renewal completed on 2026-09-17 for Sentinel
`f45e037475d312c22f8915f35e2dc34bede777f5`. Accepted local operator-native artifact
SHA-256 `b0edf717ac9c7ff255585cba7ae2c743504f109904836568c4f4989c28370dbb`, run
`val-s17-native-20260918020600` with observe-only lab attestation `6d8fe5f`, carries the
bounded `native_proven` label and re-proves the confinement, expiry, one-time-use,
replay-refusal, and cleanup clauses at the shipping build. The prior `cb3e926` artifact
`c12399451df489228af180f4555631a6b1b9d02b966271ae015e8980fdcd9a5e` remains the
historical proof for that earlier SHA.

OCB-R6 checkpoint (2026-09-18): the passive, unwired search/stopping slice is
suite-proved on branch `ocb/r6-search-stopping`, based on
`0743106f6aac4227e83ad05cdcc468661424de2d`. Delivery identity is recorded in the
OCB-R6 workstream below. The new planner orders only admitted candidates with complete
bound proof costs; it adds no traffic or execution authority. `OCB-S18` covers exact
family accounting, deterministic ordering, failure-driven replanning, and immutable
input-bound stop certificates. Mediator verification is complete — independent focused-suite
reproduction on 3.12.14 (41 passed), hashlib recomputation of the content-addressed,
input-bound stop certificates, and the full repository gate reproduced via the marked/unmarked
split (3396 + 26 = 3422 passed, 1 skipped, 3423 collected). Jason pushed the branch and the
slice is merged to `main` by fast-forward at `7d135bc`. The implementation does not renew
prior-build native evidence.

The OCB-R6 checkpoint on Python **3.12.14** used the same complementary
commands recorded above (the unmarked invocation also retained its generated test
outputs with `--basetemp=/tmp/sentinel-ocb-r6-checkpoint-20260918`):

- Unmarked repository suite: `3396 passed, 1 skipped, 26 deselected, 4 warnings in 34.61s`.
- Separate real-process gate: `26 passed, 115 deselected in 16.00s`.
- Coverage union: **3422 passed, 1 skipped**, all **3423** collected items; the
  **41** new focused tests are unmarked and included in the first invocation.
- The current warnings are two ldap3/pyasn1 deprecations and two aiosqlite worker
  event-loop shutdown warnings. They are reported, not suppressed by this slice.
- `scripts/local-security-check.sh` still exits 1 on inherited baseline matches.
  Every file matching its shell/eval/exec/os.system/secret patterns is byte-identical
  to the base SHA. New files add no matching prohibited operation. The six web-schema
  drift snapshots were not rerun or changed. Both governance debts remain separate.

OCB-R7 Rev 2 implementation checkpoint (2026-09-19): the production-wired candidate
assembler supports captured-request recipes and Family-D LOCAL evidence attestations.
The [slice record](ONE_CLICK_BOUNTY_R7_CANDIDATE_ASSEMBLY_PLAN.md) defines the exact
source boundary and claim-specific refusal semantics. OCB-S19 is suite-proved on Python 3.12.14: the exact unmarked invocation passed
3451 tests with 1 skip and 26 deselections (3 warnings, 36.16s); the separate
`subprocess_spawn` invocation passed all 26 tests with 3452 deselections (2 warnings,
16.83s). The coverage union is **3477 passed, 1 skipped, 3478 collected**. All 34
OCB-S19 cases are included. Push was blocked by execution approval policy; the local
implementation identity and exact blocker are recorded in Workstream 5. Mediator
verification and Jason's separate merge go remain required. This introduces no
execution authority or target traffic and does not renew native evidence.

OCB-R8 / OCB-S20 implementation checkpoint (2026-09-22): the default-off ordinary-click
orchestration coordinator (Option B) landed canonical on `origin/main`. Behind the
`SENTINELFORGE_ORDINARY_CLICK_ORCHESTRATION` gate (default off), the ordinary Scan
sequences one always-A pass plus one pass per profile-selected family among B-D through
the public Foundry URL endpoint, aggregates each family's native terminal state into
eight bounded coordinator states, reports each family's own cleanup outcome, and hands
confirmed findings to the existing OCB-R7 builder. The
[slice record](ONE_CLICK_BOUNTY_R8_ORDINARY_ORCHESTRATION_PLAN.md) defines the exact
source boundary. It wires no OCB-R6 coverage-guided stopping and touches zero frozen
surfaces. OCB-S20 is suite-proved on Python 3.12.14: the unmarked invocation passed
3461 tests with 1 skip and 26 deselections, and the separate `subprocess_spawn`
invocation passed all 26 with 3462 deselections, for a union of **3487 passed, 1
skipped, 3488 collected** (base 3477 plus 10 OCB-S20 cases). The implementer's own push
was blocked by execution approval policy; after independent mediator verification
against the real repository and Jason's separate explicit go, the branch was pushed and
`main` fast-forwarded to it. This introduces no new identity, execution authority, or
target-traffic class, and does not complete the live vulnerable/secure native OCB-S20
journey, which remains a separate post-merge acceptance.

OCB-R8 persona-election local checkpoint: code commit `44c2444` is
production-wired for a signed, exact-origin, two-owned-account passive witness. The
[verification record](../workorders/WO-PERSONA-AUTONOMY-VERIFICATION.md) contains the
fresh native build and backend process identity, positive and two negative scan results,
authority-free durable receipt, and correlated VAL HTTPS target ledger entries. The
positive result elected one witness and zero findings; the controls elected none.
This evidence is bound to `44c2444`, not to a later integration build. No independent
external verifier accepted it, so it adds no `Lab-attested`, `Native-proven`,
`Live-observed`, OCB-S20, or payout status.
The current reconciliation candidate also declines autonomous browser capture when
the scan scope allows only specific URLs or excludes paths on the origin. It checks
the retained peer URL against the scan scope before receipt reservation and navigation.
This target-free guard does not renew the prior VAL result for the integrated build.

Historical OCB-R5 Family E passive-spine checkpoint (2026-09-27):
`R5E1`–`R5E5` are implemented, focused-tested and suite-proved on
`ocb/r5e-workflow-invariant-spine`, from canonical `main`
`6a54d30df8488f4d8cdaa4fbafc7b7600d865a62`. The
[slice record](ONE_CLICK_BOUNTY_R5E_WORKFLOW_INVARIANT_PLAN.md) defines the exact
aggregate-limit shape, five layer contracts and declared E5 stop boundary. No
production caller exists; E1–E3 are pure and E4–E5 perform local persistence only.
The independent terminal predicate is a deterministic outcome evaluator, not
independent evidence of an observed target-side effect. `OCB-S21` is registered and
deferred. Python 3.12.14's complementary gate passed **3618 + 27 = 3645** tests
with one skip, covering all **3646** collected items: exactly **147** new Family-E
cases over the 3499-item base inventory. The marked command includes the existing
tenth security-baseline file missing from the historical nine-file header command.
At that checkpoint, all commits were local; branch push was rejected by execution
approval policy and left to Jason. No lab, native, live or payout claim was advanced.

Current-tree reconciliation (2026-10-28, based on `2df8104`): Family E through R5E9
and Family F through R5F9 are present in canonical source. The Foundry route imports
both one-click paths; workflow finding promotion is separately gated and default off.
The concurrency thin-specification path remains triage-only, without finding
promotion. These source facts do not establish current-build native, live-target,
submission or payout evidence. The 2026-09-27 checkpoint above remains a historical
snapshot, not a current branch-publication or implementation gate.

Last reconciled for Family E/F source state: 2026-10-28 (base `2df8104`)

## 1. Purpose

This document answers three questions in one place:

1. What is Sentinel ultimately trying to deliver?
2. Which parts are actually implemented, integrated, and externally evidenced now?
3. What is the single forward order from the current repository to the product finish
   line?

It does not replace the detailed contracts in the source plans. It is the program map
above them. When a source plan's old "current" statement conflicts with this ledger,
use current code and tests first, this verified ledger second, and the old statement as
historical context only.

This is a documentation and sequencing contract. It grants no execution authority,
adds no target traffic, and weakens no safety gate.

## 2. Product finish line

From one ordinary bug-bounty scan, Sentinel should be able to:

1. accept an explicitly authorized target and optional operator-provided personas;
2. reconstruct the target's relevant resources, actions, identities, and constraints;
3. rank payout-relevant security goals and choose the smallest supported proof topology;
4. safely acquire or manufacture only the owned prerequisites needed for that proof;
5. execute bounded counterexamples through the existing policy, scope, ownership,
   provenance, budget, and receipt gates;
6. learn from denials and observations without silently increasing authority;
7. independently confirm a security-property violation;
8. promote only completed, positively stored proof into a canonical finding;
9. produce one deterministic, receipt-bound, sanitized `SubmissionCandidate`; and
10. present the result to the operator for review and external submission.

The operator remains the final external actor. The finish line does not include
automatic submission, permission inference, CAPTCHA bypass, public-target mutation,
or a promise that every target produces a finding.

In plain language: one click should carry an authorized assessment from discovery to a
reviewable bounty draft when Sentinel can prove a real issue safely. Today, Sentinel can
do that for a narrow controlled authorization path and can produce a receipt-bound
finding candidate for narrow graph-bound prerequisite omission and reordering paths.
Family C now has suite-proved role/membership contracts, exact runtime binding, an
atomic execution claim, and a default-off owned setup/revocation/protected-effect
lifecycle with an independent oracle. Its bounded coordinator is production-wired to
the ordinary Scan path. `OCB-S16` now has exact-SHA external and actual
Swift/WKWebView loopback evidence covering both twins, exact retained native sessions,
receipt reuse across real app restarts, cleanup, ordinary Scan persistence, and three
fresh-state cycles. The accepted revocation-survival scenario is native-proven;
production also admits an active-role escalation verdict that is suite-proved but not
covered by that native artifact. R5C7 now seals the server-side role profile against
mixed modes and ambient backend composition. The valid Sentinel portion of R5C8
restores generated-project parity. The attempted lab-side verifier extension is not
accepted evidence. The separately completed R5C9 renewal opens Family D without
closing broader membership-creation, role-assignment, or administrative-boundary
shapes. R5D1 supplies the passive typed capability contract and logical classifier;
R5D2 adds a passive owned-world, tenant, origin, and current-capture evidence binding
plus deterministic offline evaluator. R5D3 adds an explicit immutable ledger and pure
first-consumption/replay/budget-exhaustion transition semantics. R5D4 persists those
transitions through an append-only exclusive-create store that survives restart and
refuses cross-process double consumption. R5D4 is active only for bounded local
filesystem I/O. R5D5 adds a separately admitted absolute wall-clock window and a pure
evaluator that composes it with R5D1's logical verdict at a caller-injected instant.
R5D6 reads one real clock instant, delegates its classification to R5D5, and combines
that result with an already-computed R5D3 verdict in an ephemeral terminal receipt
value. R5D7 persists that public projection through an append-only, content-addressed
local store and reloads it as a distinct inert value. R5D8 consumes one completed
R5D6 receipt, runs a fixed five-observation capability-effect matrix through an
injected transport, evaluates content-addressed effects independently, and requires
verified cleanup. R5D9 supplies the concrete PolicyExecutor transport and an exact
mutually exclusive `/behavioral-authorization` profile behind the existing default-off
execution gate and root receipt. R5D10 preserves that target-request count and order,
five phase outcomes, oracle/confinement/consumption decisions, cleanup, and failure
behavior while adding a strict evidence-export seam to each authoritative completed
inner receipt. The versioned evidence is bounded to 256 KiB, admits only
`controlled_in_memory_twin`, `controlled_owned_lab`, or `unknown` runtime
classifications, and is stored with its journal, CAS, receipt, audit, and canonical
database state outside every Git worktree.
One promotion service, default-off under
`SENTINELFORGE_BEHAVIOR_CAPABILITY_FINDING_PROMOTION`, validates the retained source
and commits one Observation, replay-leak Finding, canonical events, and successful
journal result in the original assessment. The same service handles initial promotion,
explicit retry, and bounded startup reconciliation without transport, browser, capture,
credential-refresh, or cleanup access. Gate state and bounded attempt history remain
in journal/audit state and never change finding identity. Direct Foundry and ordinary
phase-only Scan callers share the service; capability scans suppress ordinary
follow-on scanning and verification rather than widening the accepted matrix.

The existing secure and replay-leaking twins and explicitly owned controlled-lab
targets are the only execution scope for this slice. No external target, report, or
submission occurred. The separately authorized R5D10 exact-build native run and lab
attestation completed on 2026-09-17 against Sentinel
`f45e037475d312c22f8915f35e2dc34bede777f5`, accepted as local operator-native artifact
SHA-256 `2168dcd1b32d93bf2a027d124cb98d878eabd29fec250b182f75dc2e5697c6ef`. The
accepted 2026-09-06 OCB-S17 artifact is native-proven for Sentinel `cb3e926`; its
confinement, expiry, one-time-use, replay-refusal, and cleanup clauses are separately
native-proven at `f45e037` by the 2026-09-17 renewal artifact
`b0edf717ac9c7ff255585cba7ae2c743504f109904836568c4f4989c28370dbb`, run
`val-s17-native-20260918020600`.
Payout evidence remains open.
The external `OCB-S15` gates pass against vulnerable and secure loopback twins,
including capture freshness, durable denial replay, ordinary-Scan persistence, and an
exact adjacent-order counterfactual. Sentinel cannot yet search and prove the full
planned family set or honestly certify that all valuable paths were exhausted.

## 3. Document authority and ownership

| Source | Role now | What it owns | What it must not be used for |
|---|---|---|---|
| This master plan | Program authority | Current status, cross-plan mapping, critical path, exit gates | Detailed implementation design |
| [`ONE_CLICK_BOUNTY_RECONCILIATION_PLAN.md`](ONE_CLICK_BOUNTY_RECONCILIATION_PLAN.md) | Detailed product contract and backlog | OCB-R0 through OCB-R9 requirements, safety invariants, proof families, acceptance definitions | Its stale baseline or unchecked summary as current truth |
| [`behavioral-counterexample-engine.md`](behavioral-counterexample-engine.md) | Implementation record | Why the behavioral components and gates were introduced | Forward priority or current suite status |
| [`ONE_CLICK_BOUNTY_ROADMAP.md`](ONE_CLICK_BOUNTY_ROADMAP.md) | Historical roadmap | Original milestones, phases, and product intent | Its old "immediate next slice" as the current next task |
| [`SENTINEL_VISUAL_ACCEPTANCE_LAB_PLAN.md`](SENTINEL_VISUAL_ACCEPTANCE_LAB_PLAN.md) | Lab design and safety contract | Twin design, evidence layers, native journey, acceptance criteria | Proof that a Sentinel integration run occurred |
| [`CANONICAL_ID_REGISTRY.json`](CANONICAL_ID_REGISTRY.json) | ID authority | Stable `LAB-*`, `OCB-*`, `DB-*`, and registered Family-slice identifiers | Implementation or pass status |
| `sentinel-visual-acceptance-lab` repository | Executable external verifier | Scenario implementations, run manifests, attestations, and artifacts | Sentinel implementation truth |
| Current production callers and tests | Implementation truth | What can run, under which gates, at the recorded SHA | Product, native, or payout acceptance by themselves |

### Update rule

Every completed work order must update the relevant detailed plan and this ledger in the
same change or in an immediately following documentation-only change. A stage is never
advanced from a commit message alone.

Every OCB slice must also produce at least one focused commit and push it to the shared
remote. Record the pushed commit SHA in the slice handoff before calling the slice
complete. Multiple commits are allowed when the slice has independently reviewable
units, but unrelated OCB slices must not be collapsed into one commit. If a push is
blocked, report the blocker and leave the slice explicitly incomplete.

### Living checklist convention

The forward workstreams and dashboard are also the program's visual to-do list:

- `[x]` means the named bounded item is implemented and its cited checkpoint exists;
- `[ ]` means required work or evidence remains, including partially implemented items;
- a checked implementation slice does not check off its parent stage, external gate, or
  higher evidence label;
- each completed slice adds its pushed commit and concise proof note beneath the owning
  workstream before the next slice begins; and
- dependencies discovered from current code may be added as indented sub-items, but
  closed items are not silently renamed or rewritten to make the sequence look cleaner.

At each slice closeout, update the repository snapshot, relevant ledger row, owning
workstream checklist, immediate-next decision, dashboard, and any changed gate result.
Keep unresolved security, native, live, and external evidence visibly unchecked.

Repository boundaries are part of the evidence contract. A SentinelForge task may cite
an already accepted immutable lab artifact recorded here, but it must not inspect,
modify, test, commit, push, merge, delete, or otherwise administer the sibling visual
acceptance repository. In a separately scoped native run, the operator starts the
complete real SentinelForge app and its own loopback backend; the observe-only lab
starts its website, reads the authenticated public API plus target ledger, and attests
the Sentinel SHA. No app, ZIP, backend package, sidecar, or source import crosses the
repository boundary. Cross-repository work produced outside that boundary is
quarantined, cannot satisfy a checkbox, and must be recorded as such rather than
normalized into the plan after the fact.

Start every OCB slice from the current synchronized `main` on one dedicated short-lived
`ocb/<slice-slug>` branch. A slice branch contains only that slice and its required tests,
evidence, and documentation. Push the branch early for remote visibility, but do not
merge it until the slice gates pass and the handoff is reviewed. After merge, resync
`main` before creating the next slice branch. Direct slice development on `main` is not
allowed.

Keep SentinelForge tasks in `workspace-write`. When protected `.git` metadata blocks an
otherwise authorized branch, commit, fetch, or push, approve only that exact Git
command outside the sandbox; never remove the repository fence to solve Git
writability.

## 4. Evidence vocabulary

These labels are intentionally non-substitutable. The implementation labels are
progressive. `Lab-attested`, `Native-proven`, and `Live-observed` are acceptance
dimensions that may overlap; neither native nor live evidence implies the other.

| Label | Meaning |
|---|---|
| Designed | A reviewed contract exists; no implementation claim. |
| Implemented | Production code exists and focused tests exercise it. |
| Production-wired | A real API, scheduler, scan, or UI caller can reach it under its gates. |
| Suite-proved | The complete repository suite passes at the stated SHA. |
| Lab-attested | The external lab recorded the operator journey and supporting evidence. |
| Native-proven | The external verifier exercised the actual product UI/runtime path and bound the result to the stated build; loopback evidence is permitted and remains loopback-only. |
| Live-observed | An external driver exercised a running Sentinel build and bound the artifact to its SHA. |
| Payout-proven | A real authorized program accepted the finding or paid it. |

No label silently substitutes for another. In particular, a green test suite is not a
live-observed result, a protocol-driver run is not automatically native, and a native
or live loopback result is not public-target or payout proof.

## 5. Verified baseline

### Sentinel repository

- Family-E code checkpoint: local `2fc28add4a5b6bf1e7bbd6c898d0e03953e4fcfc`
  on `ocb/r5e-workflow-invariant-spine`, from `6a54d30`. All five passive layers are
  focused-tested (42 + 25 + 22 + 29 + 29 = **147** new cases) and suite-proved.
  Base full-tree collection was measured at **3499** before edits. The final
  unmarked command passed **3618**, with **1 skipped, 27 deselected, 3 warnings in
  39.78s**; the separate ten-file marked command passed **27**, with **115 deselected
  in 16.64s**. Union: **3645 passed, 1 skipped, 0 failed**, all **3646** items,
  exactly **3498 + 147** passing cases. The code identity plus additive registry/docs
  change defines this checkpoint; no second full baseline run is claimed. Branch
  push was rejected before execution: `approval required by policy, but AskForApproval
  is set to Never`. All commits remain local and publication is left to Jason; no
  alternate publication path or merge occurred. This does not renew native/live
  evidence. The warnings remain the two ldap3/pyasn1 deprecations and one existing
  scheduling-sensitive aiosqlite closed-event-loop worker warning.
- The current marked set contains **27** tests, including the existing
  `tests/unit/test_local_security_check_baseline.py` added after the historical
  nine-file command in this header. Include that tenth file in the separate marked
  invocation for complete two-invocation coverage. Family-E's fresh-exec process
  proofs run in the unmarked invocation without importing the parent's extensions.
- At this base the unmodified local security script actually exits **0** with no
  new/Family-E violation; reviewed prohibited-pattern matches are now baselined.
  Its existing repository-wide Ruff, example-secret and unavailable-Bandit warnings
  remain debt. All ten new Python files pass targeted Ruff/format and syntax checks.
- R5D9 source baseline: clean R5D8 tip at
  `852138cdd35a330d9204f957f38cee55e2e052f8`; this includes the suite-proved R5D8
  injected effect oracle and verified-cleanup executor, and the Sentinel-only R5C8
  implementation remains merged at `87057b8`.
- The R5D1 work-order handoff records R5C9 current-SHA acceptance as passed and
  mediator-verified on 2026-08-26 against the unchanged verifier at Sentinel
  `dfccecc`. This SentinelForge slice accepts that gate record without inspecting,
  changing, or importing from the separate lab repository.
- Commits `580080a` and `85b0755` retain the historical fact that a producer built and
  documented an app candidate. That package is not required by the acceptance topology,
  satisfies no R5C9 checkbox, and is not the basis for forward work. The unmerged
  `ocb/r5c9-runtime-handoff` sidecar branch is abandoned and nothing from it lands.
- Accepted native evidence remains bound to `ocb/s16-native-journey` at Sentinel
  `5f03c35`; the native-journey implementation began at `fd57721` and its original
  Family-C branch chain was created from `main` at `fc1e997`.
- Python: declared 3.12 environment; the verification run used Python 3.12.12.
- Full suite at R5C8 on 2026-08-24:
  `2745 passed, 1 skipped, 3 warnings in 36.01s`.
- Full suite for the passive R5D1 checkpoint on 2026-08-26:
  `2795 passed, 1 skipped, 3 warnings`. R5D1 adds exactly 50 passing tests;
  the skip and warning counts are unchanged.
- Full suite for the passive R5D2 checkpoint on 2026-08-26:
  `2842 passed, 1 skipped, 3 warnings`. R5D2 and the required slice-registry repair add
  47 passing cases; the skip and warning counts are unchanged.
- Full suite for the passive R5D3 checkpoint on 2026-08-27:
  `2884 passed, 1 skipped, 3 warnings in 39.24s`. R5D3 adds exactly 42 passing cases
  over the R5D2 baseline; the skip and warning counts are unchanged. The focused R5D3
  file is `42 passed`, and the canonical-ID registry file remains `3 passed`.
- Full suite for the durable, production-unwired R5D4 checkpoint on 2026-08-27:
  `2917 passed, 1 skipped, 4 warnings in 38.87s`. R5D4 adds exactly 33 passing cases over the
  R5D3 baseline: 24 durable-store cases and 9 additive R5D3 reload/serialization
  cases. The original 42 R5D3 cases remain unchanged and passing; the combined R5D3
  and R5D4 focused checkpoint is `75 passed`, and the canonical-ID registry file
  remains `3 passed`. The skip count is unchanged; the final run reported one more
  scheduling-sensitive pre-existing `aiosqlite` warning than the R5D3 checkpoint.
- Full suite for the passive, production-unwired R5D5 checkpoint on 2026-08-27:
  `2988 passed, 1 skipped, 3 warnings in 38.51s`. R5D5 adds exactly 71 passing cases
  over the R5D4 baseline; the skip count is unchanged. Its focused runtime-expiry file
  is `71 passed`, and the exact runtime-expiry plus canonical-ID checkpoint is
  `74 passed`. The warning count is one below the final R5D4 run because the documented
  scheduling-sensitive pre-existing `aiosqlite` closed-event-loop warning occurred
  once rather than twice; the two dependency deprecations are unchanged.
- Full suite for the real-clock, target-passive, production-unwired R5D6 checkpoint on
  2026-08-27: `3051 passed, 1 skipped, 4 warnings in 39.16s`. R5D6 adds exactly 63
  passing cases over the R5D5 baseline; the skip count is unchanged. Its focused
  execution-receipt file is `63 passed`, and the exact execution-receipt plus
  canonical-ID checkpoint is `66 passed`. The warning count is one above the R5D5 run
  because the documented scheduling-sensitive pre-existing `aiosqlite`
  closed-event-loop warning occurred twice rather than once; the two dependency
  deprecations are unchanged.
- Full suite for the durable-local, target-passive, production-unwired R5D7 checkpoint
  on 2026-08-30: `3106 passed, 1 skipped, 4 warnings in 41.14s`. R5D7 adds exactly 55
  passing cases over the R5D6 baseline; the skip count is unchanged. Its focused store
  file is `55 passed`, and the exact R5D6, R5D7, and canonical-ID checkpoint is
  `121 passed`. The warning count and categories are unchanged from R5D6: two
  dependency deprecations and two occurrences of the documented scheduling-sensitive
  pre-existing `aiosqlite` closed-event-loop warning. No warning is emitted by or
  attributed to R5D7.
- Full suite for the default-off, injected-transport, production-unwired R5D8
  checkpoint on 2026-08-31: `3150 passed, 1 skipped, 2 warnings in 35.85s`. R5D8 adds
  exactly 44 passing cases over the R5D7 baseline; the skip count is unchanged. Its
  focused effect-oracle file is 44 passing cases, and the exact R5D6, R5D8, and
  canonical-ID checkpoint is `110 passed in 0.61s`. The two warnings are the unchanged
  dependency deprecations. The count is two below R5D7 because the documented
  scheduling-sensitive pre-existing `aiosqlite` closed-event-loop warnings did not
  occur in this final run. No warning is emitted by or attributed to R5D8.
- Full suite for the default-off, concrete-transport, Foundry-wired R5D9 checkpoint on
  2026-09-02: `3171 passed, 1 skipped, 5 warnings in 36.73s`. R5D9 adds the concrete PolicyExecutor adapter,
  triage-only dispatcher, exact Foundry profile, controlled secure/leaking target
  proof, and fail-closed real cleanup without external traffic. The exact new-module,
  R5D8-guard, and canonical-ID checkpoint is `64 passed in 0.91s`; the broader
  six-file Family-D/Foundry checkpoint is `274 passed in 2.53s`. The two dependency
  deprecations and three occurrences of the scheduling-sensitive pre-existing
  `aiosqlite` closed-event-loop warning account for the warning set; no warning is
  emitted by or attributed to R5D9.
- R5D10 is implemented on a dedicated slice branch from clean `main` at
  `cb3e9267d887e68007b804277b00f50929ba7786`. It adds the durable inner-evidence,
  strict replay predicate, original-assessment admission, default-off local promotion,
  bounded recovery/status, scan wiring, and independent-verification surfaces described
  below. Exact focused and complementary two-invocation full-surface results are
  recorded above. Their union covers the complete repository suite, so the changed
  build is suite-proved.
- The former 17-skip backlog has been reduced to one remaining conditional skip:
  `tests/verification/test_websocket_terminal_bidirectional.py` skips because
  `/ws/terminal` is absent.
- The final R5D4 full run is logic-green, but not warning-clean: two dependency
  deprecations and two occurrences of the pre-existing scheduling-sensitive
  `aiosqlite` closed-event-loop thread warning were reported. A preliminary R5D4 full
  run reported only one such occurrence; no warning is suppressed or reclassified.
- `scripts/local-security-check.sh` remains red on repository-wide broad-text matchers,
  missing Bandit, and Ruff debt outside the bounded Family-D slices. Its R5D4
  checkpoint exits 1 on that documented baseline and reports no changed-R5D4-file
  violation; targeted Ruff passes every changed R5D4 Python file.
- The R5D5 security-check checkpoint also exits 1 on that same repository-wide
  baseline; none of its reported locations is an R5D5 changed file. Targeted
  `ruff check` and `ruff format --check` pass all three changed Python files, and
  `git diff --check` is clean.
- The R5D6 security-check checkpoint also exits 1 on the same repository-wide
  broad-text matcher, missing-Bandit, and unrelated-Ruff baseline. Targeted `ruff
  check` and `ruff format --check` pass all four changed Python files, including the
  narrowed R5D5 compatibility guard, and `git diff --check` is clean.
- The R5D7 security-check checkpoint also exits 1 on the same repository-wide
  broad-text matcher, missing-Bandit, and unrelated-Ruff baseline. Targeted `ruff
  check` and `ruff format --check` pass all four changed Python files, including the
  narrowly updated R5D6 consumer guard, and `git diff --check` is clean.
- The R5D8 security-check checkpoint also exits 1 on the same repository-wide
  broad-text matcher, missing-Bandit, and unrelated-Ruff baseline. Python syntax and
  targeted changed-file Ruff pass, and the script identifies no R5D8-file violation.
- The R5D9 security-check checkpoint exits 1 on the same repository-wide broad-text
  shell/dynamic-execution matchers, potential-secret examples, missing Bandit, and
  unrelated Ruff baseline. Python syntax passes, no reported broad-text location is an
  R5D9 changed file, and targeted Ruff passes every changed Python file. The concrete
  transport and route introduce no prohibited subprocess, dynamic-execution,
  hardcoded-secret, or SQL construction pattern; the inherited debt remains open.
- R5D9 targeted `ruff check` passes all eight changed Python files, and format checking
  passes the six new or narrowly changed Family-D/registry files. The required legacy
  `foundry.py` and `test_foundry_router.py` files fail whole-file Ruff formatting at
  both the exact R5D8 parent and the R5D9 checkpoint; they retain that inherited
  baseline instead of taking unrelated whole-file formatting churn. `git diff --check`
  is clean.
- Sentinel commit `8329be8` adds the required interaction and Family-C role gates to
  `ui/project.yml`, regenerates the committed schemes, and makes
  `tests/unit/test_acceptance_scheme.py` require exact project-spec/scheme environment
  parity while preserving a behavior-gate-free standard scheme.
- The exact `5f03c35` SentinelForge-Acceptance Debug build succeeded on 2026-08-24.
  Its executable SHA-256 is
  `186b243a6ec8e19c76dd9421381264f7f1996b414c617883cae27ecc31bea518`.

### External visual acceptance lab

`OCB-S17` native acceptance completed on 2026-09-06 against Sentinel
`cb3e9267d887e68007b804277b00f50929ba7786`. The accepted local operator-native
artifact is content-bound by SHA-256
`c12399451df489228af180f4555631a6b1b9d02b966271ae015e8980fdcd9a5e` and carries
the bounded `native_proven` label for that Sentinel SHA only. It banks the controlled
secure/vulnerable twin behavior: target-request count and order, the five phase
outcomes, oracle and confinement/consumption decisions, cleanup, and failure behavior.
It is local evidence, not public-target or payout proof. R5D10 changes evidence export,
local persistence, promotion, and scan reachability after that checkpoint; this artifact
does not attest the changed build, which required its own separately authorized
exact-build acceptance. That acceptance completed on 2026-09-17 as artifact SHA-256
`2168dcd1b32d93bf2a027d124cb98d878eabd29fec250b182f75dc2e5697c6ef` for Sentinel
`f45e037475d312c22f8915f35e2dc34bede777f5`, and covers the R5D10 gate clauses only. It
does not re-prove the `OCB-S17` confinement, expiry, one-time-use, replay-refusal, and
cleanup clauses at the changed build. That renewal completed separately on 2026-09-17 as
local operator-native artifact SHA-256
`b0edf717ac9c7ff255585cba7ae2c743504f109904836568c4f4989c28370dbb`, run
`val-s17-native-20260918020600` with observe-only lab attestation `6d8fe5f`, carrying the
bounded `native_proven` label for Sentinel `f45e037` and re-banking the controlled
secure/vulnerable twin behavior at the changed build.

Family-C external and native evidence was generated and inspected on 2026-08-24. Its
accepted baseline remains the Family-C checkpoint described below.

- Native verifier code checkpoint: `3511bf6ec450f184a8ba300bfa251be70116be59`;
  corrected evidence commit `25a81e0` on pushed branch
  `ocb/s16-native-acceptance`. The correction expands the verifier commit to its
  actual full SHA; the journey payload is unchanged.
- Artifact `val-s16-native-family-c-20260824-r5` passed against Sentinel
  `5f03c35789e555a22e284806b05771d6b070d4e5`. SHA-256
  `ec758a046f8fe911148413d7baa2ffee67f8ad0ffaf59c9920bc58134c5c224b`
  binds three pair-level fresh-state vulnerable/secure cycles, 12 native Scans, six
  real app restart retries, 48 exact governed role actions, zero additional governed
  role actions on retry, exact session order, verified cleanup, and zero residue.
- The artifact records `native_app_exercised: true`, `loopback_only: true`, no open
  obligations, and the bounded evidence label `native_proven`. It does not establish
  public-target acceptance or payout.
- The 48-action and retry-delta counters cover the governed role-action ledger, not all
  HTTP routes served by the loopback target. Login, app-shell, control, and cleanup
  traffic is not included in those two counters.
- The reconciled SUT, verifier, and executable hashes match the retained checkouts and
  binary. The verifier accepted those identities as operator inputs; it did not itself
  prove clean checkouts, source-to-build provenance, or PID-to-executable identity.
- Quarantined boundary violation: R5C8 lab residue was produced from a Sentinel-scoped
  task and therefore supplies no Sentinel verifier, provenance, build, native, or live
  evidence and satisfies no R5C8 or R5C9 checkbox. Its legitimacy and disposition
  belong to a separate lab-side task. SentinelForge does not cite the residue's lab SHAs
  as its own work or grant authority to inspect or administer it here.

- Prior protocol-bridge Family-C checkpoint: pushed branch `ocb/s16-live-acceptance` at
  `fb142925afc5304fab39940dec69f261826b0e59`.
- External artifact `val-s16-live-family-c-20260824` passed against Sentinel
  `ff799a7eee735836a8ec1acfcc1cc61d992c2318` and is content-bound by SHA-256
  `838108e8d2b317c6755409c1911c7c09c2919808b258d0eae4e1da652c3c5f53`.
- The artifact is `live_observed` external-loopback evidence and explicitly records
  `native_app_exercised: false`; it is not native or payout proof.
- Older lab snapshot inspected for historical native evidence: branch
  `db-r1-s15-twin` at `529ec4e`.
- LAB-S01 through LAB-S10 each have at least one passing `operator_attested` artifact. These are lab-side
  scenario/operator results, not ten current-Sentinel native integrations.
- The inspected LAB-S10 artifact has a clean-seed streak of one; it does not satisfy the
  plan's three-consecutive-run native criterion.
- DB-S15 has a live external `pass` artifact bound to Sentinel `375137f`. It proves
  persona continuity, stale-credential refusal, canonical finding production, Verify
  binding, and zero cleanup residue for that exact run.
- DB-S15 is valid historical live evidence, but it is not a current-`ff799a7` artifact.
- No inspected artifact establishes a real public bug-bounty acceptance or payout.

## 6. Where the program is now

### Canonical OCB-R0 through OCB-R9 ledger

| Stage | Current state | What is real now | What remains before stage closure |
|---|---|---|---|
| OCB-R0 Safety and evidence kernel | Complete and suite-proved | Canonical scope, egress, proof mode, owned-lab activation, receipts, evidence identity, exact principal resolution, typed admission, and fail-closed policy paths | Preserve as an invariant; new families must not bypass it |
| OCB-R1 Payout goal and topology model | Implemented and consumed passively | `PayoutGoalTopologyPlanner` selects bounded zero-, one-, paired-, role-, lifecycle-, and callback-world requirements; DB-R1 makes the payout plan drive frontier selection | Expand impact/program semantics only as required by a proof family; `OCB-S11` remains an acceptance reservation |
| OCB-R2 Semantic reconstruction | Implemented, bounded, passive | Unified REST, GraphQL, DOM/form, JavaScript, source-map, OpenAPI, lifecycle, and browser-transition catalog with evidence-strength separation | Broaden source coverage only against named sink deficits; `OCB-S12` is not a lab implementation |
| OCB-R3 Constraint learning and replanning | Implemented, passive | Typed constraint ledger and deterministic replanning influence the selected frontier without granting authority | Feed real execution outcomes from additional proof families; retain `OCB-S13` denial/replan evidence |
| OCB-R4 Generalized experiment kernel | Substantially implemented; topology-general wiring incomplete | Sealed SDK, atomic admission, authorization and omission backends, owned lifecycle manifest compiler, runtime substitution, one-use claims, budgets, provenance, and cleanup | Unify provisioning, proof, oracle, cleanup, and receipt completion under one production coordinator for every supported topology |
| OCB-R5 family A: authorization monotonicity | Complete for the bounded controlled-read slice and production-wired | Path, query, JSON, form, and persisted-GraphQL ownership locators; paired owned reads; independent oracle; ordinary one-click selection and gated dispatch | Treat this as one closed proof slice, not completion of all authorization testing; keep current lab evidence SHA-qualified |
| OCB-R5 family B: state-machine safety | Closed for the bounded omission and reordering scope | Exact-terminal payout selection, three fresh owned worlds, sealed baseline/treatment/control dispatch, canonical effect comparison, omission cross-world rejection, exact adjacent-order swap evidence, verified cleanup, receipt completion/replay refusal, ordinary-click coordination, receipt-bound finding construction, durable denial evidence, and prior/current capture freshness. Omission passed at Sentinel `23709f4` / lab `f9e8a76`; reordering passed at Sentinel `6a1895d` / lab `1e51d53`. | Preserve regressions; defer broader replay and stale-state capability/effect contracts until their positive effect semantics are defined |
| OCB-R5 family C: role and membership safety | Accepted revocation-survival scenario is prior-SHA native-proven; R5C7 profile isolation and R5C8 Sentinel scheme parity are suite-proved; the R5C9 current-SHA acceptance renewal is mediator-verified, while broader membership-creation, role-assignment, and administrative-boundary shapes remain open and deferred | Typed role/membership fixture, monotonicity proof and admission, exact runtime/effect binding, atomic receipt/budget claim, eight-unit exact-session native replay, target-side active/revoked observations, independent protected-effect evaluation, verified cleanup, strict completed/aborted receipts, two-level retry deduplication, truthful default-off status, canonical routing of completed positive proof, mutually exclusive role-profile selection, generated Acceptance parity, three prior pair-level fresh vulnerable/secure Swift/WKWebView cycles, and the separately recorded current-SHA renewal | Preserve the exact R5C9 acceptance claim and boundaries; the broader Family-C shapes remain open and deferred and are not part of Family D |
| OCB-R5 family D: capability safety | R5D1-R5D9 retain their bounded contracts; R5D10 is production-wired and suite-proved for strict durable inner evidence, default-off local replay-leak promotion/recovery, and phase-only Scan selection by the complementary repository gate recorded above | R5D10 preserves the accepted `cb3e926` five-phase controlled-twin execution behavior while retaining a versioned, redacted evidence source no larger than 256 KiB. One journaled service validates the strict replay predicate and atomically commits one original-session canonical Observation/Finding result. Production evidence paths must resolve outside every Git worktree. Status, promotion, retry, and bounded reconciliation inspect only local evidence and add zero target requests; the secure control and every non-matching refuted shape remain non-findings. | Preserve the suite-proved repository gate and the accepted 2026-09-17 exact-build native result for `f45e037`, local operator-native artifact `2168dcd1…`, which covers the R5D10 gate clauses only. `OCB-S17` is native-proven at `cb3e926` (local operator-native artifact `c1239945…`) and, by its 2026-09-17 renewal, at `f45e037` (local operator-native artifact `b0edf717…`, run `val-s17-native-20260918020600`, OCB-S17 clauses). Independent effect-occurrence proof and submission material remain later work. |
| OCB-R5 family E: workflow and business-logic safety | R5E1–R5E9 are present in the canonical tree; bounded workflow-effect one-click has a Foundry caller, and finding promotion has a separate default-off gate | The historical R5E1–R5E5 passive foundation is extended by an independent injected-transport effect oracle, bounded admitted transport, Foundry composition, and a typed durable promotion path | Preserve the default-off gates and exact evidence/admission boundaries; current-build native and live acceptance under OCB-S21 remain open, as does the A–D-loop-measured milestone |
| OCB-R5 family F: concurrency safety | R5F1–R5F9 are present in the canonical tree; bounded concurrency-effect one-click and capture-bound thin-specification selection have a default-off Foundry caller | Passive concurrency contracts, schedule ledger, inert evidence, injected-transport effect oracle, admitted transport, and triage-only Foundry composition | Preserve the admission and origin gates; finding promotion and current-build native/live acceptance remain open |
| OCB-R6 Coverage-guided search and stopping | Suite-proved passive/unwired bounded slice; mediator-verified and merged to `main` at `7d135bc` | High-value sink ledger, exact marginal-value ordering, complete proof-budget bounds, typed-constraint and recorded-outcome replanning, A-D coverage accounting, and immutable input-bound stop certificate; `OCB-S18` focused proof is included in the full checkpoint | Mediator-verified against the real repo, suite, and recomputed certificates; merged by fast-forward. No production caller; unsupported proof costs/outcomes remain explicit. Live orchestration is OCB-R8 / OCB-S20 |
| OCB-R7 Submission-grade candidate assembly | Rev 2 is present in canonical `main` per the merged checkpoint above | One-lineage immutable `SubmissionCandidate` on Verify, Cortex, AI, and scans: Shape R from actually retained request commitments, Shape A from eligible Family-D LOCAL evidence; minimized proof, honest impact, sanitization, deduplication, claim-specific refusal, and owned-draft teardown | Automatic upstream captured-proof promotion, native/external submission, and payout remain outside this slice |
| OCB-R8 Operational one-click completion | Partial for OCB-R5 families A-C plus a phase-only default-off Family-D scan profile; persona election is a local checkpoint | Direct Foundry and ordinary Scan capability executions share one evidence/admission/promotion service. The persona-election checkpoint at `44c2444` adds signed two-account passive selection and an authority-free VAL witness with zero canonical findings. This does not complete acquisition, stopping, report, or submission handoff. | Independently verify the integrated persona build before claiming this slice closed; preserve the suite-proved R5D10 gate while completing acquisition, replanning, stop status, and report handoff; prove `OCB-S20` without treating prior-SHA artifacts as changed-build evidence. |
| OCB-R9 Real-target validation and payout acceptance | Evidence in progress | Family C retains exact-SHA native loopback evidence; Family D has local operator-native `OCB-S17` evidence at `cb3e926` (artifact `c1239945…`) and at `f45e037` (2026-09-17 renewal artifact `b0edf717…`, run `val-s17-native-20260918020600`), plus local operator-native R5D10 exact-build evidence at `f45e037` (artifact `2168dcd1…`, run `val-r5d10-native-20260917034132`, R5D10 gate clauses only); LAB-S01 through LAB-S10 have operator-attested passes; DB-S15 is live-observed on loopback at Sentinel `375137f`. A bounded Doppler Share external-target denial is live-observed on Sentinel `54bb7e9` ([record](H1_DOPPLER_SHARE_URL_SCAN_2026-12-19.md)); no bypass, canonical finding, submitted report, or payout is established. | Resolve or baseline the remaining release-gate debt at a release SHA, run separately authorized exact-build acceptance where required, then conduct separately authorized real-program validation; only an accepted or paid finding earns payout-proven status. |

### What DB-R1 actually changed in this map

DB-R1 was not a new proof-family stage. It reconciled identity, evidence, admission,
finding, reporting, and graph ownership across the existing stages:

- WO01-WO07 established canonical assessment identity and evidence persistence.
- WO08-WO10 bound promotion and frontier selection to receipts and payout plans.
- WO11-WO19 moved proposals, Ghost, Verify, reports, graphs, and policy onto canonical
  typed contracts and removed the superseded CAL runtime.
- WO21-WO22 enforced exact principal identity across Verify and Wraith.
- WO-A closed the completed behavioral proof to canonical finding seam.
- WO-B through WO-M repaired genuine regressions, aligned stale contracts, declared the
  Python environment, and removed test-order/environment ambiguity.

That work hardened the horizontal platform beneath OCB-R4 through OCB-R8. It did not,
by itself, complete OCB-R5 families B-F, generalized OCB-R6 stopping, full OCB-R8
orchestration, or OCB-R9 payout proof.

## 7. Translation from the older plans

| Older roadmap or plan concept | Canonical home now | Current interpretation |
|---|---|---|
| Roadmap M1 / Phase 1 unified click | OCB-R8 | UI/API entry exists, but only the narrow supported proof path is end to end |
| Roadmap Phase 2 acquisition controller | OCB-R2, OCB-R3, and OCB-R8 | Bounded safe-read acquisition and obligation-directed replanning exist; broad authenticated/navigation acquisition remains demand-driven |
| Roadmap Phase 3 semantic reconstruction | OCB-R2 | Implemented as a bounded passive catalog |
| Roadmap Phase 4 experiment/oracle SDK | OCB-R4 | Core SDK/admission/backends exist; topology-general production coordination remains |
| Roadmap Phase 5 proof families | OCB-R5 families A-F | A is closed narrowly, B is closed for its bounded scope, C is active through its owned membership lifecycle, and D-F remain forward work |
| Roadmap Phase 6 adaptive search | OCB-R3 and OCB-R6 | Bounded coverage economics and honest stopping are suite-proved as a passive/unwired slice; live orchestration remains OCB-R8 |
| Roadmap Phase 7 promotion/report | OCB-R7 | Canonical promotion/candidate/report seams exist; generalized assembly remains |
| Roadmap Phase 8 operational UI | OCB-R8 | Profile and status are present; full family coordinator is not |
| Roadmap Phase 9 real validation | OCB-R9 | Loopback evidence exists; real-program acceptance does not |
| Behavioral Gate A | OCB-R2 and OCB-R3 | Passive evidence and ranking are implemented |
| Behavioral Gate B | OCB-R4 and OCB-R5 | Proposals/admission are typed and fail closed |
| Behavioral Gate C | OCB-R5 | Active controlled execution is real for OCB-R5 family A and explicit owned runtime components, not all families |
| Lab Phases 0-4 | External lab | Harness, scenarios, instrumentation, and operator-attested runs exist |
| Lab Phases 5-6 | OCB-R8 and OCB-R9 evidence | Sentinel integration is partial; release and real-program evidence remain |

This mapping retires the need to choose between "roadmap phases," "behavioral gates,"
"OCB-R stages," and "DB work orders." OCB-R0 through OCB-R9 is the only forward product
sequence. Gates, phases, and work orders describe implementation or evidence inside
those stages.

## 8. Forward critical path

### Workstream 0 — Keep the baseline honest

Purpose: prevent another planning snapshot from drifting away from the repository.

Exit gates:

- this master ledger is updated with each completed slice;
- the one remaining `/ws/terminal` skip is adjudicated as a separate test-maintenance
  task rather than counted as resolved;
- the `aiosqlite` closed-loop warnings are either fixed or explicitly accepted with an
  owner and rationale; and
- release evidence always records the exact Sentinel and lab SHAs.

This workstream changes no target traffic or authority.

### Workstream 1 — Completed OCB-R5 family B

The bounded omission and adjacent-reordering implementations and their separate
external acceptance gates are closed.

Required flow:

1. ordinary-click topology selection identifies a lifecycle prerequisite;
2. current evidence compiles one minimal lineage-ready recipe;
3. graph-bound claim admission atomically revalidates authority, capture freshness,
   plan identity, provenance, ownership, and whole-sequence budget;
4. the runtime creates only an owned disposable object and registers its returned ID;
5. the target operation receives only runtime-bound values;
6. an independent state-machine oracle adjudicates the result;
7. cleanup runs on success, denial, transport failure, and oracle failure;
8. the durable receipt records completed, denied, cleanup-failed, or orphan-risk state;
9. only a completed positive receipt can enter the existing OCB-R7 promotion seam; and
10. `OCB-S15` proves vulnerable and secure twins, replay denial, temporal stale-capture
    refusal, cleanup, zero residue, and the ordinary Scan persistence seam; and
11. the reordering component proves that one exact adjacent swap preserves the reference
    effect only on the vulnerable twin and is independently refused by the secure twin.

Items 1-9 are production-wired for one unambiguous graph-bound omission plan and are
suite-proved at `9167d9a` (`2645 passed`, `1 skipped`, `3 warnings`). Item 10 passed in
external run `s15-live-r5b3b2c-20260822`, bound to the running Sentinel `23709f4` and
lab verifier `f9e8a76` (artifact SHA-256
`924bd88dd3a677976668a11916ffd5872ed2add14c9e14ee5b042916bbbf3618`). The vulnerable
and secure twins each sent `14` graph requests, completed `3/3` cleanup and `3/3`
cleanup verification, and left zero active residue. Fresh captures rotated owned IDs
and tokens; changed response structure and inconsistent prerequisite lineage each
returned HTTP `409` with zero graph traffic. Runtime schema drift exposed a durable,
strictly redacted denial and truthful cleanup/orphan-risk evidence, then replayed with
zero duplicate traffic. A normal `behavioral_phase_only` Scan completed and persisted
one canonical finding.

The reordering component passed in external run
`s15-reordering-r5b3b2c-final-20260822`, bound to Sentinel `6a1895d` and lab verifier
`1e51d53` (artifact SHA-256
`7b23822e97cf7d1b9fc9a818f3e244e64d5874d2a86912d422f54f3666c2eac4`). The
vulnerable twin was confirmed and the secure twin refuted; each sent `18` graph
requests, completed `3/3` cleanup and verification, left zero active objects, and
returned its completed receipt on duplicate input without target or bridge traffic.
The gate also exposed and closed an origin-hash ordering bug: independent prerequisite
planning now preserves the captured sequence instead of sorting by an origin-derived
operation identifier. The full suite passed `2647` tests with `1` skip and `2` warnings
at that implementation checkpoint.

Non-technical result: Sentinel can now create three disposable owned lab objects for one
clearly selected prerequisite test, compare the normal behavior with either one omitted
prerequisite or one reversed adjacent pair, verify the independent control and cleanup,
and emit only a review-only receipt-bound candidate when the target reproduces the
security-relevant effect. Both bounded paths are externally accepted. Sentinel still
cannot create arbitrary state, infer permission on a public target, claim a payout, or
submit a report.

Traffic/authority: the graph experiment adds bounded owned-lab traffic only behind the
signed graph workflow and three separate default-off claim, provisioning, and execution
gates, plus the existing scope, policy, budget, ownership, and cleanup gates. Disabling
graph execution does not disable the separately authorized URL-capture traffic. The
experiment cannot broaden origins, identities, action classes, or budgets.

### Workstream 2 — Implement OCB-R5 family C role and membership monotonicity

Build the smallest role lattice and reversible owned membership fixture needed to test
whether authority improperly increases or survives revocation. Reuse OCB-R4 admission
and the completed OCB-R5 family B lifecycle path; do not create a second provisioning system.

Checklist status records bounded implementation checkpoints, not Family-C stage
closure:

- [x] **R5C1 — typed role and membership fixture.** Commit `c28ce43` defines the
  content-addressed lattice, owned-world persona references, reversible membership
  fixture, and cleanup contract without target traffic.
- [x] **R5C2 — monotonicity proof, oracle contract, and admission.** Commit `8081a4a`
  binds the active/revoked experiment and signed authority while remaining
  transport-free.
- [x] **R5C3 — exact runtime request binding.** Commit `db570b3` binds sessions,
  generations, request material, policy, ownership, cleanup, and receipt lineage
  without dispatch.
- [x] **R5C4 — atomic single-use execution claim.** Commit `7813316` reserves the
  durable receipt and complete ordered request budget as one rollback-safe,
  transport-free lifecycle.
- [x] **R5C5 — owned membership setup, revocation, and verification.** Commit
  `0de4e1a` consumes one claim behind separate default-off gates, sends only the three
  already-bound membership requests through exact-session native replay, observes
  target-side active/revoked generations, always attempts cleanup, and terminates with
  redacted evidence because protected effects were not evaluated.
    - [x] Refuse a changed retained session before native `fetch` and recheck the echoed
      session attestation in Python.
    - [x] Skip all five protected-effect probe/witness units without transport.
    - [x] Preserve cleanup failure, uncertain dispatch, and orphan-risk truth in the
      durable terminal receipt.
    - [x] Restore the ordinary Metal-enabled Xcode gate on this machine. The standard
      Debug build succeeded on 2026-08-24 with both Metal sources enabled.
    - [ ] Resolve or explicitly baseline the repository-wide local security-check debt.
    - [ ] Reconcile or explicitly baseline the six generated web-schema drift snapshots.
- [x] **R5C6 — protected-effect execution and independent evaluation.** Commit
  `fdd7d1c` uses a fresh single-use lifecycle to execute the already-bound baseline,
  active-role, and revoked-role probe/witness units without broadening origin,
  identity, method, redirect, or budget authority.
    - [x] Adjudicate the comparison through the bound independent oracle rather than a
      target label, model score, or HTTP status alone.
    - [x] Complete or abort the receipt truthfully on positive, negative, denial,
      cancellation, transport, oracle, and cleanup paths.
    - [x] Expose no finding or promotion authority unless completed positive proof is
      stored under the existing canonical gates.
    - [x] Preserve exact higher, active-lower, and revoked-lower session selection for
      all eight bound actions, with manual redirects and the original request budget.
    - [x] Persist only redacted, content-addressed observations and a non-promoting
      candidate reference; raw protected-effect values remain private.
- [x] Add the bounded Family-C coordinator to the ordinary Scan production path under
  explicit default-off gates, restart/deduplication behavior, and truthful status.
    - [x] Require an exact operator-supplied role specification for typed role order,
      retained sessions, membership generations, in-origin actions, and response
      pointers; ordinary capture does not infer or broaden any of them.
    - [x] Advertise the role backend only with two explicit role worlds, require the
      signed role workflow and four independent default-off Family-C gates, and retain
      the exact eight-request, two-privilege-mutation native-session policy.
    - [x] Bind both capture orchestration and protected-effect execution to durable
      fingerprints/claims so identical outer and inner retries reuse receipts without
      repeating role traffic; persist truthful disabled, completed, and denial status.
    - [x] Reconstruct and route a role finding through `CompletedBehavioralProof` and
      `TaskRouter` only when the completed outer receipt exactly matches positive R5C6
      evidence; refuted proof remains a no-finding result.
- [x] Prove `OCB-S16` against vulnerable and secure twins, including negative
  pre-traffic denial, cross-session refusal, revocation freshness, deterministic
  receipts, cleanup, and zero residue.
- [x] Record then-current exact-SHA external acceptance evidence and apply
  `live-observed` only to that bounded protocol-bridge run. It remains bound to
  Sentinel `ff799a7`; the negative contracts are suite-proved, but were not rerun as
  live evidence at accepted native SUT `5f03c35`.
- [x] Record current-SHA native Swift/WKWebView acceptance before applying
  `native-proven` or closing the Family-C stage row.
    - [x] Bind the exact Sentinel checkout `5f03c35`, verifier checkout `3511bf6`,
      acceptance executable SHA-256, scenario seed, and artifact SHA-256.
    - [x] Complete three fresh-state vulnerable/secure pairs through the actual
      SwiftUI and WKWebView path, with 12 native Scans and six process-changing
      restart retries.
    - [x] Preserve exact eight-action and generation order, three distinct retained
      native sessions per case, vulnerable-only canonical findings, zero additional
      governed role actions on retry, verified cleanup, and zero residue.
- [x] **Family-C closure review checkpoint.** The 2026-08-24 review walked the
  implementation ancestry and production path, recomputed final artifact and binary
  hashes, re-derived the native journey metrics, classified the ignored failed-run
  diagnostics, and reran the known security and schema-drift baselines.
    - [x] Preserve the accepted native claim: the artifact proves the
      `confirmed_revocation_survival` scenario on owned loopback; it does not prove the
      separately implemented `confirmed_active_escalation` positive branch.
    - [x] Keep the four ignored failed-run JSON files local and non-promotable. Three
      contain a raw diagnostic UUID and none carries an evidence label.
    - [x] **R5C7 — seal the server-side Family-C profile.** Commit `f91f5cb` requires
      `role_monotonicity` to carry the exact role specification and
      `behavioral_phase_only`, reject a role specification under other modes, and keep
      ambient graph or generalized backends from influencing a role-profile request.
      Focused positive and negative API/Foundry tests pass without adding traffic or
      authority; the full suite is `2745 passed, 1 skipped, 4 warnings`.
    - [x] **R5C8 — restore reproducible Acceptance configuration in Sentinel
      (corrected scope).** Sentinel `8329be8` restores exact
      `ui/project.yml`/generated-scheme environment parity, preserves a
      behavior-gate-free standard scheme, and is covered by focused tests plus the
      `2745 passed, 1 skipped, 3 warnings` Sentinel suite. Wrong-actor lab residue is
      quarantined, satisfies no checkbox, and is not cited as SentinelForge work. R5C8
      introduces no lab-source or verifier-change requirement.
    - [x] **R5C9 — renew current-SHA acceptance.** The R5D1 work-order handoff records
      the negative protocol gate and native vulnerable/secure matrix as passed and
      mediator-verified on 2026-08-26 against the unchanged verifier at Sentinel
      `dfccecc`. The accepted topology remains operator-driven and observe-only: the
      complete SentinelForge app and its own `:8766` backend run against the lab's
      website, while the lab observes the authenticated public API plus target ledger
      and attests the Sentinel SHA. No app, package, backend, sidecar, source, or
      verifier change crosses the repository boundary. Broader membership-creation,
      role-assignment, and administrative-boundary shapes stay **open and deferred**;
      invitation-token/link confinement remains Family D. None was absorbed into
      R5C9.

The accepted native SUT was `2743 passed, 1 skipped, 2 warnings` when reverified at
checkout `5f03c35`. The exact acceptance Debug build succeeds and its executable
remains content-stable across the native matrix. The later R5C8 Sentinel checkpoint at
`8329be8` is `2745 passed, 1 skipped, 3 warnings`; its project/generated-scheme parity
is suite proof, not a source-bound build or replacement native artifact.
External run `val-s16-live-family-c-20260824` passed against Sentinel
`ff799a7eee735836a8ec1acfcc1cc61d992c2318` using verifier
`fb142925afc5304fab39940dec69f261826b0e59`; its artifact SHA-256 is
`838108e8d2b317c6755409c1911c7c09c2919808b258d0eae4e1da652c3c5f53`.
The earlier external artifact records malformed-specification refusal with zero target
requests, one cross-session bridge refusal with durable aborted-receipt reuse, exact
eight-action vulnerable and secure direct runs, vulnerable-only ordinary-Scan finding
persistence, traffic-free completed-receipt replay, and zero lab residue. It also
records `native_app_exercised: false`.

Native run `val-s16-native-family-c-20260824-r5` passed against Sentinel
`5f03c35789e555a22e284806b05771d6b070d4e5` using verifier
`3511bf6ec450f184a8ba300bfa251be70116be59`; its artifact SHA-256 is
`ec758a046f8fe911148413d7baa2ffee67f8ad0ffaf59c9920bc58134c5c224b`.
It records the actual SwiftUI/WKWebView journey, three pair-level clean state roots, three
vulnerable findings and three secure no-finding results, six receipt-reusing app
restart retries with zero additional governed role actions, exact governed target
ledgers and native-session references, verified cleanup, and zero residue. The
repository-security and generated web-schema drift baselines still prevent treating
this as complete release evidence; the R5C9 current-SHA renewal does not repair or
erase those separate baselines.

Exit gate: the accepted `OCB-S16` revocation-survival scenario remains native-proven at
its cited SUT. R5C7 sealed the server profile and R5C8 repaired only Sentinel's
Acceptance project/scheme parity. It did not upgrade the accepted verifier or repair
its documented operator-supplied provenance limitations. The separately recorded R5C9
renewal satisfies the bounded entry gate to Family D at Sentinel `dfccecc`; it does not
upgrade the earlier artifact's provenance properties. The broader Family-C shapes
remain open and deferred rather than becoming part of R5C9. The existing artifacts
remain exact-SHA evidence and are not public-target or payout proof.

### Workstream 3 — Implement OCB-R5 family D capability confinement and freshness

Model issued links, tokens, invitations, exports, and callbacks as explicit capabilities
with subject, resource, operation, audience, lifetime, use count, and revocation state.

The Family boundary is explicit: invitation-token or invitation-link confinement and
freshness belong to Family D; membership creation, role assignment, and the authority
resulting from consuming an invitation remain open Family-C shapes.

First bounded slice after the Family-C repair gate: **R5D1 — transport-free typed
issued-capability contract and controlled single-owned-account fixture.** Bind subject,
resource, operation, audience, issuer, lifetime/expiry, use count, revocation state, and
source evidence while retaining only typed hashes publicly. Define valid,
wrong-resource/account, expired, revoked, and already-used outcomes without dispatch,
callback provisioning, finding promotion, or new execution authority.

- [x] **R5D1 — passive issued-capability contract and classifier.** The detailed
  [`R5D1 capability-contract plan`](ONE_CLICK_BOUNTY_R5D1_CAPABILITY_CONTRACT_PLAN.md)
  records the immutable authority tuple, controlled single-owned-account fixture,
  optional callback reference with explicit scope, fixed outcome precedence, raw-secret
  exclusion, and truthful zero-I/O/default-off boundary. Focused proof is 50 passing
  cases; the full suite is `2795 passed, 1 skipped, 3 warnings`.
- [x] **R5D2 — passive confined-presentation freshness binding and evaluator.** The
  detailed [`R5D2 confinement-freshness plan`](ONE_CLICK_BOUNTY_R5D2_CONFINEMENT_FRESHNESS_PLAN.md)
  binds the R5D1 capability to the exact owned world, tenant, canonical origin, and a
  value-independent prior/current capture revalidation. Its pure evaluator gives
  confinement escape precedence over stale capture and stores no raw capture value.
  Focused R5D2 proof is 46 passing cases; the full suite is
  `2842 passed, 1 skipped, 3 warnings`.
- [x] **R5D3 — passive consumption-ledger and replay-refusal evaluator.** The detailed
  [`R5D3 consumption-ledger plan`](ONE_CLICK_BOUNTY_R5D3_CONSUMPTION_LEDGER_PLAN.md)
  adds only pure, content-addressed transition semantics over an explicit immutable
  caller-supplied ledger. It deterministically distinguishes an identical-presentation
  replay, distinct-presentation budget exhaustion, and first consumption without
  storage, target I/O, receipts, or execution wiring. Focused R5D3 proof is 42 passing
  cases; the final suite result is recorded in the verified-baseline checkpoint.
- [x] **R5D4 — durable atomic capability-consumption store.** The detailed
  [`R5D4 consumption-store plan`](ONE_CLICK_BOUNTY_R5D4_CONSUMPTION_STORE_PLAN.md)
  composes R5D3 without reimplementing its outcomes, reloads hash-verified inert
  entries, and publishes one canonical immutable snapshot per successful use through
  the receipt store's exclusive-create and `fsync` discipline. It survives restart
  and prevents cross-process double consumption while remaining production-unwired
  and sending no target traffic. The combined R5D3/R5D4 focused proof is 75 passing
  cases; the final suite result is recorded in the verified-baseline checkpoint.
- [x] **R5D5 — pure wall-clock expiry under an admitted runtime contract.** The
  detailed [`R5D5 runtime-expiry plan`](ONE_CLICK_BOUNTY_R5D5_RUNTIME_EXPIRY_PLAN.md)
  binds one issued capability to one named runtime's absolute epoch window and composes
  it with R5D1's existing logical decision at a caller-injected instant. It reads no
  real clock, persists nothing, remains production-unwired, and grants no dispatch or
  receipt authority. Focused R5D5 proof is 71 passing cases; the exact R5D5 plus
  canonical-ID checkpoint is 74 passing cases.
- [x] **R5D6 — real-clock terminal execution-receipt decision.** The detailed
  [`R5D6 execution-receipt plan`](ONE_CLICK_BOUNTY_R5D6_EXECUTION_RECEIPT_PLAN.md)
  reads one wall-clock instant, delegates all liveness classification to R5D5, and
  composes that result with an already-computed R5D3 consumption verdict under the
  fixed inadmissible-before-consumed-before-time precedence. The content-addressed
  receipt is ephemeral, remains production-unwired, and grants no target, effect,
  finding, cleanup, or persistence authority. Focused R5D6 proof is 63 passing cases;
  the exact R5D6 plus canonical-ID checkpoint is 66 passing cases.
- [x] **R5D7 — durable capability-execution receipt persistence.** The detailed
  [`R5D7 execution-receipt store plan`](ONE_CLICK_BOUNTY_R5D7_EXECUTION_RECEIPT_STORE_PLAN.md)
  persists the exact public R5D6 projection in a purpose-built append-only namespace,
  reloads it as a content-address-verified inert value, and reuses the audited receipt
  store's exclusive-create and `fsync` primitives. Identical spawned-process writes
  converge idempotently rather than adjudicating a first execution; distinct instants
  both persist. It reads no clock, remains production-unwired, and observes no target.
  Focused R5D7 proof is 55 passing cases; the exact R5D6, R5D7, and canonical-ID
  checkpoint is 121 passing cases.
- [x] **R5D8 — injected capability-effect oracle and verified cleanup.** The detailed
  [`R5D8 capability-effect plan`](ONE_CLICK_BOUNTY_R5D8_CAPABILITY_EFFECT_ORACLE_PLAN.md)
  consumes an exact completed R5D6 receipt, drives the fixed no-capability, authorized,
  replayed, expired, and inadmissible matrix through its own injected async transport,
  and binds every observation to the corresponding R5D6 outcome and owned world. The
  same pure oracle confirms the secure twin and refutes leaked or duplicated effects;
  any uncertain cleanup fails closed. It remains default-off and production-unwired,
  has no concrete client or clock read, and emits no promoted finding. Focused R5D8
  proof is 44 passing cases; the exact R5D6, R5D8, and canonical-ID checkpoint is 110
  passing cases.
- [x] **R5D9 — concrete capability-effect transport and default-off Foundry wiring.**
  The detailed
  [`R5D9 capability-effect wiring plan`](ONE_CLICK_BOUNTY_R5D9_CAPABILITY_EFFECT_WIRING_PLAN.md)
  composes the frozen R5D8 executor with a concrete PolicyExecutor adapter, genuine
  R5D5/R5D6 terminal decisions after each controlled dispatch, one proposal-claimed
  witness, four refusal probes, and mandatory compensating cleanup. The exact
  capability-effect profile is production-wired to `/behavioral-authorization` only
  after the existing primary, capability-effect, authorization, persona, scope,
  policy, budget, and root-receipt gates pass. It remains default-off, controlled-
  target suite-proved only, and returns no promoted or durable finding claim.
- [x] **R5D10 — durable capability-effect evidence and canonical replay-leak
  promotion.** The engineering contract is frozen at SHA-256
  `6fa7710a920be6bc490e0c9a5b44fdc64033e48dc7de2aadba82253f88718c43`; the
  program-boundary addendum is frozen at SHA-256
  `6dd5a71ca6dffe7418b1e63576fecca00e560c4a59c502316c330dcf2bad5643` and has
  precedence only for its additional program boundaries. Each authoritative completed
  inner receipt can retain one strict,
  versioned, redacted evidence outcome bounded to 256 KiB. Before any controlled
  dispatch, admission requires every effective production database, WAL/SHM, CAS,
  receipt, journal, audit, and reconciliation path to resolve outside all Git
  worktrees. A service gated default-off by
  `SENTINELFORGE_BEHAVIOR_CAPABILITY_FINDING_PROMOTION` binds the source to its
  immutable original assessment, independently revalidates the evidence and strict
  replay-leak predicate, and atomically commits one canonical Observation, replay-leak
  Finding, events, and journal result. Initial processing, authenticated status,
  sensitive explicit promotion, retries, and bounded startup reconciliation all use
  that same service;
  attempt history retains at most 32 entries of at most 4 KiB each, and a default
  startup reconciliation pass inspects at most 256 journal sources. None of these local
  paths has a target transport, browser, capture, credential-refresh, or cleanup
  dependency. Gate state stays in journal and audit records, never finding identity.
  Scan capability selection is payload-exact,
  mutually exclusive, and phase-only, and suppresses ordinary follow-on scanning and
  verification. Focused verification is green. The complementary two-invocation
  repository gate and exact results are recorded at the top of this plan; together they
  cover the complete test surface, including the real separate-process specimens. The
  resulting tree is suite-proved.
- [x] R5D10 exact-build native acceptance completed 2026-09-17 for Sentinel
  `f45e037475d312c22f8915f35e2dc34bede777f5`. The accepted local operator-native
  artifact SHA-256 is
  `2168dcd1b32d93bf2a027d124cb98d878eabd29fec250b182f75dc2e5697c6ef`, run
  `val-r5d10-native-20260917034132`; its bounded evidence label is `native_proven`.
  The operator ran the complete real app and its own loopback backend; the observe-only
  lab attested the Sentinel SHA. The artifact is local-only and advances no live,
  external-target, report, submission, or payout claim.
- [x] `OCB-S17` confinement, expiry, one-time use, replay-refusal, and cleanup
  acceptance completed 2026-09-06 for Sentinel `cb3e926` only. The accepted local
  operator-native artifact SHA-256 is
  `c12399451df489228af180f4555631a6b1b9d02b966271ae015e8980fdcd9a5e`; its bounded
  evidence label is `native_proven`. R5D10 preserves the attested target behavior but
  changes the build, so that artifact supplies no native, lab, live, external-target,
  report, submission, or payout evidence for R5D10.
- [x] `OCB-S17` acceptance renewal completed 2026-09-17 for Sentinel
  `f45e037475d312c22f8915f35e2dc34bede777f5`. The accepted local operator-native artifact
  SHA-256 is `b0edf717ac9c7ff255585cba7ae2c743504f109904836568c4f4989c28370dbb`, run
  `val-s17-native-20260918020600` with observe-only lab attestation `6d8fe5f`; its bounded
  evidence label is `native_proven`. It re-proves the confinement, expiry, one-time-use,
  replay-refusal, and cleanup clauses at the shipping build, which the six commits from
  `cb3e926` to `f45e037` had changed across `core/server/routers/foundry.py`,
  `core/server/routers/scans.py`, `core/server/api.py`, `core/behavior/receipts.py`, and
  the epistemic persistence, ledger, CAS, and storage-boundary modules. The prior-SHA
  artifact `c1239945…` remains the historical proof for `cb3e926`.

Exit gate: `OCB-S17` proves confinement, expiry, one-time use, replay refusal, and
cleanup without treating bearer material as ambient authority. That gate is banked for
`cb3e926` and, by the 2026-09-17 renewal, for the current `main` build `f45e037`
(artifact `b0edf717…`, run `val-s17-native-20260918020600`); any further changed-build
native claim requires separately authorized, exact-build evidence. The 2026-09-17 R5D10
acceptance at `f45e037` separately banks the R5D10 gate clauses at that build.

### Workstream 4 — Complete OCB-R6 search and honest stopping

The bounded implementation is documented in
[OCB-R6 slice plan](ONE_CLICK_BOUNTY_R6_SEARCH_STOPPING_PLAN.md) and implemented in
`core/behavior/search_stopping.py`. Its `HighValueSinkLedger` indexes OCB-R1 goals
and OCB-R2 operations. The default-off, unwired scheduler chooses only
among already-authorized candidates using payout relevance, reachability gain,
information gain, proof cost, remaining budget, and cleanup risk. It cannot add an
identity, origin, action class, or budget.

Exit gate: `OCB-S18` proves deterministic ordering, failure-driven replanning, bounded
coverage, and a stop certificate that says exactly what was proved, blocked, exhausted,
or never explored. The focused scenario is implemented in
`tests/unit/test_behavior_search_stopping.py` and
`tests/unit/test_behavior_search_execution.py`. Complete existing proof manifests
and runtime bindings are required for schedulable costs; missing proof budgets and
unsupported receipt formats cannot manufacture coverage. Root receipt identities,
reconstructed oracle hashes, and exact family partitions bind recorded outcomes.

Delivery: branch `ocb/r6-search-stopping`, implementation commit
`36f3749db8570ff2dbce8ad6a3b371be3cc8c1bc`, doc-record commit `7d135bc`. Jason pushed the
branch to `origin`; a read-only `git ls-remote --heads origin ocb/r6-search-stopping`
confirmed it at `7d135bc`. The mediator verified the slice against the real repository —
clean base `0743106`, passivity/authority envelope, 41 focused tests on 3.12.14,
hashlib-recomputed input-bound stop certificates, and the 3422-pass repository gate — and
the slice is merged to `main` by fast-forward at `7d135bc`. This is suite proof only; no
native/external run is required for the passive slice. The next separately authorized slice
is OCB-R7 / OCB-S19.

### Workstream 5 — Close generalized OCB-R7 candidate assembly

Rev 2 extends the existing canonical finding and `SubmissionCandidate` path with
two proof-derived shapes: a sanitized replayable recipe when the canonical proof
retains request commitments, and an explicitly non-replayable Family-D LOCAL evidence
attestation. The [OCB-R7 slice record](ONE_CLICK_BOUNTY_R7_CANDIDATE_ASSEMBLY_PLAN.md)
defines minimization, receipt binding, honest impact, sanitization, duplicate handling,
owned-draft cleanup, and the existing Ghost-capture source boundary. Response-only and
synthetic summaries refuse; this slice does not change automatic A-C promotion.

Exit gate: `OCB-S19` covers one active lineage rendering the identical candidate
across Verify, Cortex, AI, scans, restart, and deduplication. Claim-specific refusal
rejects negative, stale, cross-session, or invalidated proof while retaining the
required `refuted` oracle verdict of an eligible Family-D replay-leak finding.
No producer, oracle, admission, receipt schema, or raw durable capture is changed.
The branch is `ocb/r7-candidate-assembly`, based on
`493f76f681cbdf3598e09cbe20448bcb46b080c9`.

Local implementation commit: `38ba94de532bec187a9576664c7743ffbc3d2fe1`. The command
`git push -u origin ocb/r7-candidate-assembly` was rejected before execution with
`approval required by policy, but AskForApproval is set to Never`. No pushed SHA is
claimed. The following documentation-only commit records that local implementation
identity and blocker. Publication, mediator verification of the real branch and
OCB-S19 evidence, and Jason's separate merge go remain outstanding. This is the
work order's permitted local-SHA delivery boundary; no alternate publication path
was attempted.

**Mediator closeout (2026-09-20).** The delivery blocker above is resolved. The
mediator independently verified the real branch — not the operator summary — against
the repository: the boundary held (zero lines changed in every producer, oracle,
receipt, ledger, admission, or canonical-ID-registry surface), both reproduction
shapes and claim-specific invalidation behave as specified (an eligible Family-D
`refuted` finding renders as a non-replayable evidence attestation, while negative,
stale, cross-session, and invalidated proof render nothing on every surface), and the
shared `ArtifactSanitizer` refuses on a genuine leak (negative control fails red). The
repository gate was independently reproduced on Python 3.12.14 as the two-invocation
`subprocess_spawn` split: `3451 passed, 1 skipped, 26 deselected` and `26 passed`
(union `3477 passed, 1 skipped, 3478 collected`). On Jason's explicit go, branch
`ocb/r7-candidate-assembly` (implementation `38ba94de532bec187a9576664c7743ffbc3d2fe1`,
operator docs `732add5cc02cc6b85bff782506e646cb971ac811`) was pushed to `origin` and
fast-forwarded onto `main`; this documentation-only commit is the new `main` tip. The
OCB-R7 / `OCB-S19` slice is now canonical on `origin/main`.

### Workstream 6 — Complete OCB-R8 ordinary-click orchestration

Make the existing Scan entry point coordinate OCB-R2 acquisition, OCB-R1 topology
choice, OCB-R5 families A-D, OCB-R3 replanning, OCB-R6 stopping, and OCB-R7 candidate
handoff. Expose only bounded status: observing, acquiring, blocked, proving, cleaning,
confirmed, exhausted, or incomplete.

Exit gate: `OCB-S20` proves the full vulnerable and secure journey, restart behavior,
receipt reuse, deduplication, cleanup, and a truthful no-finding stop result.

OCB-R8 introduces no new traffic class. It coordinates only classes already admitted
and proved in OCB-R2 through OCB-R6; the UI cannot manufacture authority.

- [ ] Persona-election checkpoint at local `44c2444`: the signed two-account passive
  witness and both negative controls passed at the VAL HTTPS edge. The
  [work-order record](../workorders/WO-PERSONA-AUTONOMY-VERIFICATION.md) binds the
  app/backend build and target ledger. Independent verifier acceptance of the
  integrated build and the wider OCB-R8/OCB-S20 gates remain open.

### Workstream 7 — Family E/F implementation and remaining evidence

The following R5E1–R5E5 entries record the 2026-09-27 passive-foundation checkpoint.
That work was reprioritized ahead of the ordinary A–D-loop-measured milestone.
Its old local-branch publication state is historical; later bounded Family E and F
implementation is present in the current tree as described in the ledger above.

- [x] **R5E1 — workflow-invariant contract and owned fixture.** Local
  `dcbd0b51ff5c679e2d6693a1cbd086aabac618b6`; 42 focused cases. Typed pure
  terminal invariant and ordered consumes, exact SDK owned-account shape; unwired.
- [x] **R5E2 — owned provenance/freshness binding and offline evaluation.** Local
  `23f6abe7bc5715cd0e076938e6403fc8b88a6cd9`; 25 cases. Exact tenant/persona/origin,
  ordered operation/source commitments and logical capture window; unwired.
- [x] **R5E3 — immutable ledger and pure sequence semantics.** Local
  `49533d47fd546d17757ca9e3f75f424b219c784e`; 22 cases. First application, replay
  refusal, exact order and whole-sequence allowance; unwired.
- [x] **R5E4 — durable atomic sequence store.** Local
  `b7a58ac72c5311373e7266163401a225944902d1`; 29 cases. Append-only exclusive
  publication, restart and real-process double-application refusal; local I/O only,
  unwired. Capture renewal cannot reset the fixture's sequence history.
- [x] **R5E5 — durable inert evidence and offline eligibility.** Local
  `2fc28add4a5b6bf1e7bbd6c898d0e03953e4fcfc`; 29 cases. Retained/fresh/owned positive
  result would be promotable offline; no finding/promotion authority; unwired.
- [x] **Repository gate.** Python 3.12.14: 3618 passed / 1 skipped / 27 deselected,
  then 27 passed / 115 deselected; union 3645 passed / 1 skipped / 3646 collected,
  exactly 147 new Family-E cases. Canonical registry: 3 focused cases; all old
  records/aliases unchanged and six IDs added. Targeted Ruff/format/syntax pass ten
  files; the unmodified security script exits 0 with inherited warnings still open.
- [x] **Current-tree incorporation.** R5E1–R5E9 and R5F1–R5F9 implementation files
  are present at base `2df8104`. Foundry imports the bounded one-click paths, and
  the workflow promotion service is wired behind a separate default-off gate.
- [ ] Ordinary A–D loop measurement and full OCB-R8/OCB-S20 evidence remain open.
- [ ] Current-build native/lab acceptance for the Family-E workflow effect under
  OCB-S21 and Family-F concurrency effect remains open. The present source and tests
  alone do not establish live target-side effect or payout evidence.
- [ ] Other Family-E numeric/relational shapes and broader Family-F concurrency
  coverage remain deferred.

The [historical passive-spine record](ONE_CLICK_BOUNTY_R5E_WORKFLOW_INVARIANT_PLAN.md)
carries the exact R5E1–R5E5 contracts and proof boundary. Those passive layers add
no origin, identity, action class, budget, target traffic or execution authority.
Disposable fixtures create no target residue; orphan-risk is false and no unrun
cleanup is claimed for that earlier checkpoint.

### Workstream 8 — Earn OCB-R9 rather than declaring it

At a release candidate SHA:

1. run the complete Python and Xcode gates;
2. run the required lab twin matrix and three clean native journeys;
3. repeat the external driver against that exact Sentinel SHA;
4. preserve manifests, identities, receipts, cleanup proof, logs, screenshots, and
   hashes;
5. start real-target validation only under explicit program scope and operator-provided
   authority; and
6. label the result payout-proven only when the external program accepts or pays it.

## 9. Cross-cutting gates for every work order

Every implementation work order must state and prove:

- **Contract:** the exact invariant and canonical stage/scenario ID.
- **Caller:** the production entry point, or an explicit statement that the slice is
  passive/unwired.
- **Authority:** origins, identities, action classes, budgets, proof mode, and feature
  flags; no implicit expansion.
- **Evidence:** immutable provenance, receipt transitions, identity binding, and
  independent oracle source.
- **Cleanup:** required teardown, residue check, and honest orphan-risk state.
- **Negative proof:** disabled flag, missing authority, stale evidence, replay,
  cross-session identity, and policy denial fail before unauthorized traffic.
- **Focused proof:** narrow positive and negative tests for the changed contract.
- **Repository gate:** full suite at the work-order checkpoint.
- **External gate:** a real-wire lab scenario when observable behavior changes.
- **Documentation:** detailed plan plus this master ledger updated to the exact SHA.
- **Branch:** one current-main-based `ocb/<slice-slug>` branch containing only this slice.
- **Delivery:** at least one focused slice commit pushed to the shared remote, with the
  pushed SHA recorded in the handoff.

## 10. Explicit non-goals and stop conditions

Stop the slice rather than weakening a gate when completion appears to require:

- accepting display names, cookies, or labels as canonical identity;
- dispatching outside explicit scope or following an unadmitted redirect;
- converting passive evidence into active proof without an admitted receipt;
- creating non-owned or non-disposable state;
- hiding cleanup failure, orphan risk, missing coverage, or unavailable evidence;
- increasing traffic, identities, action classes, or budgets during replanning;
- letting a report or model invent claims beyond the canonical candidate;
- treating a mock-only test, lab-side run, or old-SHA artifact as current live proof; or
- automatically submitting a finding to an external program.

## 11. Immediate next decision

The planned substantive milestone is ordinary A–D loop measurement under OCB-S20.
Family E and F bounded code now exists in the canonical tree, including default-off
Foundry paths, but current-build native/lab effect acceptance remains open. OCB-S21
does not inherit acceptance from the historical passive spine or from source-level
proof alone. The inherited Family-D record below remains SHA-qualified context and
is not advanced by the Family E/F source reconciliation.

Family B remains closed for the bounded omission and adjacent-reordering scope. The
2026-08-24 **Family-C closure review checkpoint and R5C7 server-profile repair are
complete**. R5C7 preserves the accepted `5f03c35` native revocation-survival proof while
requiring an exact phase-only role mode, rejecting mixed profiles, and excluding
unrelated behavioral backends from role-profile selection at commit `f91f5cb`.

The corrected R5C8 checkpoint is merged at Sentinel `87057b8`: the committed Acceptance
scheme and `ui/project.yml` carry the same bounded behavior-gate environment, while the
standard scheme grants none. Wrong-actor lab residue remains quarantined and supplies no
accepted evidence or completion credit; its disposition is a separate lab-side task.

The 2026-08-25 reset still voids the R5C9 candidate-package and runtime-handoff
premises. The R5D1 work-order handoff records the corrected current-SHA acceptance
renewal as passed and mediator-verified on 2026-08-26 at Sentinel `dfccecc`, so the
bounded Family-D entry gate is satisfied without reviving either premise.

R5D10 is the current implementation slice. It preserves R5D9's concrete
PolicyExecutor transport, fixed five-phase target behavior, default-off execution
gate, root receipt, and fail-closed cleanup while adding strict durable evidence and
an independent, default-off local promotion/recovery gate. Direct and scan-triggered
executions bind that evidence to the original durable assessment; a duplicate reuses
that execution and session rather than copying the claim into a new scan. Eligible
retained evidence can later become one canonical replay-leak result in that original
session, including after restart, without target traffic. Status, explicit promotion,
retry, and startup reconciliation are local-evidence operations, and promotion policy
or retry timing is journal/audit state rather than finding identity. Capability mode
is newly reachable from the ordinary Scan API only as a mutually exclusive phase-only
profile that suppresses all normal follow-on work. The effective production evidence
root is rejected before dispatch if any covered path resolves inside a Git worktree.

The controlled secure and replay-leaking twins and explicitly owned controlled-lab
targets remain the execution boundary. The 2026-09-06 local operator-native OCB-S17
artifact is `native_proven` for Sentinel `cb3e926`; the OCB-S17 clauses at this changed
R5D10 build are separately native-proven by the 2026-09-17 renewal (artifact
`b0edf717…`, run `val-s17-native-20260918020600`). That changed build also has its own
separately authorized exact-build R5D10 evidence:
the 2026-09-17 operator-native run `val-r5d10-native-20260917034132` and its
observe-only lab attestation, accepted as local artifact SHA-256
`2168dcd1b32d93bf2a027d124cb98d878eabd29fec250b182f75dc2e5697c6ef` for Sentinel
`f45e037475d312c22f8915f35e2dc34bede777f5`, covering the R5D10 gate clauses only. No
external target, report, or submission occurred. Focused R5D10 proof and the two
complementary repository invocations are green; their union covers the complete test
surface, so the resulting tree is suite-proved. That test label changes none of the
preceding execution or acceptance boundaries.
Broader membership-creation, role-assignment, and administrative-boundary shapes remain
open Family-C work.

The repository security-check baseline, six generated web-schema drift snapshots,
remaining skip, and warning debt stay as explicit maintenance/evidence items. They must
not be hidden inside the coordinator slice or used to advance the Family-C stage label.

## 12. Program dashboard

The checkbox marks closure of the bounded row as named; unchecked rows may still contain
implemented sub-slices.

| Done | Workstream | State | Next evidence |
|---|---|---|---|
| [ ] | Baseline governance | Active | Track the current skip, current warning set, security baseline, and six web-schema drift snapshots separately; preserve the exact native build |
| [x] | OCB-R5 family A controlled authorization read | Closed narrow slice | Preserve regression and exact-SHA live evidence |
| [x] | OCB-R5 family B lifecycle/state manufacture | Closed bounded scope | Preserve omission and reordering regressions |
| [x] | OCB-R5 family C roles/membership | Prior-SHA bounded revocation survival is native-proven; R5C7/R5C8 are suite-proved; R5C9 current-SHA acceptance is mediator-verified; broader Family-C shapes remain open and deferred | Preserve the exact R5C9 claim and keep membership creation, role assignment, and administrative boundaries outside Family D |
| [ ] | OCB-R5 family D capabilities | R5D1-R5D9 retain their bounded layers; R5D10 is suite-proved for strict durable inner evidence, original-session canonical replay-leak promotion, bounded local recovery/status, and phase-only ordinary Scan reachability behind a separate default-off promotion gate, and is exact-build native-accepted for `f45e037` by local operator-native artifact `2168dcd1…` (R5D10 gate clauses only). `OCB-S17` is local operator-native and native-proven for `cb3e926` (artifact `c1239945…`) and, by its 2026-09-17 renewal, for the changed build `f45e037` (artifact `b0edf717…`, run `val-s17-native-20260918020600`). | Preserve the suite-proved repository gate, the accepted R5D10 exact-build result, zero-target promotion/recovery, and the controlled-twin-only execution boundary. Independent effect-occurrence proof and report/submission material remain later work. |
| [ ] | OCB-R6 search/stopping | Passive/unwired bounded implementation and OCB-S18 are suite-proved and merged to `main` at the checkpoint above | Production orchestration and current-build native evidence remain open |
| [ ] | OCB-R7 generalized candidate | Rev 2 and `OCB-S19` are suite-proved and merged to `main`: captured-request Shape R and non-replayable Family-D Shape A | Automatic upstream promotion and external submission remain open |
| [ ] | OCB-R8 full ordinary click | Partial; local `44c2444` persona-election witness and controls recorded without finding authority | Independent integrated-build verification and `OCB-S20` remain open |
| [ ] | OCB-R5 family E workflow/business-logic | R5E1–R5E9 implemented in the canonical tree; default-off Foundry one-click and separately gated promotion | Preserve bounded admission/cleanup; current-build OCB-S21 native/lab and live effect evidence remain open |
| [ ] | OCB-R5 family F concurrency | R5F1–R5F9 implemented in the canonical tree; default-off Foundry one-click and capture-bound thin selection; triage-only | Preserve bounded admission/cleanup; finding promotion and current-build native/lab effect evidence remain open |
| [ ] | OCB-R9 release/payout evidence | Evidence in progress | Resolve or baseline remaining release gates, then separately authorized real-program evidence |
