# Autonomous cross-principal election: grounding and verification

This appendix covers the `product/persona-autonomy` change from `2287c1c`.
It is an implementation and verification record, not a target authorization.

> **Current owner decision, 2026-12-04:** Jason superseded the historical
> zero-provisioned refusal described below. A signed, exact-origin signup
> recipe may supply the first account. H1 execution additionally requires
> current program admission, a separate signed signup envelope, independently
> verified account truth, and continuity with the verified native session.
> The historical runbook and evidence below describe their older build.

## Grounding in the current code

| Seam | Current source and observed contract |
| --- | --- |
| Planner topology | `core/behavior/payout_goals.py:864` chooses `PAIRED_OWNED_ACCOUNTS` for an object-authorization candidate when the context has at least two owned world refs. `GoalPlanningContext.build` at `:404` takes the envelope and owned world IDs. |
| Planner gates | `_candidate_blockers` at `core/behavior/payout_goals.py:953` checks an observed operation, approved authorization, authorized origin, owned-world minimum and budget, and backend workflow. `plan_from_records` at `:1005` is analysis only. |
| Prior caller | `core/behavior/orchestrator.py:1049` builds a planning context only inside a behavioral shadow run. It had no live scan account-source input. |
| Envelope | `core/foundry/authorization.py:92` carries origin, workflow, account limit, approval, and attestation. The new origin-bound vault ID lists and recipe ID are included in its digest; changing them invalidates approval. |
| Manual paired capture | `core/server/routers/foundry.py:437` requires two persona IDs and an envelope ID for the existing URL route at `:5515`. The new `witness_only` branch retains the same controlled capture preflight but never enters its active proof branch. |
| Legacy BOLA | `core/wraith/bola_probe.py:163` acquires its own principals, and `:283` performs scale enumeration. `core/server/routers/scans.py:2432` adds scale results as scanner findings. This legacy owned-lab phase ran after Strategos, so it could not be the same pass's election trigger. The envelope scan path suppresses its unconditional LAB signup. |
| Strategos | `core/scheduler/strategos.py:1791` used to reject `wraith_persona_diff` without `knowledge.personas`. It now accepts a validated authority-free witness receipt as a second, positive precondition. `core/wraith/auth_diff_scanner.py:127` can write findings directly; the elected branch in `core/toolkit/internal_tools/persona_diff.py:76` does not invoke it. Manual persona scans retain the prior path. |
| Promotion | `core/epistemic/ledger.py:1513` verifies active proof citations against completed receipts and rejects `finding_confirmed=False` at `:1658`; workflow-specific admission checks are in `core/behavior/workflow_effect_evidence.py:436` and `:647`. Election adds no call to either promotion path. |

## Changed files and honest-ceiling role

| File | Change and authority boundary |
| --- | --- |
| `core/behavior/cross_principal_election.py` | Validates signed vault sources, owner-bearing indication, planner selection, and the completed false-authority receipt. It performs no active proof or finding write. |
| `core/behavior/payout_goals.py` | Accepts indicated operation IDs as passive object-authorization candidates and exposes the topology's minimum. Plans remain non-executable; existing blockers still decide admissibility. |
| `core/behavior/receipts.py` | Accepts only a strict redacted witness schema with `finding=None` and all authority flags false, including on durable reload. |
| `core/foundry/authorization.py` | Includes exact-origin provisioned IDs, signup IDs, and recipe IDs in envelope attestation material. No credential enters the envelope. |
| `core/foundry/signup.py` | Waits boundedly for the existing authorized signup job without cancelling a pending challenge handoff. |
| `core/scheduler/strategos.py` | Permits persona-diff scheduling only after validating a completed authority-free witness; missing or invalid election retains the old no-persona rejection. |
| `core/server/cross_principal_scan.py` | Orders account draw, initial capture, indication, planner election, and witness route. It returns a redacted trace and no finding. |
| `core/server/routers/driver.py` | Adds a one-world capture under the existing capture lock. For the provisioned VAL witness only, it can capture Bob's retained document URL after checking exact origin, route parent, differing terminal ID, and URL stability. Native capture ownership and origin checks remain in force. |
| `core/server/routers/foundry.py` | Adds a witness-only URL branch with existing controlled capture preflight. The VAL provisioned mode requires fresh successful owner-bearing GETs with different observed owner values at both document URLs before returning proposals. Its durable receipt is keyed by the scan-generated lab correlation ID, so a new scan cannot reuse an earlier pair. It calls the passive shadow planner and durable receipt store, never the active execution or finding route. |
| `core/server/routers/scans.py` | Adds the envelope scan input and pre-Strategos election hook, exposes its summary, and suppresses unconditional legacy LAB signup when that envelope path is selected. |
| `core/toolkit/internal_tools/persona_diff.py` | The elected path returns no scanner findings; the older manually configured path is unchanged. |
| `pysentinel.py` | Passes an envelope ID as a scan input without taking per-run persona IDs. |
| `tests/unit/test_cross_principal_election.py` | Covers authorization declines, draw order, provisioned auto-draw, real passive proposal construction, receipt flags, Strategos gate, and scan ordering. |
| `tests/unit/test_active_finding_promotion_seam.py` | Attempts canonical promotion with the new completed witness receipt and verifies rejection without a finding. |
| This appendix | Records source grounding, validation scope, live protocol, and unverified limits; it grants no execution authority. |

## Scope and authority trace

1. `ScanRequest.authorization_envelope_id` is accepted only in `bug_bounty` or `owned_lab` mode and cannot share a request with explicit personas or behavioral one-click profiles. Normal scan scope admission and policy enforcement complete before the election runner.
2. `resolve_account_sources` rechecks the envelope's approval, exact target origin, `behavioral_object_authorization` workflow, account budget, and signed vault identities. A signup recipe ID is required only when provisioned identities are insufficient. The Foundry signup orchestrator checks the recipe origin and service workflow again before browser replay.
3. The runner requires a signed provisioned identity and declines before signup or native capture when none is available. It captures only that authenticated world. A same-origin successful object GET with an owner field is an indication, never a counterfactual or finding. With no indication, it stops before drawing a second world. After an indication, a separately signed signup peer may be drawn if the account budget and recipe gates allow it.
4. After an indication, it draws the planner's paired-world minimum, preferring remaining provisioned identities. The planner elects only when its blockers clear. For the provisioned VAL origin, the source window navigates to the scan URL and the peer window navigates to its already open, same-origin document URL. Both URLs must share the exact route parent and differ only in the terminal ID. The current native witness route captures exactly two worlds; if a future topology raises the minimum above two, the route declines until native multi-world capture exists.
5. The URL witness branch runs passive capture and `BehavioralShadowOrchestrator` only. It persists a redacted receipt with `finding=None` and all six authority flags false. The retained VAL path requires a scan-generated lab correlation ID in its receipt fingerprint; a new scan captures a new pair. Any VAL scan declines a reused witness receipt, including signup and mixed account sources that use the legacy fingerprint. A paired capture with zero proposals is recorded as `captured_no_proposal` and does not create a positive election marker.
6. Strategos accepts only a marker bound to an approved envelope, target origin, both signed identities, and the completed witness receipt. The elected `wraith_persona_diff` path returns no scanner findings. The receipt cannot satisfy the existing canonical active-proof gate.

The six false flags are `finding_confirmed`, `finding_authority`, `promotion_authority`, `owned_target_origin_bound`, `live_observed`, and `real_concurrency_effect_observed`. The new path expands autonomous **selection and bounded capture traffic** for an explicitly authorized origin. It does not expand active proof, finding, or promotion authority.

## VAL black-box setup observations

| Surface | Observed behavior |
| --- | --- |
| Login | The HTTPS `/login` page accepted each synthetic email and password and displayed the corresponding Alice or Bob dashboard in a separate retained native window. The scan itself did not perform login. Window registration alone was not treated as authentication proof. |
| Private documents | Each signed-in native window displayed a 200 JSON response from its own `/api/documents/<id>` URL with a nested `owner.id`; the two values differed. The direct document URLs supplied the owner-bearing source and peer records for the passive witness. |
| No-indication page | An authenticated native capture of `/settings` contained one 200 GET and no owner-bearing object GET. It was therefore a valid source-only control for this run. |
| Acceptance edge | The running local edge served `https://app.sentinel-lab.test:8443`; the VAL target ledger recorded the scan-generated `X-Lab-Correlation-Id` on exact-host HTTPS requests. |

This validation used VAL as a black-box website over its HTTPS edge. No VAL source was read or imported for this run.

## Operator-authorized live VAL protocol

1. Start the independent VAL and the complete Sentinel app with its native browser bridge. Confirm the hardened edge's actual HTTPS port, trusted local CA, and exact authorized origin. Use neither the subject API on `127.0.0.1:8766` nor the diagnostic `127.0.0.1:3100` port as the target. Inspect the current lab scenario and determine Alice's and Bob's owned document IDs without copying credentials into an artifact.
2. In Foundry, bind distinct vault persona IDs to Alice and Bob, open each retained persona window under the selected envelope, and log in through the VAL's form. Position Bob's window on his own `https://app.sentinel-lab.test:<port>/api/documents/<BOB_DOC_ID>` URL. Verify a 2xx JSON response with `owner.id` from each session. Credentials stay in the operator login flow, not in the envelope, recipe body, scan request, shell arguments, or logs.
3. Create or select an approved attested envelope with the **exact** origin in `authorized_origins`, `behavioral_object_authorization` in `allowed_workflows`, account budget at least two, and Alice then Bob in `provisioned_persona_ids_by_origin[origin]`. Keep signup sources and recipes empty. Verify the envelope list reports `context=approved` and `GET /v1/foundry/envelopes/{id}/proof` carries the signed exact origin, workflow, and provisioned pair. The election checks the signed origin and identities again; a retained URL does not grant authority.
4. Use a strict scope file containing only the acceptance host and a bounded, approved module roster. Run the positive scan against Alice's direct JSON document URL, for example `--target 'https://app.sentinel-lab.test:8443/api/documents/<ALICE_DOC_ID>' --mode bug_bounty --scope /absolute/path/to/scope.txt --scope-strict --modules httpx --authorization-envelope-id <ENVELOPE_ID>`. Use the actual edge port. The scope file's bare host rule admits paths on that host; the envelope and native origin checks enforce the exact HTTPS origin and port. A full URL scope rule would match only its exact path in the current scope parser. The source capture must show a same-origin 2xx GET with nested `owner.id`. The witness preflight reads Bob's retained URL and rejects a missing window, different origin/route, same document ID, or query/fragment before reserving its receipt. Both fresh paired captures must contain successful owner-bearing GETs with different observed owner values. The native navigation sends `X-Lab-Correlation-Id` for target-side attribution.
5. After completion, read `GET /v1/scans/results` **before starting another run**. Require `cross_principal_election.status = witness_constructed`, `account_source = provisioned`, `proposal_count > 0`, a completed `receipt_id`, at least one `proposal_ref`, and all six authority flags false. Require ordered redacted trace entries `source_world_ready` → `source_capture_complete` → `ownership_indication_observed` → `paired_worlds_ready` → `planner_elected` → `witness_constructed`. Compare `cross_principal_election.lab_correlation_id` with the signed Foundry proof, durable receipt, and VAL target-side ledger; a local scan result alone is not independent lab attestation.
6. Run the no-envelope control on the same Alice URL without `--authorization-envelope-id`. Read `GET /v1/scans/results` again. Require election `null`, no new election witness receipt, and no second-account election action. Unrelated scan findings may still appear.
7. Run the no-indication control with the envelope against a same-origin authenticated page such as `/settings` or `/team`, after verifying its fresh capture contains no owner-bearing object GET. Read `GET /v1/scans/results` again. Require `declined / ownership_indication_unavailable`, no paired capture, and no witness receipt. A page that fetches a document detail is not a valid control.
8. Inspect the positive run's completed durable receipt and canonical findings. Require kind `cross_principal_witness_only`, `finding = null`, and all six flags false. `core/epistemic/ledger.py:1513-1659` rejects that receipt as active proof for a canonical finding. A `captured_no_proposal` response is a declined election, not a positive witness.

The provisioned harness in `tests/unit/test_cross_principal_election.py` still asserts that three signed IDs with budget two draw the first two, capture only Alice for the indication, and send exactly Alice and Bob to the URL one-click with `witness_only=True`. The VAL-only peer URL and correlation ID are private in-process settings, absent from the scan request and envelope.

## Validation status

The local tests are target-free. After the replay-guard extension, 114 election/Foundry tests and 48 driver/promotion tests passed, including negative tests for a changed Bob URL and reused VAL signup/mixed receipts. Ruff on the changed Python files, `git diff --check`, and the critical checks in `scripts/local-security-check.sh` passed. An optional full-core Ruff scan reported existing unrelated findings. The native Debug build passed before this Python-only change. The local VAL and worktree backend ran at `https://app.sentinel-lab.test:8443` and `http://127.0.0.1:8766` respectively; only the HTTPS edge was a scan target.

Two newly verified synthetic accounts were saved in the Foundry vault and signed in through separate, retained native windows. Alice's vault ID is `e6b865f28a3c48d5b8a6e0e24f507679` and her private document is `doc_a9234e8ef0cd8fe7`, observed with `owner.id=usr_60df0a33fc0904be`. Bob's vault ID is `ef69c91f19f346f9b88de1193efd54ca` and his private document is `doc_64c68f27e0e90c6e`, observed with `owner.id=usr_14fe81fa336dfc50`. The two owner values differ. Passwords are in the local vault and are absent from this record. The approved envelope `f7eb588c038344b8a69bc581e8a60e76` signed that exact origin, the behavioral workflow, these IDs in Alice/Bob order, and an account budget of two; signup sources and recipes were empty. A first signup attempt also left one unverified local account without a vault persona; it was not used in any run or deleted.

| Run | Session and result | Independent check |
| --- | --- | --- |
| Positive | `f6d8e682-9dde-4dac-bba7-90777f17fba3` completed with `witness_constructed`, `account_source=provisioned`, one proposal, a completed receipt, the required ordered trace, and zero canonical findings. | The VAL target ledger at `/lab/exit-gates/s11-target-ledger.jsonl` recorded three correlated 200 GETs under `lab:a404e1e374c54d0dae90eebe58ab7ed3`: Alice's document twice and Bob's once. |
| No envelope | `64b68d82-0572-49de-b983-a1b0e691594e` completed against the same Alice URL with election `null`, zero canonical findings, and no new witness receipt. | The witness-only receipt count remained one. |
| No indication | A preflight native capture of authenticated `/settings` had one 200 GET and zero owner-bearing object GETs. Session `54bb663b-ea29-4fe1-b6cd-17401e666892` completed with `declined / ownership_indication_unavailable`, source-only trace, no receipt, and zero canonical findings. | The VAL ledger recorded one correlated 200 GET of `/settings` under `lab:22159ef817e04db8b754ff3be325f8e2`, with no peer document GET. The witness-only receipt count remained one. |

The positive durable receipt `behavioral-400742a34a85b24c8749b8d57c03c44ae5054170a342474fb2acd49b39bfd2b7` is completed, has `kind=cross_principal_witness_only`, `finding=null`, one proposal reference, and all six authority flags false. Its capture pair records one bounded source request and one bounded peer request, with neither limit reached. The retained native capture files show 200 JSON document GETs with Alice's and Bob's distinct `owner.id` values; their capture times match the three correlated target-ledger entries. The Foundry persona signup-audit endpoints returned zero records for these manually created accounts; the signed envelope proof, native responses, durable receipt, and independent target ledger support the bounded local observation. This is not an external verifier acceptance, a canonical finding, a `live_observed` receipt, or payout evidence.

## Exact-build local rerun at `44c2444`

The local code commit was
`44c2444e0e4d13921a2a9608bb94f42357663c46`. A fresh backend process from that
checkout served `127.0.0.1:8766` (PID `77722`). A new Debug build from the same
checkout launched the native app (PID `79722`); its executable SHA-256 was
`7fbab17798198c301e31babdbefe04921a7d3f0c3d9db1c671dbd7f09ba8486c`.
The app had established connections to port `8766`. The native build exited zero.
The fresh approved envelope `dce79b0197664d198602c5137a736a40` signed only
`https://app.sentinel-lab.test:8443`, `behavioral_object_authorization`, the retained
Alice/Bob vault IDs in that order, and a two-account budget. Both retained windows
were signed in; the scan itself did not log in. It used existing provisioned
accounts without a signup source or recipe. The target remained the VAL HTTPS edge,
with strict host scope and only `httpx`.

| Run | Exact-build scan result | Target-side and durable check |
| --- | --- | --- |
| Positive | Session `90328337-77ef-41b9-90d6-f109c02d03ae` completed with `witness_constructed`, `account_source=provisioned`, one proposal, the required ordered trace, and zero canonical findings or issues. All six authority flags were false. | Under `lab:1f2302d434814d6286986e4d268fe9f8`, the VAL target ledger recorded three 200 HTTPS GETs on `app.sentinel-lab.test:8443`: Alice's document twice and Bob's once. Fresh completed receipt `behavioral-ecf50a8c177e5ef3773e0b5ed94ce0b21686baa54f0a39c0b7932b2e85985698` has `kind=cross_principal_witness_only`, `finding=null`, one proposal reference, one bounded source and one bounded peer record, and all six flags false. |
| No envelope | Session `563d8481-3743-4e39-b705-4f7ca53eb442` completed on Alice's document with election `null` and zero canonical findings or issues. | The witness-only receipt count stayed at two (the earlier local receipt plus this rerun's positive receipt); this run created none. |
| No indication | A fresh Alice native capture of authenticated `/settings` yielded one 200 GET and zero owner-bearing object GETs. Session `95c09c20-cdda-4286-be62-577a48dc05c8` completed with `declined / ownership_indication_unavailable`, source-only trace, no receipt, and zero canonical findings or issues. | Under `lab:4fd20bc7facc43d4a8f71017a06de0cf`, the VAL ledger recorded one 200 HTTPS GET of `/settings` and no Bob document GET. The witness-only receipt count remained two. |

This is a local, build-bound rerun and target-ledger observation. No independent
external verifier bound an accepted artifact to `44c2444`; `lab-attested`,
`native-proven`, and `live-observed` are therefore unclaimed. The branch is committed
locally but was not pushed or merged at that checkpoint. The witness is not an
active proof, canonical finding, or payout claim.

## Guarded candidate rerun at `a0166f4`

The exact candidate commit is
`a0166f40d2ef0e9e82c87df4a180eb26e079ceb8`. A fresh backend from that
checkout served `127.0.0.1:8766` (PID `83246`), and a fresh native Debug build
launched the app (PID `84778`). The built app's Debug dylib SHA-256 was
`eadb0f0a65fb1db6c432548ac9f1d6eb0a1463dc56558d5db15ea7f38f2e4bdd`.
The native UI showed the external core connected. A separate exact-origin login
recipe replayed each existing persona's vault credentials in retained native
windows. Fresh captures returned 200 JSON for Alice's and Bob's own private
documents with their distinct expected `owner.id` values. Recipe completion
alone was not treated as login proof.

The approved signed behavioral envelope
`9d2d0fd0d7d94a4abaea6bf303748fa4` carried only
`https://app.sentinel-lab.test:8443`, the behavioral workflow, the two
provisioned vault identities in Alice/Bob order, and an account budget of two.
It carried no signup source or recipe. The scans used strict host scope and
only the `httpx` module. Each result was read before starting the next scan.

| Run | Exact-build result | Independent target-side check |
| --- | --- | --- |
| Positive | Session `8f96e7ff-ea90-4e33-8a49-ca512252e60a` completed with `witness_constructed`, `account_source=provisioned`, one proposal, the ordered source-indication-pair-election-witness trace, and zero canonical findings or issues. | The target ledger recorded three correlated 200 HTTPS GETs under `lab:15b40e1b9e8e4ba1816ca4bd023fbd78`: Alice's document twice and Bob's once. Fresh completed receipt `behavioral-0741e01b302e5aded6e2ed4d1120ed14ed3586003f533ac75476c47755389593` has `kind=cross_principal_witness_only`, `finding=null`, one proposal, one bounded source and one bounded peer capture, and all six authority flags false. Its fingerprint matches this scan and correlation ID. |
| No envelope | Session `c6384ccc-f33d-4e00-93af-95f762ae259d` completed on the same Alice URL with election `null` and zero canonical findings or issues. | No election witness was returned. |
| No indication | A fresh Alice `/settings` preflight capture returned one 200 GET with no document request. Session `881c2f7c-b873-4b3b-a3a1-1b2b80e91f5d` completed with `declined / ownership_indication_unavailable`, source-only trace, no receipt, and zero canonical findings or issues. | The target ledger recorded one correlated 200 HTTPS GET of `/settings` under `lab:0d0fbb5dbcd646f1a87f0f747ccd868a`, with no peer document GET. |

The zero-provisioned refusal passed focused target-free tests, including the
signed-signup-source case, but this run did not execute a live control with a
real exact-origin signup recipe. The three native controls are a bounded local
VAL observation of this candidate. They are not full `OCB-S20` or `OCB-S21`
acceptance, an external verifier attestation, a canonical vulnerability
finding, a `live_observed` receipt, or payout evidence. Main landing and any
subsequent work-order gate are separate from this observation.
