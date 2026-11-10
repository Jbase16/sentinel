# Autonomous cross-principal election: grounding and verification

This appendix covers the `product/persona-autonomy` change from `2287c1c`.
It is an implementation and verification record, not a target authorization.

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
| `core/server/routers/driver.py` | Adds a one-world capture under the existing capture lock and lets the witness pair navigate the exact target URL for SPA routes; native capture ownership and origin checks remain in force. |
| `core/server/routers/foundry.py` | Adds a witness-only URL branch with existing controlled capture preflight. It calls the passive shadow planner and durable receipt store, never the active execution or finding route. |
| `core/server/routers/scans.py` | Adds the envelope scan input and pre-Strategos election hook, exposes its summary, and suppresses unconditional legacy LAB signup when that envelope path is selected. |
| `core/toolkit/internal_tools/persona_diff.py` | The elected path returns no scanner findings; the older manually configured path is unchanged. |
| `pysentinel.py` | Passes an envelope ID as a scan input without taking per-run persona IDs. |
| `tests/unit/test_cross_principal_election.py` | Covers authorization declines, draw order, provisioned auto-draw, real passive proposal construction, receipt flags, Strategos gate, and scan ordering. |
| `tests/unit/test_active_finding_promotion_seam.py` | Attempts canonical promotion with the new completed witness receipt and verifies rejection without a finding. |
| This appendix | Records source grounding, validation scope, live protocol, and unverified limits; it grants no execution authority. |

## Scope and authority trace

1. `ScanRequest.authorization_envelope_id` is accepted only in `bug_bounty` or `owned_lab` mode and cannot share a request with explicit personas or behavioral one-click profiles. Normal scan scope admission and policy enforcement complete before the election runner.
2. `resolve_account_sources` rechecks the envelope's approval, exact target origin, `behavioral_object_authorization` workflow, account budget, and signed vault identities. A signup recipe ID is required only when provisioned identities are insufficient. The Foundry signup orchestrator checks the recipe origin and service workflow again before browser replay.
3. The runner takes one provisioned identity first; with none available, it may run one signed bootstrap signup. It captures only that authenticated world. A same-origin successful object GET with an owner field is an indication, never a counterfactual or finding. With no indication, it stops before drawing a second world.
4. After an indication, it draws the planner's paired-world minimum, preferring remaining provisioned identities. The planner elects only when its blockers clear. The current native witness route captures exactly two worlds; if a future topology raises the minimum above two, the route declines until native multi-world capture exists.
5. The URL witness branch runs passive capture and `BehavioralShadowOrchestrator` only. It persists a redacted receipt with `finding=None` and all six authority flags false. A paired capture with zero proposals is recorded as `captured_no_proposal` and does not create a positive election marker.
6. Strategos accepts only a marker bound to an approved envelope, target origin, both signed identities, and the completed witness receipt. The elected `wraith_persona_diff` path returns no scanner findings. The receipt cannot satisfy the existing canonical active-proof gate.

The six false flags are `finding_confirmed`, `finding_authority`, `promotion_authority`, `owned_target_origin_bound`, `live_observed`, and `real_concurrency_effect_observed`. The new path expands autonomous **selection and bounded capture traffic** for an explicitly authorized origin. It does not expand active proof, finding, or promotion authority.

## Operator-authorized local Juice Shop protocol

Use an operator-owned Juice Shop instance with an exact origin, for example `http://127.0.0.1:3000`. Keep the scan and browser bridge in the same process for this run. A locally served instance, a recorded signup recipe, and two vault identities with distinct emails are prerequisites; none was available during this change's local validation.

1. Start Juice Shop and Sentinel locally. Verify the instance is operator-owned, the scan target is in the declared scope, and the Foundry browser bridge can retain authenticated persona windows. Record a Juice Shop signup recipe in Foundry with `origin` equal to the exact instance origin and `service_handle` such as `juice-shop`. The recipe must finish in an authenticated session; a registration-only recipe that leaves the window logged out will be declined. Save the recipe and note its 32-character `recipe_id`.
2. Add two distinct vault personas through `POST /v1/foundry/personas`, supplying `label`, unique `email`, and `password` from private request files. Note the returned `persona_id` values. Do not put passwords in the envelope, scan request, shell command line, or logs.
3. Create an attested envelope through `POST /v1/foundry/envelopes` with the exact origin in `authorized_origins`, both `behavioral_object_authorization` and the recipe's `service_handle` in `allowed_workflows`, `max_accounts_per_service: 2`, the two IDs in `signup_persona_ids_by_origin[origin]`, and the recipe ID in `signup_recipe_ids_by_origin[origin]`. Set a real `authorization_basis` and `disclosure_attestation: true`. Leave `provisioned_persona_ids_by_origin` empty. Confirm `GET /v1/foundry/envelopes/{id}/proof` returns an approved proof.
4. Choose an authenticated application URL that causes each logged-in world to request its **own** `/rest/basket/<id>` object when navigated. On a Juice Shop SPA this may be the basket view, for example `http://127.0.0.1:3000/#/basket`; verify its actual network behavior first. The first capture must contain a same-origin 2xx GET with an owner field such as `UserId`. The paired capture must contain two distinct owned object IDs for the passive compiler to produce a proposal. The runner never takes the two persona IDs as scan inputs.
5. Put `127.0.0.1` in a scope file accepted by the program scope resolver. Start the scan with `venv/bin/python pysentinel.py --target 'http://127.0.0.1:3000/#/basket' --mode bug_bounty --scope /absolute/path/to/scope.txt --scope-strict --authorization-envelope-id <ENVELOPE_ID>`. Wait for completion, then read `GET /v1/scans/results`. The `cross_principal_election` entry must say `witness_constructed`, `account_source: self_registration`, `proposal_count > 0`, and show a completed `receipt_id` and at least one `proposal_ref`. All six flags must be false. Its redacted `trace` must order `source_world_ready`, `source_capture_complete`, `ownership_indication_observed`, `paired_worlds_ready`, `planner_elected`, and `witness_constructed`. Check the two Foundry persona audits for account-creation outcomes. A challenge or signup timeout is a blocked run, not a success.
6. For the no-envelope control, scan the same URL without `--authorization-envelope-id`. The election result is absent (`null`); no election signup or witness receipt is created. Ordinary scan modules may still report unrelated findings, so compare the election field and Foundry audits rather than assuming the entire scan is silent.
7. For the no-indication control, retain the envelope and use a same-origin URL whose authenticated capture has no owner-bearing object GET, such as a verified public product search response. The election result must be `declined` with `ownership_indication_unavailable`; it must not create a second account or a witness receipt. Verify the capture contents before interpreting the control: a page that also loads the basket is not a no-indication control.
8. Inspect the completed witness receipt and canonical findings for the positive scan. The receipt kind is `cross_principal_witness_only`, its `finding` is null, and all six flags are false. No canonical finding may cite that receipt as active proof. A `captured_no_proposal` result means the two captures did not supply distinct owned objects; it is a decline and must not be reported as an elected witness.

The provisioned-account path is covered by `tests/unit/test_cross_principal_election.py`: three signed provisioned IDs with a budget of two draw the first two, capture the first for indication, and send exactly those two IDs to the existing URL one-click request with `witness_only=True`. Live VAL lab account login and black-box parity remain the separate follow-up described in the work order.

## Local validation record

The harness tests run without target traffic. The local machine had no listener on port 3000, Docker daemon was unavailable, and the Foundry recipe store contained no Juice Shop recipe. Thus the Juice Shop steps above are a protocol, not a completed live observation. No finding, target result, or payout is claimed from this local run.
