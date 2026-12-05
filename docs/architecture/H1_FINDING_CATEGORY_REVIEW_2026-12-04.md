# Finding-specific HackerOne category review

An active HackerOne scope-exclusion category is report eligibility material.
Sentinel may record an independently confirmed derived-artifact finding while
its report is held. A category decision does not change that finding or its
receipt. It controls whether the exact finding can be assembled into a draft.
There is no automatic submission authority.

## Operator path

1. Run the reviewed derived-artifact experiment with
   `promote_confirmed_effect=true`. Current H1 scope and policy are rechecked
   before the canonical finding is recorded. If the effect is confirmed, the
   response includes `assessment_session_id` and `canonical_finding_id`. The
   durable session retains `report_hold=true` when H1 categories are present.
2. Inspect the canonical finding and every current H1 exclusion. POST to
   `/v1/foundry/h1-report-category-review-proposal` with that session ID,
   finding ID, H1 program handle, and exactly one decision per exclusion ID:
   `applicable`, `inapplicable`, or `unknown`, with a short reason. The response
   shows the exact category text and details, finding commitment, current H1
   scope/program/exclusion digests, projected hold, and a `review_ref`. The
   proposal is inert and sends no target request.
3. After inspecting that proposal, create a **new** Foundry authorization
   envelope via `/v1/foundry/envelopes`. It must have the same researcher
   identity, H1 handle, and single authorized origin as the finding's original
   signed envelope; include the current `h1_active_review_sha256:<digest>` in
   its authorization basis; and set `allowed_workflows` to a one-item list
   containing the exact `review_ref`. The envelope must be created after the
   finding observation. It grants no experiment workflow.
4. POST the same decision set, `review_ref`, and new envelope ID to
   `/v1/foundry/h1-report-category-review`. Sentinel rechecks current H1
   policy and the canonical finding, verifies the envelope and exact decision
   reference, then appends an immutable review row. A repeat of the same
   reference is refused. A later, separately signed decision may supersede it;
   all earlier rows remain. The latest decision governs drafting.

Every decision must be `inapplicable` to clear the draft hold, and any
non-category report prohibition keeps it held. `applicable` or `unknown`
keeps it held. Draft construction reloads the signed operator envelope and
checks the session, finding ID and commitment, original authority, H1 review
digest, and decision reference. An expired or changed envelope, missing row,
or changed finding fails closed. The report route evaluates findings
individually after any review exists, so a decision for one finding cannot
release another.

This first operator path is for confirmed `derived_artifact_stale_effect_v1`
findings with Foundry H1 envelopes. Existing ordinary H1 Scan report holds
remain in force. The category reviewer fetches the current H1 program API;
it sends no application-target traffic. This is a human report-eligibility
decision and does not claim HackerOne acceptance or payout.

## Local proof boundary

The focused local H1 twin partition recorded a confirmed effect under a held
review, held its draft, then assembled that draft only after a distinct signed
`inapplicable` decision. It also covered `applicable` and `unknown` holds,
revised append-only decisions, policy drift between proposal and commit,
wrong signer, duplicate replay, cross-finding use, stored-row tampering, and a
version-7 database row migrating to the new category-review table. These are
local tests, not an external program report.
