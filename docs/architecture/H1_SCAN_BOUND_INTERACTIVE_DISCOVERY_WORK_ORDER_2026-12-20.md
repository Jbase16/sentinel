# H1 scan-bound interactive discovery work order, 2026-12-20

The user subsequently authorized verified retirement of the retained initial
resource and continuation through the existing proof workflow. That successor
contract and its evidence are recorded in the
[initial retirement acceptance](H1_SCAN_BOUND_INITIAL_RETIREMENT_ACCEPTANCE_2026-12-22.md).
The nonexecuting lead stop below remains the historical boundary of this work
order, rather than a prohibition on the separately requested successor.

Status: **implemented, focused-tested, and owned-VAL lab-attested on the
identified uncommitted checkout.** The [acceptance record](H1_SCAN_BOUND_INTERACTIVE_DISCOVERY_ACCEPTANCE_2026-12-22.md)
binds the source manifest, native build, and observed stage boundary. This work order addresses the
case where a completed, current-H1, two-account URL scan records an analyzed
native capture with zero artifact candidates. It does not change the outcome
of that scan or authorize additional target traffic by itself. The current
[scan-bound continuity record](H1_SCAN_BOUND_REPORT_CONTINUITY_2026-12-20.md)
describes the implemented path when the initial scan already has a lead.

## Outcome and boundary

Retain the original scan ID while an operator observes one reviewed, synthetic
owner-resource lifecycle in the existing bound native account windows:
owner creation, owner issuance of a derived handle, and peer baseline use.
Compile exactly one producer-to-consumer candidate from those three ordered
requests. Stop this stage at a **nonexecuting, nonpromoting lead** with a
durable owned-cleanup obligation. The lead is neither a verified finding nor a
report. Retiring the initial owned resource with independent verification,
running a separate secure/fresh experiment, and linking a report are later
gates; an open or abandoned initial obligation must hold any descendant report.

The initial URL scan remains `completed_no_finding` with its original
zero-candidate receipt and public summary. A post-scan capture must never be
rewritten into that witness or presented as a page-load discovery.

## Production path

1. Add `initial_scan_lead` to the existing guided-capture start/observe/finish
   route. For this role, start requires `source_scan_id`,
   `source_scan_envelope_id`, and the original peer target URL when the scan
   used one. The existing request supplies the H1 handle, owner and peer
   persona IDs, identity URL, and a **fresh** signed guided envelope. A
   separate read endpoint under the original scan ID exposes only verified
   lead references and cleanup state. The native zero-lead banner offers
   `Continue guided discovery`; completion hands the new lead to the existing
   secure-exemplar sheet.
2. Before start and again before every observed phase and finish, require the
   saved scan to be completed, H1-reviewed, nonreused, and bound to the exact
   target origin, handle, owner/peer personas, original signed envelope, and
   completed original witness receipt. Recompute the original receipt
   fingerprint with its scan-ID-derived attempt identifier and optional peer
   URL. Require the original analyzed lineage to have `candidate_count: 0`
   and `candidates: []`; refuse a scan that already has a v1 lead manifest.
3. Apply the existing current H1 scope and conduct review to the fresh guided
   envelope and each action. Keep exact-origin/path admission, permitted
   workflows, distinct verified account sources and native sessions, identity
   checks, and refusal when required per-request attribution is unavailable.
   The fresh envelope must have no prefilled capture URLs. Each native phase
   captures exactly one in-scope fetch with its current method/status rule;
   phase order and retries stay one-shot. Finish retains a lead only if the
   ordered value lineage yields exactly one complete candidate. No model or
   heuristic output grants execution authority.
4. Commit an owned-cleanup obligation **before** phase zero can observe owner
   creation. Add migration 012 for the table created by migration 009: admit
   the `initial_scan_lead` role and add a nullable, unique `source_scan_id`
   required for this role. This is the durable per-scan one-attempt guard
   across restarts.
   Keep the obligation open after successful lead retention. On cancellation,
   failure, timeout, or interrupted persistence, retain it as open/abandoned
   for recovery; do not create an actionable lead or repeat target actions.

## Evidence schema boundary

Keep the current private lead-manifest **schema version 1** and its candidate
equality checks unchanged. A zero-candidate scan has no v1 manifest, so its
single write-once manifest path may accept **schema version 2** only after the
three-phase guided completion. V2 contains the original scan ID and target
hash, program handle and review digest, original witness receipt ID, original
scan envelope ID/signature, original zero-lineage digest and capture reference,
fresh guided envelope ID/signature, guided receipt ID, current owner/peer
persona and native-session IDs, guided capture reference, candidate ID and
operation-shape reference, and initial cleanup-obligation reference. It stores
no raw request, response, cookie, or derived artifact value.

Finish completes a separate `h1_scan_guided_initial_witness` behavioral receipt
bound to the scan ID, original witness receipt, guided envelope, native
sessions, candidate, and cleanup obligation. Its outcome remains
`finding_authority: false` and `promotion_authority: false`. For v2,
`H1NativeScanLead.witness_receipt_id` names this **guided** receipt; the
original scan receipt stays in its own field. The historical manifest loader
verifies both signed envelopes and both completed receipts without requiring
the original envelope to remain unexpired. An active lead load additionally
requires the fresh guided envelope and current H1/account/session binding.
The private raw capture keeps its existing short lifetime and must be loaded
for subsequent proof; the manifest alone cannot replay it.

The parent report loader branches explicitly on manifest version. V1 keeps
matching the saved scan candidate list to the manifest. V2 instead requires
the saved original receipt ID, completed/nonreused status, zero-candidate
lineage digest, scan target, and H1 review to match the original half of the
manifest. It must **not** compare the original summary's zero candidate count
or capture reference to the guided candidate count or capture reference.
Only exact v2 manifest candidate IDs and digest may admit later child links;
the lead itself never becomes a finding. A pending initial cleanup obligation
holds any descendant report even if a later experiment verifies an effect.

## Failure states and proof gates

- A rejected preflight performs no owner creation. Once phase zero begins,
  the durable cleanup obligation survives process restart. A missing or
  ambiguous phase, changed scope/account/session/receipt, expired guided
  authority, multiple candidates, or failed receipt/manifest write yields no
  usable lead and no repeat target request. The local recovery view shows the
  outstanding owned state; a new attempt requires a new admitted scan.
- Focused router tests cover a completed zero-lead scan through three ordered
  one-fetch native observations and a nonexecuting lead, plus wrong scan,
  target, handle, review, original receipt/peer URL, envelope, persona,
  session, scope, phase order, method/status, replay, multi-fetch, and
  nonunique-candidate refusals. Assert no extra target request on local
  failure or retry.
- Manifest and obligation tests cover v1 compatibility, strict v2 fields,
  both receipts and envelopes, digest/tamper refusal, write-once behavior,
  restart after phase zero, failed persistence, pending cleanup, and private
  storage permissions. Parent-report tests admit a genuine v2 zero summary,
  reject original-summary or receipt drift, hold pending cleanup, and never
  render the lead as a finding. Native UI critical-path tests cover the
  zero-lead entry, three-phase handoff, and refusal display.
- Run the focused Python and native UI tests, repository security gate, and
  owned VAL zero-page-load/interactive-lead acceptance on the exact build.
  Independently retire the VAL test resource and record clean state. Treat
  this as lab acceptance only. A later authorized H1 pilot needs fresh scope
  and conduct admission, current signed envelopes/accounts, bounded native
  observations, and separate cleanup and report-or-no-finding evidence.

**Stage stop:** a retained, receipt-bound, scan-bound v2 lead and visible
cleanup obligation, with the original zero-lead scan unchanged. Do not start
the secure/fresh effect or claim URL-to-report completion in this stage.
