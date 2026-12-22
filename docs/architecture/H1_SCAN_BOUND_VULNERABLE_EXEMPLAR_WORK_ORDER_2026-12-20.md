# H1 scan-bound vulnerable-exemplar profile work order, 2026-12-20

Status: **implemented in the uncommitted `codex/authority-conservation` worktree
and locally proved on owned vulnerable-from-start and secure VAL twins; a frozen
release build remains open.** This work order covers a derived-artifact lead
on a currently admitted HackerOne origin when the observed exemplar itself
returns the owned marker through a revoked handle. It does not grant target
traffic, finding, or report authority.

## Former dead end

The H1 guided capture can retain the owner creation, issuance, and member
baseline for a scan lead. The subsequent six-phase H1 exemplar route requires
the stale read after revocation to return 401, 403, or 404. On the owned VAL
vulnerable twin, that read returned HTTP 200. The native run reached the
exemplar's stale-read phase and received `h1_derived_phase_operation_invalid`.
This is the route's intended secure-exemplar contract, not proof that the
vulnerable target is secure. The transport-free profile compiler also requires
an observed stale-denial assertion; accepting 200 at the route alone would
still fail compilation.

An operator-supplied reviewed profile can enter the H1 active experiment
without an `original_scan_lead` and may produce a separate H1 assessment.
The scan-bound experiment, however, requires a private reviewed profile
binding, and the only production binder requires a `secure_exemplar` and a
distinct `fresh_for_experiment` completion. The manual path cannot presently
link an effect to the originating URL scan's report. Flipping an owned VAL
twin from secure to vulnerable during one run would test wiring using an
artificial secure oracle; it would leave this live-target dead end intact.

## Required production contract

1. Add an explicit **vulnerable-exemplar** mode alongside the existing secure
   mode. Keep the secure route, compiler, profile, receipts, and refusal tests
   unchanged. Select the new mode before phase observation and bind it to the
   signed envelope, current H1 review, original scan lead, two native
   sessions, private capture, and cleanup obligation. A model score or a
   client-supplied status cannot select an observed outcome. Retain the
   three-source guided capture and six fixed actor/method phases; add the
   outcome-specific response contract and a budgeted owner-retirement check.
2. For this mode, accept the post-revocation stale read only when its one
   native fetch returns a 2xx response containing the exact synthetic owned
   marker and resource from the prior baseline. Require the pre-revocation
   member direct read and baseline to show that marker, successful owner
   revocation, a post-revocation member **direct** read denied with 401/403/404
   and no marker, successful owner cleanup, and a post-cleanup member handle
   denial with no marker. Check source order, actor/session, exact handle,
   request shape, response body bounds, scope, and conflicting requests as
   the secure compiler does. A second independent owner read must establish
   that the exemplar resource is absent before its durable cleanup obligation
   closes; a member denial alone is insufficient.
3. Compile an inert, private, versioned profile proposal from that observed
   lifecycle and a **distinct fresh** three-source capture. Preserve the
   fresh object, member, route-shape, and exact locator checks. Represent the
   unavailable secure stale-denial assertion explicitly in the new profile
   variant; do not fabricate it from the direct denial, a status code, or a
   model inference. The direct-denial and post-cleanup-denial assertions must
   remain observed, typed, and bound to their source refs. A separate signed
   review of the exact fresh capture and profile is still required before
   the active experiment. Proposal and review send no target request.
4. Update independent assertions, evaluator, runner, receipt, and canonical
   evidence contracts as one versioned change. In this variant, a fresh stale
   read with the exact owned marker may become a confirmed effect only when
   independent direct-denial, revocation, account, lineage, and verified
   cleanup controls also pass. A fresh denied stale read, changed response,
   or unproved control yields a cleanup-verified no-finding or inconclusive
   receipt without promotion; it must never borrow an unobserved denial
   assertion to claim `secure_revocation_honored`. Keep the bounded H1 request
   budget, one-use effect intent, no-replay rule, and post-traffic receipt
   reconciliation.
5. Extend the private scan-profile binding with a versioned exemplar kind and
   its exact completion ref. Historical loading must accept existing secure
   bindings unchanged and revalidate the new variant's source refs, signed
   envelopes, H1 review, fresh capture, and original scan manifest without
   renewing expired authority. The active runner must require this binding
   before target traffic; the parent report may link only a cleanup-verified,
   independently promoted child with the original scan ID and candidate.
   A pending vulnerable-exemplar obligation prevents the profile from being bound or
   executed. Actual fresh-object cleanup failure prevents a cleanup-verified
   receipt and report. If independent receipt evidence verifies fresh cleanup
   but the reminder journal cannot close, retain the completed receipt and
   reportable finding with an explicit journal-reconciliation state; the
   reminder is not a second finding-authority gate. Local reconciliation after
   restart may use persisted receipts and links but cannot resend the spent
   experiment.

## Proof gates and order

- First add focused positive and negative tests for the versioned compiler,
  assertions, evaluator, and evidence reload. Positive: vulnerable exemplar
  with exact marker, denied direct control, and clean owner retirement yields
  an inert proposal; a distinct fresh run can produce a verified effect and
  canonical child. Negative: wrong marker or handle, permissive direct read,
  missing owner absence, ambiguous/multiple native fetches, changed session,
  off-scope path, altered phase order, forged denial, same fresh object, or
  tampered binding refuses before promotion. A fresh denied stale read cannot
  promote through the vulnerable-exemplar variant.
- Then test the mounted H1 route and actual caller through original scan lead,
  guided capture, six observations, reviewed proposal, one-shot experiment,
  receipt-only reconciliation, and originating-scan report. Assert no extra
  target request on preflight refusal or local retry. Assert that an unverified
  vulnerable exemplar cannot bind and that actual fresh cleanup failure holds the report;
  a journal-only failure after a verified receipt must require local
  reconciliation without replay. Retain the current secure-exemplar tests as regression
  gates; do not change their statuses to make this path pass.
- Finally run separate clean owned VAL secure and vulnerable twins on the
  exact source and native app. The vulnerable twin must start in vulnerable
  mode, not change twins mid-run. Use background native sessions and
  click-triggered phase pages, record target ledger counts, a confirmed
  effect and redacted parent report only on the vulnerable twin, a no-finding
  or inconclusive receipt on the secure control, and independently clean
  owned state for both. Inspect the diff, run the relevant repository
  security gate, and record exact build/receipt evidence. This remains lab
  evidence; a live HackerOne run requires fresh program admission and
  separately authorized, budgeted target actions.

**Stage stop:** a vulnerable-from-start owned VAL run reaches the original
scan's reviewable report through the new profile variant, with all owned
objects retired and independent evidence intact. A live target's outcome is
still determined by its observed behavior and program rules.
