# H1 URL artifact lineage scan, 2026-12-04

Status: **focused-tested**. This scan path has not been exercised against a
live HackerOne target or through the macOS UI. It does not claim a finding.

## Entered URL to retained lead

Bug Bounty mode accepts `h1_derived_artifact_capture` only with a current
HackerOne program handle, a signed Foundry envelope, two distinct provisioned
personas bound to the target origin, and `behavioral_phase_only` completion.
The macOS scan controls expose this as **H1 leads**. The ordinary reasoning,
tool, active verification, and report phases do not run for this choice.

The `/v1/scans/start` behavioral phase invokes the production Foundry
URL-to-native witness with `witness_only=true`, the current H1 handle and
scan scope predicate, and a scan-attempt identifier derived from the scan
session. Foundry rechecks the live H1 program and exact URL admission before
native navigation. Its ordered owner/member records are retained in the
private, bounded native capture store when an exact-value lineage candidate
exists. The public scan summary exposes only the capture reference, candidate
IDs, counts, and hashed required-source references. It marks each lead
nonexecuting and grants neither finding nor promotion authority. A scan with
no qualifying candidate reports a skipped lead and retains no effect capture.

This is the first production caller that starts at the entered URL and returns
the recorded backward dependency closure from native account observations.
The closure names the sources needed to reconstruct a candidate value; it
does not prove a vulnerability or choose a safe mutation. The private handoff
expires after fifteen minutes and requires a fresh signed run when lost or
expired.

## Verification and next dependency

The focused scan and Foundry tests passed **45/45** in the analysis venv on
this date. They cover mode admission, nonpromoting scan output, denial of an
unredacted source reference, durable witness reuse, expired private capture,
and changed H1 review before native navigation. The macOS project built with
this mode, its final lead label, and the later guided recapture sheet described
in the linked handoff. These are local checks, not native UI or live-target
proof.

An executable profile needs separate secure-exemplar observations, a distinct
fresh owner/member capture, current H1 review, exact account and session
binding, and an operator-reviewed profile. The existing S24 compiler requires
seven ordered phase attestations; a two-account discovery capture alone
cannot supply them. The [guided H1 handoff](H1_DERIVED_GUIDED_EXEMPLAR_HANDOFF_2026-12-04.md)
now supplies a focused-tested operator recapture and profile path. Its new
three-source candidate is independently observed; the scan does not
automatically establish continuity from the original two-source lead, run
active proof, or produce a report.
