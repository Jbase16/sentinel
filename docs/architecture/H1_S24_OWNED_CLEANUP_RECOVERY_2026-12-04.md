# H1 S24 owned cleanup recovery, 2026-12-04

Status: **focused-tested** on the current dirty worktree. This is a local
recovery and proof-binding contract, not a live-target cleanup attestation.

## Production path

Before guided H1 phase zero can observe an owner creating a synthetic object,
the server commits an exact session-bound cleanup obligation to SQLite
(migration 009). A failed write prevents the native observation from starting
and leaves that phase retryable. The row records the program, origin, owner and
member persona IDs, reviewed policy digest, envelope ID, role, and opaque
session reference. It never stores the target object handle, request body,
cookie, captured response, or replayable cleanup URL. Guided finish binds its
exact capture and candidate before private-store retention. A failed journal
write cannot expose an untracked guided capture. If private retention then
fails, the bound reminder remains pending for owner cleanup and independent
verification. A fresh exemplar
proposal binds its proposal and profile references when the capture came from
guided acquisition. A manual/legacy capture without a guided row remains
explicitly untracked rather than receiving a fabricated obligation.

Session or proposal cancellation marks an existing row abandoned before
discarding the in-memory state. Expiry and process restart leave the row
pending. The local-token `GET /v1/foundry/h1-owned-cleanup-obligations` pages
open and abandoned rows; it does not contact HackerOne or a target. A matching
fresh row closes only after the active experiment's persisted, completed S24
receipt proves the exact capture, candidate, target, personas, independent
evidence, and nine-phase owner-side post-cleanup 404. The runner attempts that
closure before canonical promotion. If journal closure fails after target
traffic, the independently verified receipt still decides promotion; the
response carries the receipt ID and a reconciliation-required state. Replaying
the spent experiment is not a recovery step.
The local-token `POST /v1/foundry/h1-owned-cleanup-obligations/reconcile`
rechecks that persisted receipt without target traffic. Neither a Boolean in
an API request nor a member denial closes a row.

The original secure exemplar's member denial does not independently prove
owner-side retirement. Its row remains pending for owner cleanup and separate
verification. The opaque row is a durable reminder, not enough information to
reconstruct an exact cleanup request after private capture expiry. The
in-process capture and proposal still expire on their own bounded clocks.

## Verification boundary

The storage tests cover restart persistence, exact binding, failed pre-action
write, tampered receipt refusal, and verified fresh closure. Mounted API tests
cover local token and remote rejection, listing, and receipt-only reconciliation.
The H1 guided/exemplar hermetic test follows the real store through both secure
and simulated vulnerable thirteen-request outcomes: fresh cleanup closes, the
original secure exemplar remains pending, and only the simulated vulnerable
effect reaches a canonical report draft. Simulated post-traffic journal
failure leaves the fresh reminder pending while still returning the receipt,
verdict, and any independently eligible draft. No network request to a
live HackerOne target is sent by these tests. Native UI acceptance on current
bytes remains open while the macOS console is locked.
