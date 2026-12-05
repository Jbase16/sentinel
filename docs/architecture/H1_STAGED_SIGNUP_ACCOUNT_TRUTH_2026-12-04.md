# Reviewed H1 signup account truth

This contract applies to generic reviewed HackerOne staging signup and the
dedicated Krisp staging recipe. Ordinary Foundry and owned VAL paths retain
their existing semantics. A completed recipe says that its recorded browser
actions ran; it does not establish that the target created or authenticated an
account.

| Event | Durable vault state | Account status |
| --- | --- | --- |
| Before native launch | `reserved` | No account claim; one service-wide attempt slot is held. |
| Before the signed submit click is dispatched | `submitted_unverified` linked to the reservation | The target may have received the submit; the slot remains counted. |
| Failure or abort before submit | `released` linked to the reservation | No account claim; the slot can be reused. |
| Recipe completes or a later observation fails after submit | Job `unverified`; no vault `success` | The browser window is retained under a fresh pending ID when available, distinct from the persona ID; the replay error remains visible for diagnosis. |
| Same-session anonymous identity GET returns 401/403, then credentialed GET matches the exact vault email | Linked vault `success`; job `verified_pending_window` until native rekey | The account is verified, but the pending window is not yet a persona window. |
| Native pending-window rekey succeeds | No new vault entry; job `verified` | The exact session is available under the vault persona ID. |
| Identity was proven, but native confirms the pending window is gone | No new vault entry; job `verified_window_lost` | The account remains verified and counted, but a fresh reviewed login and identity binding is needed. |
| Independent no-account determination | `corrected_no_account` linked to the submitted attempt and an evidence reference | The slot can be reused. |

A reviewed H1 recipe must contain exactly one `CLICK` step marked
`metadata.account_creation_submit=true`, with no later `FILL` or `CLICK` step.
The exact recipe, including that marker, is bound to the signed review token.
Navigation-only and fill-only recipes are refused before native launch. The
replayer re-reads the exact persisted signed envelope, refreshes current H1
scope and conduct, and re-admits every recipe navigation immediately before
the submit click. A drift before that transition releases the reserved attempt
without a submit. The replayer records submit intent **before** handing the
click to the browser, so a timeout or crash after that point remains counted
as unverified.

Foundry's recipe row offers **Review signup** for a stored H1-marked recipe.
The sensitive read-only `POST /v1/foundry/recipes/{recipe_id}/h1-signup-review`
route refreshes H1 scope and conduct, checks the recipe's original review marker,
researcher username, first URL, and single submit marker, and returns the
server-computed token for the full stored recipe. It sends no target request.
The UI presents those values, lets the operator select owned H1 alias personas,
and signs an exact-origin, exact-workflow envelope after a separate attestation
click. The envelope carries the selected signup persona IDs and recipe ID; the
Run menu only enables a bound persona. The start route rechecks current H1
policy and the complete envelope before native launch.

The vault serializes reservations across processes with a file lock. The
envelope's account limit applies across personas for the same service. A
pre-submit reservation left by a crashed job expires after 24 hours; a job
that resumes after expiry cannot submit under that reservation. Submitted
attempts remain counted for the configured rolling window unless independently
resolved. `correct_h1_signup_attempt` validates the linked audit state and
evidence-reference shape; the caller must establish the no-account fact from
independent evidence before invoking it.

The pending native window ID is an opaque session handle, not a provisioned
persona. The signup job does not append a vault success or register the window
under the persona ID. The verifier is mounted at
`/v1/foundry/signup/{job_id}/verification-review` and
`/v1/foundry/signup/{job_id}/verify-account`. The operator proposes an exact
same-origin JSON identity URL, email pointer, and explicit `auth_mode`. The
default `cookie_only` mode uses the current WebKit cookies. The opt-in
`mender_stage_own_user_jwt` mode is limited to the exact Mender staging
`/api/management/v1/useradm/users/me` GET with `/email` as the pointer. The
mode is part of the signed profile reference; changing it requires a new
review and envelope. The review returns a profile
reference, current H1 review marker, and one `h1_account_verification_v1`
workflow. The operator then signs a separate, fresh envelope containing those
exact tokens. The verify route refreshes H1 scope and conduct, refuses an
excluded identity path, confirms the pending window's exact native session,
and sends two `SAFE_READ` GETs through `PolicyExecutor` with a two-request
budget, provenance, no redirect following, bounded responses, H1 request pacing,
and the credential-bound `X-HackerOne-Research` header. The first GET uses the
same native session but omits cookies and any JWT; it must return HTTP 401 or
403. The second includes the reviewed cookie or own-user JWT mode and requires
an exact `json_email` match to the unchanged vault persona. The signed profile
binds this differential. A public endpoint that echoes the alias cannot create
an account success record. No response body or email is returned by the public
job status.

The original signup envelope is checked as signed, approved historical
authority **at submit time**. It may expire later; the fresh verification
envelope supplies present authority. A change in the H1 review digest requires
the operator to sign the new marker; current path and conduct checks still
apply. Each verification envelope is single-use for target identity traffic.
An HTTP failure, mismatch, truncated body, or uncertain native response leaves
the submitted attempt counted and the job unverified.

After an exact match, the vault atomically appends one `success` linked to the
submitted attempt and the body/provenance evidence hash. Before that append,
the verifier writes a redacted 0600 local capsule under the vault's private
`h1_identity_capsules` directory and checks its SHA-256 and Merkle root. The
audit evidence binds the capsule ID, SHA-256, root, identity body hash, signed
profile, and native session; the capsule records the signed auth mode and
profile reference without exposing the identity body, alias email, or token.
A failed capsule write or check leaves the account unverified. Only
after the capsule and audit succeed does the
native node move the pending window to the persona registry. A failed audit
append cannot rekey the window. A nonmutating rekey failure leaves
`verified_pending_window`; the authenticated
`/v1/foundry/signup/{job_id}/retry-window-rekey` route retries the local move
without another target GET. If the native node confirms the pending session is
gone, the job becomes `verified_window_lost` and no rekey retry is offered.
If the backend restarts after the success append
but before rekey, the account slot stays counted. The operator must establish a
fresh reviewed native login and identity proof; the in-memory pending job is
not recovered automatically. A verified success cannot be converted to
`corrected_no_account` as though no account had been created.

The credentialed native identity GET uses the window's cookies in the default mode. Official
Mender frontend source indicates its own-user API may require an in-window
JWT. The opt-in mode reads the token only inside the exact locked-down native
window, validates the stored expiry, and adds Bearer authorization for that
single read; neither Python nor the job status receives the token. The
deployed staging behavior has not yet been observed. A missing anonymous denial
or a failed credentialed read leaves the attempt unverified and counted. Another
verification pair needs a new signed verification envelope.

Focused local tests cover invalid submit markers, navigation-only refusal,
successful browser replay without account success, pre-submit retry, uncertain
submit failure, concurrent service-wide reservations, crash lease recovery,
evidence-linked correction, exact identity match, expired historical signup
authority, current marker drift with fresh verification authority, scope and
email refusals, cookie/JWT mode binding, capsule integrity and write failure,
audit failure, one-use/concurrent verification, and retryable native rekey
failure. They send no target traffic.

After the native bridge and UI changes, the rebuilt app code dylib
`e8e9743fb68ecb8499fe5cade707c143a5d0205bc3ed2af4045afe3804c3ffc9`
passed the owned VAL S24 exemplar partition (2 tests) and native
finding/report partition (1 test). Each independent VAL admin cleanup check
returned `terminal_state=clean` with zero outstanding objects. An isolated
loopback bridge smoke also retained and rekeyed a pending window under its
exact session, then refused the old pending alias. These are local and owned
lab observations, not an authenticated Mender staging account proof.
