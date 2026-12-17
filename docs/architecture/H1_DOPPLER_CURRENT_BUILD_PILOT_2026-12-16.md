# Doppler current-build owned-account pilot, 2026-12-16

Status: **live-observed current-build paired capture with no finding**. Two
existing owned HackerOne-alias accounts passed new native-session owner
proofs. Two attempts stopped before target capture while restart and native
page-positioning gaps were repaired. A third scan on the final source
completed its bounded paired capture, analyzed the native artifact lineage,
and produced no candidate, canonical finding, or bounty report item.

## Current authority and exact target

- Final live backend source was commit `6336c30` on
  `codex/authority-conservation`; the tracked source was clean during the
  completed scan. The recovery API reference handoffs were committed in
  `d42f8e6`, and the proved recovered-account scan bridge in `7c93882`.
- An authenticated HackerOne API review at 2026-12-16 23:50 UTC showed the
  `doppler` program open, `https://dashboard.doppler.com` bounty-eligible,
  both exact owned workspace URLs admitted, an account maximum of three
  HackerOne aliases, no required per-request attribution header, and no
  submission hold or report prohibition. The review marker was
  `h1_active_review_sha256:77fbc7a560b916f53ac1768107155a1c50544384c8d22b1f0c502552af207f35`.
  Scan admission fetches a new review before any native capture.
- The two accounts and workspaces were created and independently verified in
  the [December 4 pilot](H1_DOPPLER_ACCOUNT_PILOT_2026-12-04.md). This run
  created **zero** accounts and made no signup submit. The first counted
  alias attempt remains unverified; no fourth alias may be created.
- The native Debug app was built with bundle ID
  `com.sentinel.SentinelForge.H1Doppler20261216` and code dylib SHA-256
  `430b052093655306e914d90177174e1ce4425bc60472ffd7563159868fa00010`.
  It ran in the background against an isolated local backend on
  `127.0.0.1:8766` with private data root
  `/Users/jason/.sentinelforge/pilots/doppler-account-pilot-20261204`.

## Existing-account recovery

Fresh signed, zero-account recovery envelopes bound each old verified signup
receipt, current H1 review, exact login path, and native session. Each login
used the existing local vault password. Fresh `Verify Login Attempt` mail for
each exact owned alias supplied an owner-controlled one-time code, entered once
through the reviewed native MFA form. Both sessions reached Doppler's
`/login/mfa/setup` route; a read-only page check found no visible error.
That navigation alone did not verify ownership.

Separate signed verification envelopes then allowed two GETs to each
account's exact owned workspace URL. The anonymous XHR control returned the
JSON login response; the authenticated GET in the same native session
returned HTTP 200 HTML containing the exact vault alias in Doppler's own-user
hydration field. Both verify routes returned HTTP 200, `state=verified`, and
`account_created=false`; each saved an integrity-bound identity capsule,
proof, and active native session. No code or password appears in the API
receipts. The consumed Bob code file was removed; the fresh source metadata
remains private. Charlie's code was not found in any of the inspected private
JSON receipts.

The Bob MFA stage first returned HTTP 409 before a claim or target action:
its local envelope omitted the password-stage evidence reference required by
the router. A new signed envelope included that reference; the single code
action then returned HTTP 200. The recovery API now returns both the saved
post-password state reference and the password-stage evidence reference in
its review handoffs. These are reference values, not credentials or finding
authority.

## Paired capture and report-or-no-finding outcome

A fresh one-day scan envelope binds exactly the two owned workspace URLs, the
two original signup recipes, two distinct personas, and the current H1 review
marker. The planned request selects `mode=bug_bounty` and
`h1_derived_artifact_capture` with `behavioral_phase_only`; it does not run
ordinary scan modules or account signup. The first scan session
`0980304c-4dba-4433-9cb8-6ada741d5e81` returned `status=error` and
`reason=h1_signup_account_truth_unverified`, with no capture receipt. After
the backend restart, `/v1/foundry/signup` listed zero in-memory jobs despite
both durable recovery proofs and active records. A Doppler-only account-source
bridge was added in `7c93882` and focused-tested with 20 passing tests; it
admits only the exact live native session when the original verified signup
receipt, current H1 review, recovery identity capsule and proof, recipe,
persona, researcher, audit record, and proof freshness agree. It does not
manufacture a signup job or account success.

The next session, `2c29216a-25fc-4fc3-a200-0059ee7de788`, passed the
account-source check but stopped before paired capture with `retained peer URL
changed before capture`, also without a receipt. The recovered peer window
was at `/login/mfa/setup`; the signed scan requires its exact owned
getting-started URL as the retained peer page. Both refusals preceded paired
native target traffic; the repeated current HackerOne API reads were
admission checks, not Doppler target requests.

The final route, committed as `6336c30`, reviewed a fresh active recovery
proof and current H1 scope, then accepted a separate signed zero-account
envelope to position **only Charlie's** verified native session at its exact
owned getting-started URL. It wrote a private one-use claim before one native
navigation action and required the same native session and exact final URL.
The route returned HTTP 200 `state=positioned`. It did not itself repeat the
own-user content proof. No workspace mutation or deletion was sent.

The next scan, `d616b568-1710-43b8-95f5-14de9960273d`, used the same
exact-URL paired-capture envelope and finished with
`status=completed_no_finding`, `result_status=captured_no_proposal`, and
completed receipt
`behavioral-0354f459470fc506786c5cd14f200e310e7580493e74ffd499ef854104e5e4f2`.
The private receipt has SHA-256
`2879e43574b08b3de59fad99e00e1d79dac76fef95b30145c880514f8cae2ab0`
and records two native HTTP observations for each principal. The native
artifact lineage was analyzed with zero candidates and no finding or
promotion authority. The canonical findings and evidence endpoints each
returned HTTP 200 with count zero; the HackerOne bounty-report endpoint
returned HTTP 200 with count zero and zero triage holds. No report was
submitted. This is a bounded paired no-finding observation, not evidence
that Doppler has no vulnerability or that the broader automatic research
pipeline completed on an external target.

Private `0600` recovery, envelope, review, and scan-start records are under
`/Users/jason/.sentinelforge/pilots/doppler-account-pilot-20261204/continuation-20261216`.
The selected acceptance summary there has SHA-256
`6deba9a9f9aa708bce2b2c494520f36fc2679eb348203c1658718fb3f05bb4e4`
and identifies the completed scan against full Sentinel commit
`6336c30a9a364cda2b729f71d5d189200b2654bd`.
The two owned workspace cleanup obligations remain open by the operator's
choice to keep them. No workspace was deleted and no bounty report was
submitted.

## 75a220b exact-build renewal

The later Share two-session implementation source was committed as
`75a220b9dc7c38c283a7041dfde1d8a9c399f0d7`. The Doppler backend was
restarted from that worktree on the same private pilot data root. The retained
native app reconnected to its authenticated bridge; read-only checks confirmed
that both independently verified sessions still had current owner proof and
were at their exact signed owned workspace URLs. A fresh authenticated
HackerOne API review still found the program open, with both URLs admitted,
the signed review marker unchanged, and no report hold.

One saved paired scan request was accepted. Session
`17bc4942-ca86-453a-ba8e-a77d4a28d314` completed
`completed_no_finding` / `captured_no_proposal`. Its completed receipt is
`behavioral-feb82efecb305882a85a49ea35876e57f2b8b178809c3958a4629173ce9af11f`,
file SHA-256
`31b7e409dbe356b7034e51c8bf26e5a57be36f6700e519c9b0544ed685ea9e24`.
It recorded two native HTTP observations per persona, zero candidates,
canonical findings, evidence items, bounty report items, and triage holds.
No report was submitted. This is a second bounded no-finding observation,
not a live Share replay or proof of a vulnerability.

The private `0700` evidence directory with `0600` files is
`/Users/jason/.sentinelforge/pilots/doppler-account-pilot-20261204/continuation-20261216/current-build-75a220b-20261216/`.
Its acceptance summary SHA-256 is
`8e84e54ace921fa851b8b704c5cb1b86a55578e199263d61d0a13d3a860ecadf`.
Tracked source remained clean during the run. No account was created and no
workspace was deleted. Both workspace cleanup obligations remain open by the
operator's earlier choice; the current backend and native app were left
running behind the operator's other windows.

## 60eaafd first-view-contract renewal

After the Share effect contract changed, the Doppler account backend was
restarted from exact implementation commit
`60eaafd045bee7f95c051ea176db108440e13fc5` with the same private account
pilot data root. The retained native app reconnected to its authenticated
bridge. Both recovered windows passed read-only owner-proof and exact signed
URL checks. A fresh authenticated HackerOne API review still found the
program open, both exact owned URLs admitted under the signed marker, and no
report hold.

One saved paired Scan request was accepted. Session
`9fafdb55-c4eb-4831-8dcf-e9ad462bf24b` finished `completed` with
behavioral `completed_no_finding` / `captured_no_proposal`. Its completed
receipt is
`behavioral-f7c2ca590383198eec31e1c18861a6a4a21c4d94f0926cf3d0574e5ebdc025ea`,
file SHA-256
`ff5de7bbaf9dd7c5ec4aec22d70d133fbb60bbd8b8812753c427f58463ecaa0d`.
It recorded two native HTTP observations per persona and zero candidates,
canonical findings, evidence items, bounty report items, or triage holds. No
report was submitted; no account was created or workspace deleted. Both
workspace cleanup obligations remain open by operator choice.

The private `0700` evidence directory with `0600` files is
`/Users/jason/.sentinelforge/pilots/doppler-account-pilot-20261204/continuation-20261216/current-build-60eaafd-20261216/`.
Its acceptance summary SHA-256 is
`eeabae8a252108a5a2dcb987df835067a3dfbfae0e27b48ff815a39654249570`.
Tracked source remained clean before and after the run. The isolated backend
was stopped after evidence capture; the native app remained behind the
operator's windows. This renews the no-finding capture on the named build,
but does not test the anonymous Share replay effect.
