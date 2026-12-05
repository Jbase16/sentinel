# Doppler H1 account pilot, 2026-12-04 UTC

Status: **two machine-verified owned accounts; one completed native paired
capture with no finding**. This records three counted owned alias submissions,
two verified native sessions, one completed multi-principal observation, and
no bounty report candidate.

## Authority and preparation

- The authenticated HackerOne API showed the `doppler` program open and
  `https://dashboard.doppler.com/register` admitted within a bounty-eligible
  origin. The current combined review digest was
  `77fbc7a560b916f53ac1768107155a1c50544384c8d22b1f0c502552af207f35`.
  Program policy requires HackerOne email aliases and permits no more than
  three test accounts for this program. The live review reported no submission
  hold and no mandatory per-request identification header.
- Three distinct owner-controlled H1 plus aliases were created in an isolated
  local Foundry vault under
  `~/.sentinelforge/pilots/doppler-account-pilot-20261204`. Their passwords
  were generated and stored only there. No credentials are in this document.
- The reviewed recipes and signed signup envelopes were limited to the
  dashboard origin, the named vault personas, and the program's three-account
  maximum. The live native signup path refreshed H1 admission before target
  traffic.

## Observations

1. A bounded rendered, zero-account observation found the same-origin
   `/register` page, its Email button, and its name, email, and password
   fields. The first native recipe used an ambiguous text selector; it failed
   before submit. Foundry recorded `reserved` then `released`, so that
   attempt did not consume an account slot.
2. A second, newly reviewed recipe selected the exact Email button. The native
   runner completed all eight steps and dispatched one signup submit for the
   first alias. Foundry retained the window and recorded
   `submitted_unverified` for attempt
   `7e69d15c083542728554238b81f630ff`. The job ID is
   `348c90a88bc540d4b818e5b029e7f05c`.
3. The retained native page displayed the filled form and Doppler's generic
   visible error after submit. No Doppler message to the first alias was found
   in the connected forwarded inbox on the subsequent searches. Neither fact
   independently proves that the server created or rejected an account.
   Sentinel therefore did not verify or use the first account for a scan.
4. A fresh, admitted GET of the public registration page confirmed a nonempty
   reCAPTCHA key. Public signup JavaScript uses reCAPTCHA and posts to the
   same-origin `/register` route. The then-running native window blocked
   third-party challenge resources, making that a concrete integration gap
   and a plausible cause of the error. The target POST status and response
   body were not captured, so the cause is not proven.
5. An exact-page, signed resource profile admitted the registration page's
   reCAPTCHA scripts and API resources. A credential-free native readiness
   probe returned `script_available`, with the form and reCAPTCHA execution
   function present. It executed the reviewed Email-button prefix and did not
   click submit or reserve an account attempt. This proves script availability,
   not successful token execution or server-side signup acceptance.
6. The second alias used that reviewed recipe. The native runner completed its
   eight steps, submitted once, and recorded `submitted_unverified` for job
   `248aee5117a64f7192cf5ea24c2ee579` and attempt
   `b38ed004e2dc4f969f1a09d6fd8f9c15`. A bounded diagnostic first saw the
   registration page and then the `/confirm` page with a verification prompt;
   it made no identity claim.
7. The connected, owner-controlled forwarded inbox received Doppler's email
   confirmation message for the second alias. Its one-time code was entered
   in the retained native window. The page then navigated to
   `/workplace/create` and showed a signed-in workplace setup with a Sign out
   control. An admitted anonymous GET of the same path redirected to `/login`,
   supporting that the retained window is authenticated.
8. Through the retained native window, the owned account created a free
   Developer Plan workspace named `Sentinel Research Dec 4` and reached
   `/workplace/3848b519a95874b950a9/getting-started`. The account menu
   displayed the exact second vault alias. This is human-observed own-account
   identity on the target UI, with no alias copied into this document.
   Account settings required reauthentication. At that point the account menu
   was human-observed evidence only, and the signup job remained `unverified`.
9. After a backend restart, Sentinel recovered the pending second-alias job
   from a private `0600` receipt, rechecked the current H1 review and the same
   retained native window, and kept the target session. A diagnostic
   identity-shape probe found the own-user email at
   `/DOPPLER_CONFIG/hydrationContext/user/email` in signed-in HTML; that probe
   alone did not verify the account. The new verifier then passed the current
   H1 review and signed envelope: an anonymous XHR GET returned the JSON
   `/login` control, while an authenticated GET in the same native session
   returned HTTP 200 HTML with the exact second vault alias. Sentinel
   persisted an integrity-valid identity capsule, linked a success audit to
   the signup attempt, and rekeyed the native session to `VERIFIED`. The
   private result is `bob-account-verification-result.json`. This is one
   machine-verified owned account; it does not prove a second principal,
   vulnerability, report, or payout.
10. The third alias used a separately reviewed staged recipe. Its first local
    run failed before the submit click when the native driver lost its default
    window pointer; the submitted intent remained counted. Sentinel retained
    the exact pending window and original attempt, repaired the driver binding,
    and resumed that one submit rather than reserving a fourth attempt. The
    native recipe reached Doppler's email-code challenge, accepted the code
    from the owner-controlled forwarded inbox, and completed all 13 steps.
    The retained job is `381f73f843cc49dca45fa97febdf55b7` and remains
    `unverified`; email-code possession and recipe completion are not the
    independent own-user identity proof required by the account verifier.
11. Signed shape probes of the third alias's retained session returned HTML
    for `/workplace/create` and `/workplace/invites`, without an own-user email
    field. The saved target bundle showed no lower-impact own-user route before
    workspace setup. The second independent identity check therefore requires
    a separately authorized free owned workspace setup and a fresh exact-page
    check at the resulting `/workplace/{id}/getting-started` route.
12. Sentinel migrated the still-live third job's completed 13-step replay
    status into a private `0600` post-confirm receipt, validated against the
    original pending attempt before restarting the local backend, and resumed
    both the already-verified second account and the unverified third account
    against their exact retained native sessions. A fresh reviewed and signed
    zero-account workspace workflow selected Doppler's free Developer Plan and
    submitted one setup for the third alias. It reached
    `/workplace/10eb509e091ac6f9a163/getting-started`; Sentinel recorded a
    private one-shot cleanup obligation before the final submit. The setup
    response explicitly left the account unverified.
13. Sentinel reviewed that exact third-alias workspace URL for own-user
    identity, signed a separate verification envelope, and performed the same
    two-request differential used for the second account. The anonymous XHR
    GET returned the JSON `/login` control. The authenticated GET in the
    retained native session returned HTTP 200 HTML with the exact third vault
    alias at `/DOPPLER_CONFIG/hydrationContext/user/email`. Sentinel persisted
    the integrity-valid identity capsule, linked a verified-account success
    audit to the original counted signup attempt, and rekeyed the native
    window to `VERIFIED`. Both accounts have validated private `0600` restart
    receipts. This proves two owned authenticated principals, not a
    cross-account flaw or bounty finding.
14. The first two-account scan start (`a1e16c52-04db-4c12-a968-2686683d8b02`)
    was refused before paired native traffic with `witness URL outside admitted
    scope`. Investigation found a local late-binding closure bug when the H1
    admission predicate and scan scope predicate were both wrapped around the
    same function variable. The filters were composed without that recursion,
    a combined-scope regression test passed, and the backend restored the two
    exact verified native sessions from their private receipts.
15. The corrected scan (`b9197b44-8d09-49ad-a5cf-0599493fa88f`) used a
    separately signed envelope mapping the second and third personas to their
    distinct owned workspace URLs and recipes. The current H1 review digest
    matched, both URLs passed H1 and scan admission, and both native sessions
    matched the verified account records before navigation. The phase-only
    capture completed with receipt
    `behavioral-27c9b92e6e32fc1024bf809bd85e04490dcc56088e5d81e668208a835a879976`.
    It recorded two HTTP records for each principal, an analyzed native
    artifact lineage with zero candidates, zero shadow proposals, and
    `completed_no_finding`. The canonical findings and evidence endpoints
    each returned count zero; the bounty-report endpoint returned count zero.
    The capture does not establish that Doppler has no vulnerabilities.
16. A cleanup review bound both verified jobs, their open owned-workspace
    obligations, the completed no-finding capture, and current H1 admission.
    Bob's first settings navigation redirected to `/login/reauth` before a
    settings screenshot could be saved. A no-traffic native-window diagnostic
    identified that path and its login-method query keys without exposing
    query values. A separately signed read-only shape saved a private `0600`
    screenshot showing the password reauthentication form. The live form
    review checked its exact POST action, password field, and submit button.
17. A separately signed one-use action read Bob's existing password only from
    the local private vault, made an exclusive `0600` claim before entering
    it, and clicked the reviewed reauthentication submit once. The target
    returned to Bob's exact owned getting-started URL. That response was
    recorded as `submit_dispatched_identity_unverified`; the redirect alone
    was not treated as current own-user proof or cleanup authority.
18. The fresh settings page initially exposed no controls while rendering.
    A second read-only shape saved the rendered settings screen, and a
    scrolled private screenshot showed Bob's exact workspace name, Danger
    Zone, and a distinct `Delete Workplace` opener. No delete dialog was
    opened and no final confirmation or deletion was submitted.
19. The first current-identity recheck used a native mode reserved for pending
    signup windows. Swift rejected its sole replay command before a Doppler
    GET; the one-use envelope remains spent. The corrected nonpending,
    same-session mode used a fresh zero-account envelope and completed the
    anonymous XHR login control followed by the authenticated own-user read.
    The private result is `verified/current_own_user_identity`; it does not
    itself prove the separate reauthentication action completed. The Doppler
    signup audit still has three submitted attempts and two successes.
20. The saved lower settings screenshot showed an exact `Delete Workplace`
    opener. The first read-only selector looked for `Delete Workspace` and
    refused before a click. After the label was corrected, a second read-only
    check found that native exact-text selection resolved a child element,
    not the explicit button. A unique structural selector bound to the saved
    and live controls then passed with `type=button`. A fresh signed,
    zero-account, one-use action clicked only that opener and saved a private
    screenshot of Doppler's first confirmation dialog. The dialog named the
    exact owned workplace, warned that deletion is permanent, and offered
    `Cancel` and `Continue`. No deletion was submitted.
21. A separate read-only review bound the first dialog screenshot, its 64
    controls, Bob's verified account and current own-user identity recheck,
    the retained native session, and a unique full-root `Continue` button.
    A fresh signed, zero-account, one-use action clicked only `Continue` and
    saved the next screenshot and controls privately. The final form asks for
    the exact workplace name and a reason, has an unchecked optional `I also
    want to delete my account` checkbox, and initially disables its final
    `Delete Workplace` button. No field was filled, no final confirmation was
    submitted, and neither workplace cleanup obligation was closed.
22. After the host restart, a new background native build kept the operator's
    other application frontmost while opening fresh pending login windows for
    the two already verified accounts. The first Bob window admitted only the
    dashboard origin. A signed, one-use email-stage action filled the existing
    vault alias and clicked `/login` once. The page returned Doppler's generic
    error with the password field still hidden. The target POST status and
    response were not captured, so the cause is unknown. A read-only public
    `/login` page and its same-origin JavaScript bundle showed that the login
    form requests reCAPTCHA v3 with action `login`; their saved SHA-256 values
    are `97328bd9ed7007c850e8cf6e5456eb3b8cc9f07eda31173d6e82d71fe4fc727f`
    and `9308565d487182b5824e9e445c6eb88f645cc34ef25f042f65673de61e9689f3`.
    Missing challenge resources in the first window are a plausible cause, not
    a proven target response.
23. Recovery startup was then versioned to install the existing exact-page
    reCAPTCHA resource profile for `/login` before navigation and to require
    the native page's script and execute function before retaining a window.
    The old unprofiled pending sessions and one-use claims remain historical;
    they were not reused. Fresh signed, zero-account reviews opened new
    background windows for both existing vault accounts. Each window passed
    the native readiness check. The live login form gained one hidden,
    non-form reCAPTCHA textarea, which Sentinel bound to the saved and live
    control lists before permitting either email action.
24. Separate one-use email-stage actions in the profiled windows reached the
    password screen for both owned accounts. The saved page for each had one
    visible, enabled email field, one visible, enabled password field, one
    same-form submitter, the expected links, and the hidden challenge textarea.
    No password was filled or submitted, no recovered session was promoted,
    and neither owned-workspace cleanup obligation was closed at this point.
25. Separately signed, one-use password actions used the existing vault
    credentials in both background native windows. Each reached Doppler's
    `/login/mfa/email` page. The connected forwarded inbox received a fresh
    `Verify Login Attempt` message for each exact owned alias. Sentinel
    submitted each 14-character email code once through a bound, signed
    action; the code was not written to a receipt, returned by the API, or
    captured in a post-fill screenshot. Submission alone did not establish
    identity.
26. The second account's code action returned to `/login`; the settled
    native path remained `/login`. A separately signed, bounded anonymous
    control and authenticated own-workspace check failed to prove the owner.
    Its verify claim is spent and no recovered active session was issued.
    The target's reason for returning to login was not captured, so this is
    an unverified recovery attempt, not proof of a wrong code or account loss.
27. The third account's code action moved to `/login/mfa/setup`, determined
    by matching the saved URL SHA-256 against that exact same-origin route
    without exposing query or code values. A separate two-GET owner check
    then returned the anonymous login control and authenticated owned-workspace
    HTML containing the exact third vault alias. Sentinel saved a new identity
    proof/capsule and rekeyed that native window to the verified persona.
    This recovered an existing account; it did not create a fourth account,
    find a vulnerability, close cleanup, or submit a report.
28. The recovered third account passed a fresh cleanup review bound to its
    active native session, the paired no-finding capture, and current HackerOne
    admission. Its first owned-settings navigation redirected to the exact
    `/login/reauth` form. A separate signed, one-use action entered only that
    account's existing vault password and returned HTTP 200. A passive native
    window check then observed the exact owned settings path, without a query
    or fragment. The subsequent cleanup shape saved a private `0600` settings
    screenshot and 59 visible controls. Neither the reauthentication response
    nor the settings redirect was treated as a fresh identity proof by itself;
    the recovery's independent own-user proof remained bound to the native
    session.
29. A read-only opener review found the explicit `Delete Workplace` button
    for the exact owned workspace. The signed one-use background opener click
    returned a native command error after its durable claim, so the outcome was
    treated as uncertain. A subsequent read-only opener review still found the
    same settings controls and eligible button. macOS Accessibility scrolled
    only that background native window to the bottom without activating
    Sentinel. A new private settings screenshot showed the Danger Zone and
    `Delete Workplace` button within the visible viewport, and a fresh
    read-only opener review passed. No dialog, final confirmation, or deletion
    has been established from the failed click; the spent claim is not being
    reused.
30. A separate signed, one-use retry bound the spent opener claim, a new
    scrolled private screenshot, unchanged settings controls, the recovered
    owner proof, and current HackerOne admission. It opened and captured the
    first confirmation dialog. A read-only Continue review selected its
    unique button. A second signed, one-use action clicked Continue and
    captured the final-form screenshot, without submitting deletion.
31. The Continue action's immediate control catalog preceded the target's
    render update, while its later screenshot already showed the final form.
    A read-only reconciliation of the spent Continue claim then waited for
    two matching eligible catalogs, verified the unchanged owner window and
    exact form, and saved the settled shape without a second click. The live
    descriptor check exposed that the target omits the name input's raw
    `type` attribute even though the native control catalog reports its
    effective type as `text`; the contract now accepts only that HTML default
    or an explicit `text` value. The final-form review returned HTTP 200 for
    the exact owned workspace deletion path, with account deletion unchecked.
32. A separate signed, one-use fill entered the exact owned workspace name
    `Sentinel Research C Dec 4` and the fixed reason `Authorized security
    research test workspace cleanup.` The private `0600` screenshot and
    control readback confirm the account-delete checkbox remains unchecked
    and the final Delete button is enabled. No final confirmation was sent,
    and the workspace cleanup obligation remains open pending explicit
    approval for irreversible deletion. The native app remained behind the
    operator's frontmost application during these actions.
33. The operator reviewed the filled form and chose to keep this workspace
    for now. Sentinel did not invoke the final delete endpoint. The form
    preview remains private evidence; it is not a deletion receipt. Both
    owned-workspace cleanup obligations remain open.
34. After the host restart removed the earlier native windows, the isolated
    pilot backend and current native build were relaunched with background
    automation. A fresh HackerOne review admitted Bob's existing-account
    login. A signed zero-account envelope opened a new native `/login` window
    with the reviewed reCAPTCHA resource profile; readiness passed. Separate
    signed one-use email and vault-password stages reached `/login/mfa/email`.
    The current forwarded `Verify Login Attempt` message for Bob's exact
    alias supplied one 14-character code, entered once through the reviewed
    MFA form without recording the code in an API result or receipt.
35. Bob's MFA action settled at `/login/mfa/setup`; a read-only form status
    found no visible error signal. A separate zero-account verification
    envelope then allowed only two GETs to Bob's exact owned-workspace URL.
    The anonymous XHR control returned the JSON login response; the same
    native session returned HTTP 200 HTML with Bob's exact vault alias in the
    own-user hydration field. Sentinel persisted an identity capsule and
    private proof and session references outside the repository.
    The verify route returned `state=verified` and `account_created=false`.
    The earlier failed Bob recovery and its spent verification claim remain
    historical; the new start skipped absent old windows without falsely
    recording an exact native close for them.
36. After saving the new proof, the isolated native app and pilot backend
    were stopped. Port `8766` and the launched app process were absent, and
    ChatGPT remained frontmost. The new proof establishes Bob's ownership
    during that native session; its cookies are no longer a live input for
    later target actions. No workspace was deleted and no bounty report was
    submitted. Both owned-workspace cleanup obligations remain open.

The connected forwarded Gmail inbox received two Doppler Team messages to the
exact second vault H1 alias: `Confirm Email` at 21:59:45 UTC, before the native
email confirmation, and `Your Doppler workplace is ready to go!` at 22:10:33
UTC, after workspace creation. The latter message explicitly confirms the
`Sentinel Research Dec 4` workspace on the free Developer Plan. These messages
corroborate possession of that alias and workspace creation; on their own,
they did not replace Sentinel's subsequent same-session account identity
proof.
The third alias received its own `Confirm Email` message at 22:58:28 UTC;
its private message ID is recorded in `charlie-staged-completion.json` without
the one-time code. No workspace-ready email for that alias has been observed.

The private local archive `alice-attempt-status.json` contains only selected
job and audit fields, a hash of the native session ID, and the observed error
category. Its SHA-256 is
`a163d4e9dd14c9765bbab27c0e7cd64695c0c8e6f21416e45df6bfa8bacb4f8e`.
The first submitted attempt remains counted with unknown account existence.
The second and third attempts also remain counted. Both accounts are verified;
their owned workspaces require separate cleanup accounting. The first account
remains unverified. No report was submitted. Both
verified accounts have integrity-valid local capsules and linked success
audits; both target-owned workspace cleanup obligations remain open.
After the final-form capture, the host restarted. The later Bob recovery
produced a new private ownership proof; that native window was also closed at
the end of the pilot continuation. The receipts and screenshots remain, but
no retained Doppler window is live. Any later target action must re-establish
the owned account session and current HackerOne admission. The saved preview
and recovery proofs are evidence of their prior sessions, not current
execution authority.

## Next controlled step

Do not create a fourth Doppler account. Preserve the paired no-finding
capture, both owners' verified-account proofs, Bob's fresh recovery proof,
and the third account's filled deletion preview. Keep that owned workspace
unchanged under the operator's decision. The failed older Bob recovery
receipts remain historical; do not claim a native close for windows that no
longer exist. A later deletion requires renewed exact-session review and
separate specific approval; the fill receipt does not authorize final Delete.
The focused native checks and [current-source background VAL acceptance](VAL_CURRENT_SOURCE_BACKGROUND_NATIVE_ACCEPTANCE_2026-12-05.md)
passed after the earlier live window was released. Both owned-workspace
cleanup obligations remain open; no deletion or bounty report has been
submitted.
