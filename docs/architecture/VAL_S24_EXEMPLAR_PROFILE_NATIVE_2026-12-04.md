# VAL S24 exemplar-derived profile native evidence, 2026-12-04 UTC

This record covers an owned Paperframe visual-acceptance lab run in which
Sentinel observed a complete secure export-handle lifecycle, compiled a profile
for a fresh owned document, and ran the existing reviewed experiment. It is
local native evidence; it is not a HackerOne finding or submitted report.

## Build and test boundary

- Sentinel branch: `codex/authority-conservation`, based on
  `97775c5c5684860e49a1ca89e790e0dd21f97065`, with uncommitted changes.
  The base commit alone does not identify the exercised Python source. No
  content manifest was saved for this particular native run.
- Native Debug app: code-bearing `SentinelForge.debug.dylib` SHA-256
  `7fc83f2ff74f7d8f409934d449c4ff379516d5f07fb511c2ab4981551257289d`.
  The backend used this worktree, `SENTINELFORGE_BEHAVIOR_PRIMARY=1`, an
  isolated `SENTINEL_DATA_DIR`, and loopback port 8766.
- Owned VAL target image: `sha256:9e987463046ef21e5ca6bb056352ae7b850b801f9bd06e52ba37b68453a19a8e`.
  The route admits only `https://app.sentinel-lab.test:8443` and the two
  provisioned native accounts bound to the signed owned-lab envelope.
- Opt-in acceptance:
  `tests/acceptance/test_val_s24_exemplar_profile_native.py`,
  `2 passed in 36.65s` on the claim-enabled backend. The test source currently
  hashes to SHA-256
  `de8d191ad0753875c6b5fd4728c0d7d50b459804065982d5884235f89b9c7d7b`.
  These numbers identify that run, not the later dirty-worktree state.

## Observed native behavior

The secure-twin test prepared two retained, authenticated native account
windows. A same-persona request was refused with HTTP 409 before any new VAL
request-ledger event. The valid proposal captured the ordinary owner creation
and export-link issuance, member baseline read, then six ordered phase pages:
member direct read, owner revoke, member stale-handle read, member direct read,
owner retirement, and member post-retirement handle read. It checked the
secure statuses (200, 200, 403, 403, 200, 404), verified the exemplar document
was gone, and captured a different fresh owned document. The proposal carried
no execution, finding, or promotion authority.

The test created a separate signed review envelope bound to the fresh capture
and exact profile, then ran the existing eleven-request derived-artifact
experiment. Its verdict was `secure_revocation_honored`; owned-state cleanup
was verified; canonical promotion was ineligible with reason
`not_confirmed_stale_effect`. A second fresh proposal was explicitly discarded.
The discard path retired its exact captured document, observed an owner 404,
and invalidated the private capture. The VAL cleanup query reported `clean`.

The vulnerable-twin control supplied the same exemplar path under a target
that returned the old handle after revocation. Proposal returned HTTP 409
without a profile, reported verified exemplar cleanup and no possible orphan,
and the VAL cleanup query reported `clean`. This is a refusal to learn a
secure profile from a vulnerable example, not a vulnerability finding from
that particular run. A separate [manual-profile S24 native run](VAL_S24_DERIVED_ARTIFACT_NATIVE_2026-12-04.md)
contains the vulnerable finding and secure no-finding comparison.

## Production path and limits

The operator-private proposal route checks bearer authentication, loopback
operator access, exact owned origin, signed workflows, provisioned account
identities, live native session bindings, exact captured operations and
statuses, and ordered value lineage before compiling the profile. The response
is private and `Cache-Control: no-store`; it holds a fresh document and private
capture for review. The UI offers profile inspection, a separate approve-and-run
action, and explicit discard. The same capture reference cannot be discarded
while an experiment claims it. The operator's run action expires after the
route's 14-minute review deadline and cannot be repeated by the UI after an
attempt.

The native acceptance exercises the backend route and real native windows,
not the new VAL buttons in the macOS view. A later `xcodebuild` Debug build
passed after a **Use owned VAL** shortcut was added. Its code-bearing
`SentinelForge.debug.dylib` SHA-256 was
`75bd5bc4919277755f30065c18b77675d48c288dc7a50f047190b87bd19aba3f`.
In a separate native UI observation, the BOLA view displayed that shortcut;
clicking it set the target field to exactly
`https://app.sentinel-lab.test:8443` and displayed the owned-VAL exemplar
group with owner and member pickers. **Prepare from exemplar** was disabled
because this app session had no approved envelope. This observed the operator
path's visibility and URL selection, not a full UI-driven experiment. The
earlier `7fc83f2f…` app hash above remains the native acceptance artifact.

## Later macOS operator run

A later full UI run used a rebuilt Debug app with code-bearing
`SentinelForge.debug.dylib` SHA-256
`32b67b1cbde44e9f1ad8fffd914cbcbed39160e6b14132a389e0acf17cd734df`.
The backend was restarted from this dirty worktree after migration 008 was
applied. No source manifest was saved for that process, so this app hash alone
does not identify the backend code. The target image remained the one named
above. The owned VAL was reset to the secure S24 twin with run ID
`val-s24-ui-7dab2b647a7a`; two fresh seeded accounts were signed into retained
native windows and bound to an approved exact-origin envelope.

In the macOS BOLA view, **Use owned VAL** selected the exact origin and the
current envelope. The operator selected those two windows, clicked **Prepare
from exemplar**, opened the full private profile, and observed the member and
recipient binding locators plus the denial assertions. **Approve displayed
profile and run** returned `secure_revocation_honored` with no finding. The
independent VAL ledger recorded 44 target request events for this run, and
the lab cleanup query returned `terminal_state=clean`. This is a complete
secure-twin UI path observation; it is not a vulnerable-finding run.

An earlier UI attempt with a different app/backend session returned HTTP 409
at preflight with `orphan_possible=false`. After restarting both processes and
preparing a fresh account pair, the run above succeeded. The exact cause of
that first refusal was not established. The route now returns a bounded
identity-denial reason to the local operator when that class of preflight
fails; its focused route partition passed 13 tests.

On this restarted backend and app, the opt-in native acceptance partition was
run again after the required member/recipient binding change:
`tests/acceptance/test_val_s24_exemplar_profile_native.py` passed **2 tests in
36.57 seconds**. The secure exemplar still compiled and produced a reviewed
no-finding experiment with cleanup; the vulnerable exemplar was refused and
cleaned. This second result belongs to the later backend/app process, not the
earlier `7fc83f2f…` native acceptance build.

After this native run, a failure-path change added private-handoff invalidation
when compilation fails after a fresh capture was retained. The affected focused
unit partition passed 68 tests, including that path and the claim/discard race;
this native result does not cover the later change. If the process exits or the
review expires before run or discard, the fresh owned document may require the
lab's cleanup/reset flow.
The result does not establish external-target scope admission, report
acceptance, or payout.
