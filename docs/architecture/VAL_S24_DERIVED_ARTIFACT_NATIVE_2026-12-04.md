# VAL S24 native derived-artifact evidence, 2026-12-04 UTC

This record identifies the local dirty-worktree build exercised against the
owned Paperframe visual-acceptance lab after the report-template and H1
admission changes. It is native VAL evidence, not an external target finding.

## Tested source snapshot

- Sentinel worktree: `codex/authority-conservation`, base commit
  `97775c5c5684860e49a1ca89e790e0dd21f97065`. The 56 changed or new
  regular production files under `core/` and `ui/` had sorted path/content
  manifest SHA-256
  `875344dadc4aa6b39ed44b87ffe5a1cc6ccc61cf9d926699b34fd2832d6cc3e0`.
  For each path, the manifest hashes `path + NUL + SHA-256(file) + newline`,
  sorted by repository-relative path. The S24 acceptance file SHA-256 was
  `45cbb60e8e455fd0af5dd658c7df09e3ed22c7541af5845aea50e227649a68c8`.
  The base commit alone does not contain the tested code.
- Native app: unsigned macOS Debug `SentinelForge.app`, rebuilt with
  `xcodebuild` and `CODE_SIGNING_ALLOWED=NO`; executable SHA-256
  `7fbab17798198c301e31babdbefe04921a7d3f0c3d9db1c671dbd7f09ba8486c`.
  That executable is the launcher stub. The code-bearing
  `SentinelForge.debug.dylib` SHA-256 was
  `7f58f18f625f20a7411f6c7dccaf0654c6578076882f0d91809606720f9ec387`.
  The Python backend ran from the same worktree with
  `SENTINEL_DATA_DIR=/tmp/sentinelforge-val-active-state` on port 8766.
- Owned VAL: base commit `d2596012c40b0f308e136e49f56d89edba63c93a`.
  The 11 changed or new files under `target/`, `schemas/`, and the S24 exit
  test had the same manifest algorithm SHA-256
  `87f84d6e9a3b4546b3cee1aca1728b4acca06b80d1516b2ef33d90d9a28b905f`.
  The target container image was
  `sha256:600927e9228314f0fe362e586e28b71f420165f5edf1e9f258cb68f4cfb2b9d6`.

## Observed result

The opt-in S24 native acceptance passed: `1 passed in 18.42s`. On both the
vulnerable and secure twins, the owner and member signed into separate retained
native windows. Before the valid experiment, five deliberately altered requests
were refused with HTTP 409 and no added VAL request-ledger events: wrong artifact
candidate, swapped actors, expired signed review authority, off-origin profile
URL, and changed operation. The valid run then used the eleven-request proof
budget, including identity reads before and after seven proof actions.

The vulnerable twin returned the owned marker through its old export handle
after revocation while its direct read was denied. Its independent private
witness matched the completed receipt, cleanup was observed, and one canonical
finding was promoted. The secure twin denied the old handle and had no
promoted finding. The lab reported clean owned state after both twins.

The vulnerable canonical session was
`b64d404a-eb68-4341-8072-d056edd064d0`; its finding was
`find-2c433529e17852533eac5ac64065ce3da318a1da8318b1a411f4c636099abf40`.
The authenticated bounty-report route returned HTTP 200 and one
`evidence_attestation` draft with candidate digest
`submission_candidate:ad7513c60123f9dd55651a7adeadb11c129bf55c003a9e7c65d4e6c3312853a2`.
Its [redacted sample](VAL_S24_CANONICAL_REPORT_SAMPLE_2026-12-04.md) includes
reviewed, sanitized route templates for baseline, direct control, revocation,
stale read, and cleanup. The native test and saved sample exclude the private
marker, both emails, actual document and member IDs, and the raw export handle.
The report describes a fresh owned-object validation and remains nonreplayable.

The current backend and app also passed the opt-in Foundry native signup
acceptance: `1 passed in 20.09s`. It created and verified two fresh owned VAL
accounts through retained windows and removed their temporary state afterward.
The target-only S24 exit gate passed earlier on the same VAL target image:
`5 passed in 0.96s`.

## Evidence boundary

This run verifies the current Python source, rebuilt Swift executable, real
native browser sessions, owned HTTPS target, refusals before target traffic,
cleanup, canonical promotion, and report rendering. The source manifest is a
local snapshot identifier, not an immutable commit. Raw native capture JSONL
was written to the local capture directory; the report and redacted receipt
omit its private bodies, but this run did not prove disk-file expiry. This
record makes no
claim of an external HackerOne vulnerability, submission, acceptance, or payout.

## Rerun after capture cleanup and replay refusal

The later dirty-worktree snapshot contained 58 changed or new regular
production files under `core/` and `ui/`, with the same sorted path/content
manifest algorithm and SHA-256
`07fc17cb79bd389ff6c5a1d553be06d3ed2b5611b6ae55da2d1376200545f7be`.
The S24 native acceptance file SHA-256 was
`be3d1ecef2cfa4891466d171715da83c6131cf4dcafa3a53f31cf649e137d000`.
The unsigned Debug app at
`/tmp/sentinelforge-krisp-challenge-derived/Build/Products/Debug/SentinelForge.app`
had code-bearing `SentinelForge.debug.dylib` SHA-256
`37b388e5e31b688f98c9fcd8fbf032e4d60a1f158d088dcc9dd15486b891c868`.
The backend used `SENTINEL_DATA_DIR=/tmp/sentinelforge-val-s24-postcleanup-state`,
`SENTINELFORGE_BEHAVIOR_PRIMARY=1`, and port 8766. The owned VAL target image
remained `sha256:600927e9228314f0fe362e586e28b71f420165f5edf1e9f258cb68f4cfb2b9d6`.

The final S24 native acceptance passed: `1 passed in 18.58s`. Both twins
refused a repeated report-producing request with HTTP 409 and no additional
VAL request-ledger event after the valid experiment, in addition to the five
earlier pretraffic refusal controls. The vulnerable twin again reached one
canonical finding and a redacted report; the secure twin did not promote.
The final vulnerable assessment session was
`552a0c7e-242a-4587-a375-01c12723e0f1`, with finding
`find-9ab969e6c86bc22ee1956faf1262fffd59adc1de023a958190e513c7813fa614`
and [report sample](VAL_S24_CANONICAL_REPORT_SAMPLE_2026-12-04_POSTCLEANUP.md)
SHA-256 `999afb8c94f1f4f32953a667ec47f6c9e4f195cd59d13e275934c5b5fb3275d4`.
The separate native Foundry signup acceptance on the same app and backend also
passed: `1 passed in 19.81s`.

Automated paired-capture files were absent after the run. The S24 helper also
now removes the manual navigation captures it deliberately creates; six files
left by its earlier attempts in this isolated test directory were individually
validated and removed, leaving the capture directory empty. The first rerun
attempt had stopped before capture with HTTP 409 because its backend lacked
`SENTINELFORGE_BEHAVIOR_PRIMARY=1`; the corrected launch produced the passing
result above. This is owned VAL evidence, not an external finding.
