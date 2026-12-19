# Doppler Share URL-scan live acceptance, 2026-12-19

Status: **live-observed bounded no-finding on committed Sentinel source
`54bb7e964e2e1058a28b1f99e5d87b186d9157b0`**. One synthetic, one-view
Share was created through a real `/v1/scans/start` attempt. A paired first-read
experiment returned one owned canary and one target denial. The scan completed
with zero canonical findings and zero bounty-report items. This is not a
demonstrated bypass, accepted report, or payout.

## Admission and execution

The opt-in acceptance test
`tests/acceptance/test_h1_doppler_share_scan_live.py` passed **1 test in
18.31s** on the committed source. It entered Sentinel's mounted ASGI scan API
in process and used Sentinel's real bounded HTTP client for the external
Share requests; it bypassed only the local API-token dependency. The test
first fetched the current authenticated HackerOne review and required the
review digest
`h1_active_review_sha256:a8d1c6b094e1c256d522bac8500c3cbeed43a40a59edb968ef96a148d7bb8cd4`,
an open program, the exact bounty-eligible `https://share.doppler.com` URL
asset with instructions, and no report hold. The unchanged reviewed asset
instruction makes shared-secret access or bypass of secret-access controls
the relevant Share category. The reviewed conduct prohibits DoS, brute force,
spam, and service degradation. [The preceding paired trial](H1_DOPPLER_SHARE_PAIRED_LIVE_2026-12-19.md)
records the conduct review under the same digest.

A fresh signed Foundry envelope admitted only the exact Share origin and the
scan creation and paired-read workflows. The registered server-created scan
session supplied the one-use receipt identities and the scan's scope
predicate. The creation and effect paths rechecked the H1 review and scope
before their target actions. The test requested one view and one day for the
owned synthetic Share. Its six application requests were the homepage and
creation POST, then two receive-page GETs and two paired receive POSTs. It did
not create an account, retry the spent attempt, or submit a report. There was
no native UI acceptance in this run.

## Result and retained evidence

Scan `d8e26909-b4ea-4f5c-9f08-3aa12d7dd810` finished `completed`; its
behavioral phase finished `completed_no_finding` with
`paired_read_denied_observed`, `effect_state=completed`, and
`requests_sent=6`. The creation receipt
`behavioral-693c74f099d0d1ccb0fe69dbd8dc7b555413bc81fdd18743a136387de3933ceb`
completed with two application requests. The effect receipt
`behavioral-b1e9ed4b72cd0907103ffa525a4587d661547032d0b06fa1ddc75c8658757ff4`
completed. The scan results and bounty-report endpoint returned zero
findings and report items.

The read-only `verify_scan_race` check reloaded the two scan-bound receipts,
private capture, and four retained effect responses. It independently
rederived a strict denial on POST A and the exact owned canary on POST B,
matching the scan classification. It checked retained content and receipt
bindings; the saved responses do not independently prove wire-session
binding, exact request order, or simultaneous target-server processing.
The observed denial does not establish the server's internal reason for
refusing the second read.

The redacted `0600` acceptance summary is under the `0700` pilot root
`/Users/jason/.sentinelforge/pilots/h1-doppler-share-url-scan-20261219.W3uYmy/acceptance-evidence/`.
Its SHA-256 is
`1607e92f41c0439543709185067b3d6667439ebec7c923a0d1a72d57b2682741`.
The private Share link, payload, CSRF values, and raw responses are absent
from this record. Nested private artifact permissions were tightened after
the run; this record does not claim that all files were created with their
final permissions.

## Cleanup and authority boundary

`owned_state_possible=true` and `cleanup_verified=false`: requesting a
one-day Share is not independent proof of target expiry or removal. The owned
state obligation remains open. The result has `finding_authority=false` and
`promotion_authority=false`; no canonical finding was promoted and no
HackerOne report was submitted. This receipt and synthetic Share are spent.
Any further live attempt needs a fresh one-use identity and a new current
scope-and-conduct review.

## Current-build renewal after storage and native Scan wiring

A separate fresh one-use attempt on committed Sentinel
`eecc318e4c30d9ef8ee1b703a1f31756db66147e` returned **1 passed in
16.51s** from the same opt-in URL-scan test. It re-fetched the authenticated
HackerOne scope and conduct before target traffic; the reviewed digest above
remained unchanged. Scan `039e154c-c3bd-4489-abf7-ba473a0f371f` finished
`completed`, its phase finished `completed_no_finding`, and the effect
completed as `paired_read_denied_observed`. The six-request receipt, scan
results, and offline verifier agreed. There were zero canonical findings and
zero bounty-report items. This was a fresh synthetic Share, not a replay of
the first receipt; the test still used the mounted ASGI path rather than the
native UI.

The renewal's redacted summary is in the separate `0700` pilot root
`/Users/jason/.sentinelforge/pilots/h1-doppler-share-url-scan-final-20261219.OiCUSd/acceptance-evidence/`,
with SHA-256
`1fb22c7cdd2a8615577159a55a030f34bf794f5d34f79a54b06d24b35ed9076c`.
A metadata-only walk after the test found 27 files and 13 nested directories
with zero group or other permission bits. The result retains
`owned_state_possible=true`, `cleanup_verified=false`,
`finding_authority=false`, and `promotion_authority=false`. Both one-day
owned Shares in this record still lack independent target-expiry or removal
proof.
