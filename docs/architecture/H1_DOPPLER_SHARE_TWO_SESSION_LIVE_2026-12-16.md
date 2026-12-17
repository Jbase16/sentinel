# Doppler Share two-session live result, 2026-12-16 Pacific

Status: **live-observed replay denial; no bounty finding or report**. This
record covers the accountless, owned-canary Doppler Share trial on Sentinel
source `e92902c`. It does not establish target cleanup or the server's internal
reason for denying the second read.

## Authority and execution

An authenticated HackerOne API review at `2026-12-17T07:00:04Z` found the
Doppler program open and the exact `share.doppler.com` URL asset in scope and
bounty eligible. Its active-review digest matched the prior completed Share
receipt; `report_hold=false` and zero reviewed report prohibitions. The
reviewed asset instruction limits eligible findings to shared-secret access
or bypass of secret-access controls. An independent policy review found no
concrete conflict with one owned synthetic share and the bounded sequence.
The route refreshed HackerOne admission before each target dispatch.

The dedicated loopback backend served source `e92902c` with the existing
Share data root. Separate approved, exact-origin envelopes authorized the
homepage preflight, v3 creation, and two-session effect workflows. The trial
sent **seven** Doppler Share application requests with verified TLS, bounded
responses, one-second pacing, no redirects, and no retries:

1. One homepage GET confirmed the reviewed form without creating a share.
2. One homepage GET and one POST created a fresh synthetic encrypted share
   requesting one view and one day. No real user secret was used.
3. The effect route sent `GET A, GET B, POST A, POST B` against that privately
   retained link. Before POST A, it required distinct receive-page CSRF values
   and distinct nonempty outgoing Cookie headers for the two planned POSTs.
   It checked each built request's Cookie header before dispatch.

All three one-shot receipts completed with request counts `1 + 2 + 4`. The
first POST returned HTTP 200, decrypted to the locally generated canary, and
reported the requested single view exhausted. The second POST returned HTTP
400 with the exact observed expired-link denial page. The route classified
the result as `replay_denied_observed`, with
`replay_owned_canary_verified=false`. A denial does not prove which internal
condition rejected the second request. The trial produced no demonstrated
access-control bypass, canonical finding, bounty report, or submission.
`finding_authority=false`, `promotion_authority=false`, and
`cleanup_verified=false` remain in force.

## Verification and evidence custody

The standalone read-only verifier reloaded the completed creation and effect
receipts, the private capture, and four bounded response diagnostics. It
recomputed the first owned-canary/exhaustion result and the denial
classification. Its redacted private summary has SHA-256
`ff5b55c7c7a98b5277906cc8f7f67b7a0511f53f34e32dbec2a089958c33f61e`.
An independent read-only review agreed with the receipt states and response
classification. All ten relevant private evidence files were mode `0600`.
The response diagnostics expire after 24 hours. They do not retain the Cookie
headers or independently prove request order; those conditions were enforced
by the completed route's source path.

Owned VAL acceptance on the same `e92902c` source passed one ordinary
entered-URL S05/S06 Scan case, all seven native cases, and the separate S26
secure/vulnerable HTTPS twin. VAL health and cleanup passed, with zero
outstanding lab state. These are controlled-lab results on the same source,
not the live Doppler outcome. The private native and S26 acceptance summaries
have SHA-256 values
`a18df2df606b460833156e00f2b8fdae20072946c1279100a1ef51e0a27896fd`
and `2eb555f05c9d590b9c8dc62e67f512edd6317475ba31e1ea80c1980c1fe57f7b`,
respectively.

The backend's default `httpx` INFO logging wrote two owned private link paths
to its system log. No decryption fragment appeared in those log entries.
The active log was changed to mode `0600` and its eight link occurrences were
redacted; mode-`0600` original and immediately-post-redaction snapshots are
retained in the private evidence directory. The private original and redacted
snapshot have SHA-256 values
`2f79339f79d8a6dbddae1d0dbf5d786c8ef746c4b8dfcc0e38d4ea7a230147b6`
and `2aba75e1fb75b5cbb24cc8a823c0ac08dc764576d0f18d590ec8184da639bcd2`,
respectively. The dedicated backend was stopped after evidence capture.

A follow-on logging fix at `1ec3e6d` suppresses third-party `httpx` and `httpcore` records
at their logger origins while retaining Sentinel's own receipts and app logs.
It secures the active system log, existing configured rotations, future rolled
logs, and directory. Eighteen related logging/configuration tests and the
repository security gate passed. A backend restarted on the same Share root
returned HTTP 200 health and v3 profile with the log directory at `0700`,
active log at `0600`, and zero unredacted Share-link occurrences. That smoke
sent no Share application request. The `e92902c` owned VAL acceptance and
live denial remain source-specific; the logging-only follow-on has focused
tests and backend smoke, not a renewed VAL run.
