# Owned VAL S24 current-build native renewal, 2026-12-04 UTC

Status: **lab-attested native bridge and backend path** on the current dirty
`codex/authority-conservation` worktree. This renews the S24 acceptance that
previously stopped at a locked macOS console. It is not a native walkthrough
of the H1 guided sheet, external HackerOne proof, report submission, or
accepted bounty.

## Exact build and environment

- Base HEAD: `97775c5c5684860e49a1ca89e790e0dd21f97065`; the worktree was
  dirty, so this SHA alone does not identify the code run.
- A deterministic SHA-256 over 529 sorted relative paths and file contents
  (all `core/**/*.py`, migrations SQL, `ui/Sources/**/*.swift`, S24 acceptance
  Python files, and the Xcode project file) was
  `5245bba1b2bc14932bcd76f1150b6876d21a147a9614932dbfc5bbd4ffbaef3a`.
  Each path was length-prefixed with four bytes and each content block with
  eight bytes before hashing. No source bytes were copied into this record.
- The new unsigned Debug app's code-bearing
  `SentinelForge.debug.dylib` SHA-256 was
  `c9de19f0533d666f70e7e2134af93abe45a4c3ab3d3563169fda9124aa4c3c55`.
  `xcodebuild build-for-testing` exited 0 with existing warnings.
- The isolated backend ran this worktree on loopback port 8766 with
  `SENTINELFORGE_BEHAVIOR_PRIMARY=1` and private
  `SENTINEL_DATA_DIR=/tmp/sentinel-goal-val-s24-1952`; it applied migrations
  001–009. The app used that same data directory and port with
  `SENTINEL_EXTERNAL_BACKEND=1`. The standing backend on 8765 was untouched.
- Owned VAL target image:
  `sha256:bd27e370a6e4d373f601a4630615b51105db16f26584b25fe5db4bb48cef497d`.
  `make lab-health` passed loopback, publication, egress, and service checks
  before and after the run. The initial and final independent admin cleanup
  reads both returned `terminal_state=clean`, with no outstanding objects.

## Observed tests

With the isolated backend and native app running,
`SENTINEL_RUN_NATIVE_VAL_S24_EXEMPLAR=1` on
`tests/acceptance/test_val_s24_exemplar_profile_native.py` returned
**2 passed in 36.02 seconds**. The secure twin compiled a fresh profile from
native owner/member observations, separately reviewed it, ran the bounded
experiment, returned `secure_revocation_honored`, and cleaned owned state.
The vulnerable exemplar was refused before profile release and cleaned.
The acceptance source SHA-256 was
`cde6347b4b14f7ee9bf03c211ac9018adeba4f7d44e710120b0d97d31f5bc1cf`.

`SENTINEL_RUN_NATIVE_VAL_S24=1` on
`tests/acceptance/test_val_s24_derived_artifact_native.py` then returned
**1 passed in 18.85 seconds**. It ran both twins using native retained account
windows and the owned HTTPS target. The vulnerable result was
`vulnerable_stale_artifact_effect`, with one canonical finding and a redacted
report draft; the secure result was `secure_revocation_honored`, with no
promotion. Both verified cleanup, refused a repeated spent experiment before
more target traffic, and left the lab independently clean. The acceptance
source SHA-256 was
`31bc3d673eb209a1bec6f1354c9b075448229383f5aab801abd953482eec16a7`.

| Twin and run ID | Request events in independent VAL ledger | Ledger SHA-256 |
| --- | ---: | --- |
| Secure exemplar `val-s24-exemplar-2104064930dd` | 75 | `29f55aa97a26ee8521a7974ff87a1f63054b574940ca5aebd536931e4422451b` |
| Vulnerable exemplar refusal `val-s24-exemplar-negative-c9ea10f3a642` | 23 | `5fc1161f19c1030fc92dc8a961de81421b1d3a3da4ae67fa67de673f3396ece8` |
| Vulnerable experiment `val-s24-native-vulnerable-87612c7dc33a` | 35 | `c10992a2ab574986fe8858f7d07c891d241fbe4727b19c68de1428dd383f0967` |
| Secure experiment `val-s24-native-secure-95c2ed86fc6e` | 35 | `2d5572729ece49fad72827299e9f866d88025333044b87d044847fec6a7954c9` |

These ledger files are private VAL artifacts under `var/ledger`. Event counts
include login, capture, and cleanup requests; they are not the experiment's
proof budget alone. No secret, synthetic marker, handle, or email was copied
into this record. The tests prove the mounted VAL S24 routes and native bridge,
not the H1-specific URL-lead sheet or a live program's account/scope fit.
