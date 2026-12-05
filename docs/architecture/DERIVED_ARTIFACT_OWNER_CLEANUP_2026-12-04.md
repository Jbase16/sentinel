# Owner-side cleanup proof for derived artifacts, 2026-12-04 UTC

The current `codex/authority-conservation` dirty worktree now binds cleanup to
two views of the same owned resource. The compiled plan reuses the reviewed
member direct-control `GET` URL, body, and safe headers in the owner's native
session. The owner must read the owned marker immediately before cleanup, and
the same owner URL must return HTTP 404 after the cleanup action. The member's
old export handle must also return HTTP 404. A cleanup acknowledgement and a
missing export handle alone no longer set `cleanup_verified=true`.

The new owner reads add no URL to the reviewed exact-URL set. They increase the
governed proof sequence from seven to nine requests and the native route's
shared cap, including four account identity reads, from eleven to thirteen.
The plan, reservation, redacted phase hashes, independent recorder, canonical
promotion check, HackerOne scope check, report attestation and reviewer steps,
and UI operation summary all carry the new phases. Phase evidence schema version 2 identifies the nine-request
sequence; historical version 1 receipts remain readable as historical records.
No automatic submission or new target origin is authorized by this change.

The eight affected production files under `core/` and `ui/` had sorted
path/content manifest SHA-256
`83d1288c96faf03bece66d2717aeb189b2619c06ac73b8a8d037bde35695761d`
for the final native report rerun. The manifest hashes each repository-relative path, a NUL byte,
the file's SHA-256, and a newline, then hashes the sorted concatenation. The
base commit alone does not identify this tested dirty build.

## Verification

- Focused benchmark, route, independent evidence, promotion, H1 integration,
  exemplar, and VAL-route tests: **115 passed in 2.14 seconds**. The new
  negative controls gave the member a 404 for the old handle while the owner
  either retained a readable document after cleanup or could never read the
  owner URL. Both remained inconclusive with cleanup attention.
- After the report attestation and reviewer-step text changed, the focused
  promotion/report partition passed **11 tests in 0.75 seconds**.
- Rebuilt unsigned Debug app: `xcodebuild` succeeded with
  `CODE_SIGNING_ALLOWED=NO`. Its code-bearing
  `SentinelForge.debug.dylib` SHA-256 was
  `66a94c753301b08035e1c676d02b09c8ef925ffeb7c25cd9e2c13e337fea96c1`.
- On the owned VAL target image
  `sha256:9e987463046ef21e5ca6bb056352ae7b850b801f9bd06e52ba37b68453a19a8e`,
  the opt-in native exemplar test passed **2 tests in 35.87 seconds** on the
  rebuilt app and isolated backend. The separate native S24 finding/report
  test passed **1 test in 19.07 seconds**, covering vulnerable and secure
  twins. An independent VAL admin cleanup query after each partition returned
  `terminal_state=clean` and zero outstanding objects. Both isolated backend
  and app processes were stopped afterward; the default backend was untouched.
- After the report change, the native S24 finding/report partition passed
  again: **1 test in 19.18 seconds**. A separate admin cleanup query returned
  `terminal_state=clean` and zero outstanding objects; the isolated backend
  and app were stopped.

The owner 404 proves absence from that owner API read under the verified native
account. On VAL, the independent admin cleanup query also checks owned target
state. External target behavior and bounty acceptance require their own
target-specific evidence.
