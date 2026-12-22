# Scan-bound H1 workflow on the owned VAL, 2026-12-20

Status: **lab-attested for the current checkout and isolated native build.**
The HackerOne program snapshot was synthetic and confined to the owned VAL
origin. This is not a live HackerOne acceptance or a submitted report.

## Exact run

- Source checkout: `codex/authority-conservation` at `f31aeaca8cf0d365570af9574ab5a059537e8a6e` plus the uncommitted source and test changes in this slice. No commit or push was made.
- Native app: isolated background bundle `com.sentinel.SentinelForge.VALH120261220`; executable SHA-256 `7fbab17798198c301e31babdbefe04921a7d3f0c3d9db1c671dbd7f09ba8486c`.
- Target: S24 on `https://app.sentinel-lab.test:8443`. The test used two owned native sessions, a synthetic H1 scope snapshot, an isolated loopback backend and data root, and click-triggered phase pages. The app did not take the foreground.
- Command, run once per case: `SENTINEL_RUN_NATIVE_VAL_H1_SCAN_BOUND=1 SENTINEL_VAL_H1_APP_PATH=/tmp/sentinel-ui-valh1-20261220/Build/Products/Debug/SentinelForge.app python -m pytest -q tests/acceptance/test_val_h1_scan_bound_native.py -k secure` (then `-k vulnerable`). Both exited 0: one passed and one deselected in each invocation. The secure case took 158.77 seconds and reported four warnings; the controlled positive case took 159.24 seconds and reported five warnings. The warnings were two unknown pytest asyncio options plus Python 3.14's `asyncio.iscoroutinefunction` deprecation from the native test's server thread.
- The isolated native app was rebuilt successfully before these runs with `xcodebuild -quiet -project ui/SentinelForge.xcodeproj -scheme SentinelForge -configuration Debug -destination 'platform=macOS,arch=arm64' -derivedDataPath /tmp/sentinel-ui-valh1-20261220 CODE_SIGNING_ALLOWED=NO 'EXCLUDED_SOURCE_FILE_NAMES=*.metal' PRODUCT_BUNDLE_IDENTIFIER=com.sentinel.SentinelForge.VALH120261220 build`. The affected VAL admin transition and S24 identity/guided/export tests passed 18/18. `ruff check` on the acceptance test and both repositories' tracked `git diff --check` passed. The source security gate passed after Bandit 1.9.4 was made available in an isolated `/tmp` environment; it reported 24 existing Bandit and 262 existing Ruff findings, with no new findings.

## Observed outcomes

| Case | VAL ledger | Scan-bound result |
| --- | --- | --- |
| Secure throughout | `val-h1-scan-bound-secure-f91b1aef3064`; archived ledger SHA-256 `629aa6d62944ca66a974daa68de32ad90566b98af06fdd9d1fa550108ec2c929` | Initial native scan retained one candidate; guided capture, reviewed profile, and one-shot experiment completed; revocation was honored; originating scan report count was zero; owned cleanup was clean. |
| Controlled secure-to-vulnerable transition | `val-h1-scan-bound-vulnerable-8e273344bdfe`; archived ledger SHA-256 `99fc94635c7ae78d1743119890905995c87d73cd926aaad72f0265cbe425f960` | Initial scan and secure exemplar completed while secure. After the exemplar object was retired, an admin-token transition was recorded at ledger sequence 52 without reset. Fresh guided capture, reviewed profile, and one-shot experiment then observed the stale artifact effect. The originating scan report count was one; owned cleanup was clean. |

The positive ledger records the member's revoked-handle GET returning 200 at
sequence 76, a separate member direct GET returning 403 at sequence 77, owner
retirement at sequence 79, the handle returning 404 at sequence 80, and the
owner's absent-resource GET returning 404 at sequence 81. The secure ledger
records the revoked-handle GET returning 403. Both tests asserted an empty
member export inbox and restored the VAL to its prior clean S25 secure seed.

## Boundary of this proof

The transition demonstrates that current scan-lead, native capture, profile,
effect, cleanup, and parent-report wiring can produce both outcomes with the
same owned sessions. The secure exemplar was collected before the lab switched
twins. A live target that is vulnerable from the outset cannot supply that
secure denial oracle to the current H1 exemplar compiler. The required
production path for that case is specified in
`H1_SCAN_BOUND_VULNERABLE_EXEMPLAR_WORK_ORDER_2026-12-20.md`; it was not
implemented or attested by that run. No real HackerOne target traffic, report
submission, or payout claim follows from these tests.

## Later vulnerable-from-start checkout runs

After the run above, the vulnerable-exemplar variant was implemented in the
uncommitted `codex/authority-conservation` worktree at base commit `f31aeac`.
Two separate opt-in runs of
`tests/acceptance/test_val_h1_scan_bound_native.py` used an owned VAL twin
fixed from reset for each case. Retained terminal logs report **one passed,
one deselected in 168.74 seconds** for vulnerable-from-start and **one passed,
one deselected in 158.66 seconds** for the secure control. The test requires a
cleanup-verified effect receipt and original-scan binding in both cases, one
linked finding and parent report for the vulnerable case, and zero reports for
the secure case. Relevant source and test modification times preceded both
runs. These logs retain pytest outcomes, but no pre-traffic source manifest or
native executable digest; they do not establish a frozen-build acceptance.

On the inspected checkout, 241 affected backend tests subsequently passed in
3.76 seconds. A full Python run using the project Python 3.12 analysis
environment and isolated `SENTINEL_DATA_DIR` first reported 6,296 passed, 22
skipped, and one failure because Bandit was absent from the test process's
`PATH`. The failed security-gate test passed when the existing Bandit 1.9.4
environment was added. A single corrected full-suite run then exited 0:
**6,297 passed, 22 skipped, two dependency deprecation warnings in 468.05
seconds**. Its terminal log is
`/private/tmp/sentinel-branch-full-r2.xCRuJ4`. The earlier local security
check also passed with 24 existing Bandit and 262 existing Ruff findings.

No real HackerOne positive effect, submitted report, or payout is established
by these owned-lab runs. Source and native build identity must be sealed for a
release acceptance claim.
