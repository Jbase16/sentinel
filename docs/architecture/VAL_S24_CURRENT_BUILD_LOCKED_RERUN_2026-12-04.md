# VAL S24 native rerun stopped at locked macOS session, 2026-12-04 UTC

Status: **attempted, not native-attested** for this build. The owned VAL
target was available, but the current macOS console was locked. Both opt-in
tests stopped during the first account login, before exemplar capture or the
derived-artifact experiment.

The isolated Sentinel backend used this dirty `codex/authority-conservation`
worktree (base `97775c5c5684860e49a1ca89e790e0dd21f97065`),
`SENTINEL_DATA_DIR=/tmp/sentinel-current-native-20261204-1337`, loopback port
8766, and `SENTINELFORGE_BEHAVIOR_PRIMARY=1`. It applied migrations 001–008.
The native app was the unsigned Debug build with code-bearing
`SentinelForge.debug.dylib` SHA-256
`8b1a92d01013a1b1d96d029805aefbb1291a54375547e393d7277527b4fd5cbc`.
The acceptance source SHA-256 was
`cde6347b4b14f7ee9bf03c211ac9018adeba4f7d44e710120b0d97d31f5bc1cf`.
No full Python-source manifest was recorded for the backend process.

`SENTINEL_RUN_NATIVE_VAL_S24_EXEMPLAR=1 ... pytest -q
tests/acceptance/test_val_s24_exemplar_profile_native.py` returned **2 failed
in 3.98 seconds**. The secure and vulnerable tests used run IDs
`val-s24-exemplar-1ac4c64e6ad1` and
`val-s24-exemplar-negative-74a4744cc15d`. In each, the owned VAL reset and
local persona/recipe setup completed, and the native bridge connected. The
first signup job failed at its email-fill step with `Native driver could not
focus the requested input after 3 bounded hardware gestures`. A direct
`CGSessionCopyCurrentDictionary()` check then reported
`CGSSessionScreenIsLocked = 1`. The failure is an interaction prerequisite;
the exemplar compiler, proof runner, and report path were not reached.

The app and isolated backend were stopped after this diagnosis. The VAL admin
cleanup query returned `terminal_state=clean` and zero outstanding owned
objects. No new finding or report resulted. Prior S24 native evidence remains
specific to its earlier identified builds; this attempted rerun does not
renew it for the current build.
