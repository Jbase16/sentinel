# Owned VAL current-source native acceptance, 2026-12-05 UTC

Status: **lab-attested** for the seven native acceptance tests below on the
owned, loopback-only visual acceptance lab (VAL). The first source-locked run
and the later final-lock rerun are identified separately. Neither establishes
an external HackerOne observation, an accepted report, or payout.

## Exact run identity

- Sentinel worktree: `codex/authority-conservation`, base HEAD
  `97775c5c5684860e49a1ca89e790e0dd21f97065`, with uncommitted changes.
  The base SHA alone does not identify the executed tree. The private source
  manifest recorded 1,062 selected `core/`, `tests/`, `ui/`, and applicable
  architecture/work-order files, excluding generated caches. Its aggregate
  SHA-256 was
  `1f2efc1f90a97077d55baaa363c041ca346ab00907bdca642406245ad5b23529`.
  Every manifest entry was rehashed after the run; **zero changed**. This
  evidence document was added after that source-locked run.
- Native Debug app: unique bundle ID
  `com.sentinel.SentinelForge.VAL20261205Recovery`; code-bearing
  `SentinelForge.debug.dylib` SHA-256
  `4703b8b566772b3b6d5fa432ad3bf54d7d9c5d4e350d1b814b58366aa7b41abb`.
  `xcodebuild build-for-testing` exited 0 with `** TEST BUILD SUCCEEDED **`.
  The build log contains 21 warning lines (18 distinct lines); no build error.
- Isolated backend: this worktree on `127.0.0.1:8768`, with
  `SENTINELFORGE_BEHAVIOR_PRIMARY=1` and
  `SENTINEL_DATA_DIR=/private/tmp/sentinel-val-recovery-data-20261205`.
  It was restarted after the final Python source freeze and its native bridge
  reconnected. The native app ran with `SENTINEL_EXTERNAL_BACKEND=1` and
  `SENTINEL_BACKGROUND_AUTOMATION=1`. The only target was
  `https://app.sentinel-lab.test:8443`.
- The VAL target container image ID was
  `sha256:bd27e370a6e4d373f601a4630615b51105db16f26584b25fe5db4bb48cef497d`.
  Its separate lab checkout also had uncommitted changes; its base HEAD
  `d2596012c40b0f308e136e49f56d89edba63c93a` is not a whole-lab source
  lock.

## Native result and operator-window check

Before the full run, a one-account owned VAL signup smoke completed all nine
reviewed form steps. It raised the lab-owned user count from three to four,
then reset it to three and left the lab cleanup state clean. Safari stayed
frontmost throughout sampled launch and form actions.

The full partition ran with `SENTINEL_VAL_NATIVE_API_URL=http://127.0.0.1:8768`,
`SENTINEL_DATA_DIR` as above, `PYTHONPATH=.`, and each opt-in flag set to `1`:
`SENTINEL_RUN_NATIVE_VAL_ZERO_ACCOUNT`, `SENTINEL_RUN_NATIVE_VAL_SIGNUP`,
`SENTINEL_RUN_NATIVE_VAL_S03_CODE`, `SENTINEL_RUN_NATIVE_VAL_S24_EXEMPLAR`,
`SENTINEL_RUN_NATIVE_VAL_S24`, and `SENTINEL_RUN_NATIVE_VAL_S25_FULL`.

```sh
/Users/jason/Developer/sentinelforge/venv/bin/python -m pytest -q \
  tests/acceptance/test_val_zero_account_scan_native.py \
  tests/acceptance/test_val_foundry_signup_native.py \
  tests/acceptance/test_val_s03_foundry_email_code_native.py \
  tests/acceptance/test_val_s24_exemplar_profile_native.py \
  tests/acceptance/test_val_s24_derived_artifact_native.py \
  tests/acceptance/test_val_s25_one_time_experiment_native.py
```

Result: **exit 0, seven passed in 76.14 seconds**; zero failed, skipped,
deselected, or pytest warnings. The tests cover first-account acquisition,
two-account Foundry signup, S03 email-code branches, S24 exemplar and derived
artifact controls, and the S25 one-time experiment. The first three tests,
including the previously intermittent S03 case, and all four S24/S25 tests
passed in this same run. Continuous frontmost sampling observed Safari and
then ChatGPT as the operator switched apps; SentinelForge never became
frontmost. The wrapper duration was 76.83 seconds.

Afterward, `make lab-health` exited 0: the target, control, and mail services
were healthy; publication was loopback only; target and control egress guards
passed. The independent VAL cleanup endpoint returned
`terminal_state=clean` and `outstanding=[]`. The final S25 secure scenario
retained its seeded three users, three sessions, and five documents; these
were the scenario baseline, not outstanding owned cleanup. The alternate
native app PID 27697 and isolated backend PID 30633 were terminated; the
operator's other applications were left running.

Private logs, the full source manifest, run metadata, and file checksums are
stored with mode 0600 under
`/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/val-current-source-2026-12-05/`.
The index is `evidence-index.json`; the pytest output is
`sentinel-val-recovery-all-seven-current.log`. Earlier same-day attempts
failed at an S03 form submission and then at S24/S25 native logins. Their
results remain failures for those attempts; this record describes the later
source-locked passing run.

The opt-in background path uses DOM click and exact-value fill events. Those
events do not carry a trusted hardware gesture or browser user activation, so
sites requiring such a gesture may reject them. No external target traffic,
finding authority, submission authority, or payout claim is added by this
local acceptance result.

## Final source-lock rerun after recovery review

After the independent recovery review, the Python recovery router, its unit
test, and the master checklist changed. No `ui/` file changed from the app
build above. A new pre-run manifest recorded **1,063 selected files** with
aggregate SHA-256
`12036900d9a8b9d383a3d432c3a88d3a439a77ca128e0fa0e4ee278ad6716393`.
Every entry still matched its hash after the rerun. The same alternate app
binary retained code-bearing dylib SHA-256
`4703b8b566772b3b6d5fa432ad3bf54d7d9c5d4e350d1b814b58366aa7b41abb`;
the isolated backend was restarted from the new Python source before the app
reconnected. This paragraph was added after the final source-locked run.

The same six-file, seven-test command and opt-in environment above exited
**0: seven passed in 72.38 seconds**, with zero failures, skips, deselections,
or pytest warnings. The wrapper ran for 72.885 seconds. Continuous frontmost
sampling recorded Safari for the entire launch and test run; SentinelForge
never became frontmost. The post-run `make lab-health` check exited 0 with the
same loopback, egress, and service-health guards. The independent cleanup read
returned `terminal_state=clean` and `outstanding=[]`. The S25 secure scenario
again retained only its seeded three users, three sessions, and five
documents. Alternate app PID 38144 and isolated backend PID 38022 were
terminated, leaving Safari frontmost.

The final-lock manifest, pytest output, run metadata, backend/app logs, build
log, and cleanup audit are preserved with file hashes under the private
directory
`/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/val-current-source-final-lock-2026-12-05/`.
The index is `evidence-index.json`; the pytest output is
`sentinel-val-final-lock-seven.log`. This is an owned-lab result for the final
recovery source, with no external target or submission claim.

## Post-pilot current-source background rerun

After the Doppler pilot window was released, the current Swift source was
rebuilt under the unique bundle ID
`com.sentinel.SentinelForge.VAL20261205PostPilot`. `xcodebuild
build-for-testing` exited 0 with `** TEST BUILD SUCCEEDED **`; its log has 22
warning lines (19 distinct). The code-bearing Debug dylib SHA-256 is
`e38bd5fdfc9f997df20a1b28044fddad68bfe7f95f91b1060f45ab64cfb7cd41`.
The alternate app used `SENTINEL_BACKGROUND_AUTOMATION=1`, an isolated backend
on `127.0.0.1:8768`, and an isolated data root under `/private/tmp`. The
initial background launch left Bambu Studio frontmost.

The first exact-source seven-test run used a 1,063-file manifest with SHA-256
`32707f16877802fd00ba64ad77f6376ff1c28aa84153a915e39eeced0803e484`.
It exited 1: **six passed, one failed** in 82.51 seconds, with no skips,
deselections, or pytest warnings. The failure was the S25 secure twin's
pretraffic-denial ledger assertion. Its expected 409
`native_capture_candidate_unavailable` response coincided with a late ledger
entry for the second Alice `GET /api/documents/{doc_id}` made by the preceding
owned-document helper. The lab middleware records a request in `finally`
after sending its HTTP response, so completion of that helper's synchronous
GET did not guarantee its ledger line was visible. The extra event was a
completed owner read, not evidence that the denied candidate request sent
target traffic. This failed attempt is retained as a failed result.

The acceptance harness was then changed only in
`tests/acceptance/test_val_s25_one_time_experiment_native.py`: it waits up to
five seconds for the two known owner document GETs to appear in the lab ledger
before taking the no-traffic baseline. The existing denied-call assertion is
unchanged. `py_compile` and Ruff passed for that file. A new manifest, with
exactly that one file changed, again recorded **1,063 selected files** and
SHA-256
`1c0951946d0cfa79e639839c9422c110194fe2c5f71ac0484d509cb0b0b9e3b2`.
Every selected file matched its hash after the rerun. This paragraph was
added to the evidence document after that source-locked check.

The same six-file command and six opt-in flags above then exited **0: seven
passed in 72.62 seconds**, with zero failures, skips, deselections, or pytest
warnings; the monitored wrapper duration was 73.314 seconds. The current
app/backend source and build were unchanged between the failed attempt and
rerun. ChatGPT was frontmost before, throughout, and after the rerun;
SentinelForge never became frontmost. Afterward `make lab-health` exited 0,
including loopback publication and target/control egress guards. The separate
cleanup read returned `terminal_state=clean` and `outstanding=[]`; the secure
scenario retained only its seeded three users, three sessions, and five
documents. Alternate app PID 44346 and isolated backend PID 43652 were
terminated, leaving ChatGPT frontmost.

Private manifests, build and run logs, focus metadata, cleanup result, and
SHA-256 evidence indexes are under
`/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/val-current-source-post-pilot-2026-12-05/`
for the failed attempt and
`/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/val-current-source-post-pilot-rerun-2026-12-05/`
for the passing rerun. These are owned VAL lab results; they do not establish
external-target finding authority, submission, acceptance, or payout.
