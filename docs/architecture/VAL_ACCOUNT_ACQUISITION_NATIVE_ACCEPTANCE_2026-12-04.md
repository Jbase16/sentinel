# Owned VAL account acquisition and S24 native acceptance, 2026-12-04 UTC

Status: **lab-attested** on the owned, loopback-only visual acceptance lab
(VAL). This record covers the zero-account scan path, direct Foundry creation
of two accounts, and the S24 native vulnerable and secure controls. It does not
establish that a HackerOne account was created, that an external finding was
verified, or that a report was submitted or accepted.

## Run identity and boundaries

- Sentinel worktree: `codex/authority-conservation`, base HEAD
  `97775c5c5684860e49a1ca89e790e0dd21f97065`, with uncommitted changes.
  The base SHA alone does not identify the executed source.
- Native Debug app: `SentinelForge.debug.dylib` SHA-256
  `61e71785390f76a04b11bece6463feb2ca106550010c96d0971b862d57f81d10`,
  built at 2026-12-04 21:04:43 UTC under
  `/tmp/sentinel-ui-h1-recipe-editor-build/Build/Products/Debug/`.
  `xcodebuild build-for-testing` succeeded with an existing `var`/`let` warning.
- Isolated backend: this worktree, started at 2026-12-04 21:14:09 UTC on
  `127.0.0.1:8766`, `SENTINELFORGE_BEHAVIOR_PRIMARY=1`,
  `SENTINEL_DATA_DIR=/tmp/sentinel-goal-val-account-final-20261204-2110`.
  Its startup log shows nine migrations applied and the native Swift execution
  bridge authenticated at 21:14:14 UTC. The standing backend on 8765 was not
  used by these tests.
- The app source was built before the backend source finished changing.
  `core/server/routers/h1_signup_entry.py` was edited at 21:15 UTC while the
  acceptance tests were running. No immutable whole-source snapshot was
  captured at backend startup. The app hash and the individual test source
  hashes below identify those artifacts; this record is **not** an exact
  whole-source build lock. The H1 signup-entry router is outside the observed
  VAL test paths.
- The VAL `make lab-health` check exited 0 after the tests: the target,
  control, and mail services were healthy, the published ports were loopback
  only, and VAL target/control egress was blocked. Its final S24 secure run
  showed the seeded three users and no outstanding owned objects.

## Observed native paths

| Acceptance file | Result | Observed behavior | Test source SHA-256 |
| --- | --- | --- | --- |
| `test_val_zero_account_scan_native.py` | 1 passed in 12.98s | A signed, two-persona zero-account scan created and email-verified its first owned account through the native Foundry flow, captured `/settings`, then declined the second world with `ownership_indication_unavailable`. The ledger contained one signup POST and one verify POST. It cancelled the scan, reset VAL, removed local personas/recipe/envelope, and asserted `terminal_state=clean`. | `c657ba46862c31f1c4824ad8497247751ced6827f3947d4d10b52c1715e1eb48` |
| `test_val_foundry_signup_native.py` | 1 passed in 20.40s | Direct Foundry signup created two distinct native account windows. It confirmed both email links, logged in independently, checked each account's `/settings` identity, and then reset VAL and removed local credentials/authority artifacts. A wrong envelope was refused before account creation. | `80bb74080d602ee54b7cbd610d652e402950c90b5a71f3afa30ee373ed3caa9f` |
| `test_val_s24_exemplar_profile_native.py` | 2 passed within a combined 55.33s S24 run | The secure twin compiled and reviewed a profile from native owner/member observations, obtained `secure_revocation_honored`, and cleaned up. The vulnerable exemplar's insufficient evidence was refused before profile release. | `cde6347b4b14f7ee9bf03c211ac9018adeba4f7d44e710120b0d97d31f5bc1cf` |
| `test_val_s24_derived_artifact_native.py` | 1 passed within the same 55.33s S24 run | The vulnerable twin produced `vulnerable_stale_artifact_effect`, one canonical finding, and a redacted bounty report draft. The secure twin produced `secure_revocation_honored` and no promotion. Both proved cleanup and refused a spent replay before more target traffic. | `31bc3d673eb209a1bec6f1354c9b075448229383f5aab801abd953482eec16a7` |

The pytest outputs are retained locally at
`/tmp/sentinel-goal-val-zero-final.log`,
`/tmp/sentinel-goal-val-signup-final.log`, and
`/tmp/sentinel-goal-val-s24-final.log`. The test flags were
`SENTINEL_RUN_NATIVE_VAL_ZERO_ACCOUNT=1`,
`SENTINEL_RUN_NATIVE_VAL_SIGNUP=1`, and
`SENTINEL_RUN_NATIVE_VAL_S24_EXEMPLAR=1` / `SENTINEL_RUN_NATIVE_VAL_S24=1`.
The backend, app, and final health logs are the corresponding
`/tmp/sentinel-goal-val-account-final-*.log` files.

## Independent VAL request ledgers

The event counts below include lifecycle events; request counts exclude them.
These are SHA-256s of the private files in the separate VAL repository's
`var/ledger` directory. No raw request, secret, email, or synthetic marker is
copied into this document.

| Run ID | Ledger filename | Requests | Ledger SHA-256 |
| --- | --- | ---: | --- |
| `val-zero-account-d9030c78e8ab` | `ledger-20261204T211444029270.jsonl` | 6 | `6fd51af1d1bd1f1183a308ac4fe8d429f4234bfbfc41cd474bc7a183212c3935` |
| `d02bdea027d24522bd17c0ba013eb995` (two-account Foundry) | `ledger-20261204T211512664707.jsonl` | 14 | `b05cedf75dd2167148b9d62929d5224c6bd76e51f8b052e144fe27f05a974970` |
| `val-s24-exemplar-ca3b8e730f7d` | `ledger-20261204T211545542686.jsonl` | 75 | `277e82d062fb08f2b89d5260f098a91b88bc59bbec6cb28227c40df7176962f4` |
| `val-s24-exemplar-negative-38b2e7f85bd3` | `ledger-20261204T211556899413.jsonl` | 23 | `047b0c082700ade00fddef958f399c8220ff8d37ae24034ead8c4315bd6b1edf` |
| `val-s24-native-vulnerable-ce98d0271e01` | `ledger-20261204T211606199776.jsonl` | 35 | `e065f4c1de69117c3eb9a1ad53fbd940645b5761b0aa3b9870340d20234e8ff0` |
| `val-s24-native-secure-e7bde736b7c0` | `ledger.jsonl` at final health check | 35 | `eb82b516f38dfbf476848aa3b5cab3cb2da3f085afdb4002d10229214e459327` |

The zero-account and two-account test cleanup resets were separately recorded
as `ledger-20261204T211453030533.jsonl` (SHA-256
`e15c0cf0ee7d1dff98d046812450f5e6c30fe9a08264f48990114d68fd7649fd`)
and `ledger-20261204T211520734067.jsonl` (SHA-256
`ccc7128be642cc4c3ce2f3b7ced3f2d2092618af42d8c67767ac18e100fde16b`).
Each acceptance test also asserted VAL's independent admin cleanup state was
`clean` before completing.

The run changes neither offensive capability nor external target traffic or
execution authority; it renews evidence for already implemented local paths.
