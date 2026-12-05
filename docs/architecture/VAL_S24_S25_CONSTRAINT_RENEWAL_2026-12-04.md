# Owned VAL S24/S25 constraint-evidence renewal, 2026-12-04

The changed S24 revocation and S25 one-use compilers now bind the verified
issued recipient as audience context and the captured method plus exact URL as
operation context. Their durable receipt validators require the audience
observation to come from the same issuance record as subject and resource.
This is context evidence, not proof that the target enforces those constraints.

## Exact build and run

- Worktree: `codex/authority-conservation`, based on
  `97775c5c5684860e49a1ca89e790e0dd21f97065`, with uncommitted changes.
  The base SHA alone does not identify the tested tree.
- SHA256: S24 compiler `e6f87d5792cdf9c82cdeb2575ea6e1130df7ecc5ad63cd3d9178ddb014f570f8`;
  S25 compiler `9e156551263012a931bf4fc78aaa08baa0a9c165b62646aa99dc3fddda47625e`;
  receipt validator `2b2b0ec7f590fc00d09586bb1971eb763688c48e1748a273434022452c164e2d`;
  native app code-bearing Debug dylib
  `c5431af5dca57a16c6db0c026ac60472de97378ab2508cd08d4385d9bd8a88b5`.
- Owned VAL target image:
  `sha256:d8f9f5366df8d1599882626a444f7579265a4aadb926d4533c3ba9155cc5a133`.
  Isolated backend/app used port 8768 and a fresh `SENTINEL_DATA_DIR`;
  standing port 8765 was untouched. The only target was
  `https://app.sentinel-lab.test:8443`.
- Command: `SENTINEL_RUN_NATIVE_VAL_S24_EXEMPLAR=1
  SENTINEL_RUN_NATIVE_VAL_S25_EXEMPLAR=1 python -m pytest -q
  tests/acceptance/test_val_s24_exemplar_profile_native.py
  tests/acceptance/test_val_s25_one_use_exemplar_profile_native.py`, with the
  same isolated data directory and `SENTINEL_VAL_NATIVE_API_URL` set to
  `http://127.0.0.1:8768`. Result: **3 passed in 84.77 seconds**.

## Independent target observations

| Scenario | Run ID | Ordinary target requests | Result |
| --- | --- | ---: | --- |
| S24 secure | `val-s24-exemplar-5d5fc4171324` | 75 | Fresh reviewed profile ran; `secure_revocation_honored`, no canonical promotion; second proposal discarded. |
| S24 vulnerable exemplar | `val-s24-exemplar-negative-ad7977f57a42` | 23 | Profile refused before a fresh experiment. |
| S25 secure | `val-s25-exemplar-secure-2fbb14b3d094` | 102 | Fresh reviewed one-use profile ran; `secure_one_use_honored`, no canonical promotion; second proposal discarded. |
| S25 vulnerable exemplar | `val-s25-exemplar-vulnerable-ebd8c2db6ef9` | 42 | Profile refused before a fresh experiment. |

Counts came from the VAL request ledger, including its rotated files for the
earlier runs. The tests checked cleanup after each scenario; a separate final
VAL administration read returned `terminal_state=clean` and zero outstanding
owned documents. The isolated native app and backend were then stopped.

This renews **lab-attested** behavior on the changed compilers and app. The
generic HackerOne one-use observation route remains focused-tested only; no
external one-use experiment or accepted bounty report is established here.

## Final anchor-rule app build: interrupted native rerun

A separate final-build rerun used the same uncommitted worktree Python source
on isolated port 8770, a fresh `SENTINEL_DATA_DIR`, and a copied native app
with a unique bundle identifier. The copied app's code-bearing Debug dylib
SHA-256 was
`bf89b58ec4df866ef92abd5de86baf44147e1c870204911f9b1430343ca1d7d8`;
it includes the later exact Krisp reCAPTCHA anchor rule. The S24 experiment
compiler, S25 one-use compiler, and receipt-validator hashes remained
`e6f87d5792cdf9c82cdeb2575ea6e1130df7ecc5ad63cd3d9178ddb014f570f8`,
`9e156551263012a931bf4fc78aaa08baa0a9c165b62646aa99dc3fddda47625e`,
and `2b2b0ec7f590fc00d09586bb1971eb763688c48e1748a273434022452c164e2d`
respectively. Backend ping returned 200 and the app connected to the native
bridge before the tests. Port 8765 was untouched. The earlier Bob processes
on 8766 were already absent before this rerun; this test did not stop them.

The same opt-in three-test command above, with
`SENTINEL_VAL_NATIVE_API_URL=http://127.0.0.1:8770`, returned **one passed,
two failed**, with two existing pytest configuration warnings in 28.88
seconds. S24 secure passed. S24 vulnerable and S25 secure each failed during
the first owned native login at `fill #fld-email`: the driver reported it
could not focus the input after three bounded hardware gestures. The app and
backend stayed connected. An independent OS session read then showed
`com.apple.loginwindow` frontmost and `CGSSessionScreenIsLocked=1`; the
console had locked. This is an environmental explanation for the hardware
focus failures, not a pass or a validated source regression. No second
full-suite run was attempted while the console remained locked.

The independent VAL request ledger recorded 75 ordinary requests for S24
secure run `val-s24-exemplar-02b50f2bdc9c`, one request each for the
interrupted S24 vulnerable run
`val-s24-exemplar-negative-03b3b064bd51` and S25 secure run
`val-s25-exemplar-secure-c6e00a1c9b0c`. A separate VAL administration read
returned `terminal_state=clean` and `outstanding=[]`. This final app build
therefore still needs a complete native acceptance rerun on an unlocked
console. The earlier `c5431af...` build's 3/3 result above remains historical
evidence for that different native artifact.
