# Owned VAL S03 native Foundry email-code handoff, 2026-12-04

The opt-in test `tests/acceptance/test_val_s03_foundry_email_code_native.py`
ran Sentinel's production Foundry signup route, ChallengeBus, native WKWebView
driver, and owned VAL target at `https://app.sentinel-lab.test:8443`. The
acceptance harness read the local Mailpit message as the operator and supplied
its six-digit code through Foundry's challenge resolution route. It never used
the verification link or passed the code in a saved recipe.

The post-fix native partition passed: **1 passed in 51.96 seconds**, covering four
reset S03 runs. At the pending challenge, Bob's new account existed but was
unverified, the visible native page was `/verify`, and the independent VAL
ledger had no `POST /verify`. The outcomes were:

| Case and run ID | Native job | Independent `POST /verify` | Final Bob state |
| --- | --- | --- | --- |
| Success `val-s03-foundry-success-2805320dde73` | completed | one HTTP 303 | verified |
| Decline `val-s03-foundry-decline-8038e4cdfe64` | aborted | none | unverified |
| Wrong code `val-s03-foundry-wrong-0701d248f393` | failed | one HTTP 422 | unverified |
| Expired code `val-s03-foundry-expired-a14dcadcdf37` | failed | one HTTP 422 | unverified |

Each case reset the owned target and removed the temporary Foundry persona,
recipe, envelope, and local mail. The test asserted that the ledger contained
no `GET /verify/link`. The target image was
`sha256:354d0e23d419fdbf90ee2e920ef2f3fa89ba3e83074b89564708b546bae6f989`;
the native app dylib was
`sha256:e8e9743fb68ecb8499fe5cade707c143a5d0205bc3ed2af4045afe3804c3ffc9`.
The test SHA-256 was
`3d65d19ac2d2c9daa1ac8fa718a80275842fd5e7eb2cde5f775d810a09b54f95`.

The first native pass exposed a shutdown bug while an earlier interrupted
challenge was waiting: `ChallengeBus.submit` tried to record an uninitialized
resolution when the task was cancelled. The production bus now records an
unresolved interrupted result while preserving cancellation. Its current
SHA-256 is `37f6c8d85651a9a4d9948c7038591398f6572de7fb273c54ec707943d45c902a`.
The cancellation regression and staged email-code caller partition passed
`14 passed in 0.97 seconds`; targeted Ruff and diff checks passed. The native
table above is from the rerun after that code change.

This is local lab attestation of the existing staged handoff and failure
behavior. It does not exercise a live HackerOne program or create an external
account. The S03 timeout case was not part of this native partition.
