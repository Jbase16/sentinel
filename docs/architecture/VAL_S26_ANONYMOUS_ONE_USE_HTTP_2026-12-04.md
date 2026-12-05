# Owned VAL S26 anonymous one-use HTTP acceptance, 2026-12-04

Status: **lab-attested HTTP path**, on a dirty Sentinel worktree. This is not a
native browser run, external HackerOne proof, canonical finding, report, or
payout result.

## Exact local build and authority

- Sentinel branch: `codex/authority-conservation`; base HEAD:
  `97775c5c5684860e49a1ca89e790e0dd21f97065`. The worktree was dirty, so
  that commit alone does not identify the implementation tested.
- Source SHA-256: anonymous evaluator
  `9945ea595a9a3b300cda49e25a79ea5d6fbbaff7436354dbb97cada6cb5995f1`;
  receipt module
  `8c1c3f0459c2525b9c7cf3f16c2af9ae1dd9facd97b7d44fcba8f76deab73280`;
  mounted route
  `324d692109428bb0f4ef85470aa22ebbb1a243d520146053e2d5a23d403a5d8a`;
  opt-in acceptance test
  `cf32210954db55b000dceaade6622e1127ab16b9be32fbe46fb6d607ef089c99`.
- Owned VAL target image was
  `sha256:bd27e370a6e4d373f601a4630615b51105db16f26584b25fe5db4bb48cef497d`.
  `make lab-health` passed the loopback publication, unpublished admin port,
  container egress, and service health guards before the run.
- Each twin used a fresh signed local envelope bound to the exact
  `https://app.sentinel-lab.test:8443` origin and reviewed S26 profile. The
  opt-in test exercised the mounted `/v1/foundry/anonymous-one-use/val-s26-run`
  route through Sentinel's ASGI app; its production HTTP sender reached the
  separate live VAL container over HTTPS with the lab CA. The test overrode
  only Sentinel's local API bearer-token dependency and supplied the signed
  local envelope; the route's envelope checks, receipt, pacing, budget, TLS,
  and target transport remained active.

## Observed result

The exact command
`SENTINEL_RUN_LIVE_VAL_S26=1 /Users/jason/Developer/sentinelforge/.analysis-venv/bin/python -m pytest tests/acceptance/test_val_s26_anonymous_one_use_live.py -q`
returned **1 passed in 22.75s**. The focused evaluator, receipt, and route
partition returned **36 passed**; Ruff passed on the new S26 files.

The route created two synthetic anonymous artifacts per twin, then sent the
ordered wrong-token, wrong-artifact, B control, A first-use, A replay, two
retire, and two post-retire reads. Its durable one-use receipt was reserved
before creation and retained only redacted phase references and an
authority-free evaluation. The independent VAL ledger recorded the following
11 target statuses per twin, in that order:

| Twin | VAL run ID | Status sequence | S26 ledger SHA-256 |
| --- | --- | --- | --- |
| secure | `val-s26-sentinel-secure-8d92942c3ab2` | `201, 201, 403, 403, 200, 200, 403, 200, 200, 404, 404` | `d3f52a42be509d41a416c1ee27f93b688fc95e1921d0b231c8cc9fd0eb7c41ba` |
| vulnerable | `val-s26-sentinel-vulnerable-e04aad99ad7c` | `201, 201, 403, 403, 200, 200, 200, 200, 200, 404, 404` | `0fd5d88e6f1db62dc7d01dd25318ade3e8bfcd699cdef8c6535fd9870c67693a` |

The corresponding archived ledgers are
`ledger-20261204T124914238855.jsonl` and
`ledger-20261204T124925014849.jsonl` in VAL `var/ledger`. Neither contains
the synthetic canary pattern. The route's private decoder compared the exact
owned canary bytes, so a 200 response alone was not the replay effect. The
secure evaluation was `secure_one_use_honored`; the vulnerable evaluation was
`replay_effect_observed_cleanup_unverified`. Both public results had
`finding_authority=false` and `promotion_authority=false`.

After each route run, a separate VAL admin read reported `terminal_state=clean`
and zero `anonymous_one_use_artifacts` rows. The acceptance test reset the
dedicated VAL instance back to its previous S25 secure scenario, creating a
new run and replacing the prior run state; a subsequent read showed it clean
with zero outstanding objects. The route itself does not receive that privileged admin
witness and therefore does not claim independently verified cleanup. A process
loss after creation could lose its stack-held cleanup tokens; on this owned
lab, operator reset is the recovery path.

## Next boundary

This proves the anonymous control topology against an owned live HTTP target.
The separate [Doppler one-shot discovery](H1_DOPPLER_SHARE_ONE_SHOT_2026-12-04.md)
subsequently sent one synthetic encrypted share request under current H1
admission, but its response was ambiguous and no link or replay was retained.
That attempt does not supply an S26 two-share profile or authorize a retry.

## Later current-route rerun

After the Doppler response-custody addition and H1 guided-route mounts, the
same opt-in owned VAL HTTP acceptance passed again: **1 passed in 23.01s**.
The anonymous evaluator, mounted route, and acceptance source hashes remained
the values listed above; the shared receipt module had changed to SHA-256
`72c455d1fc9ea88cc4c31b4ce3d8dfb2798a0a6d2c0d37b275bf0392a4d4a7ed`.
The exact dirty worktree was not frozen as a complete source manifest.

| Twin | VAL run ID | Eleven target statuses | Archived ledger SHA-256 |
| --- | --- | --- | --- |
| secure | `val-s26-sentinel-secure-001c2e76e8ca` | `201, 201, 403, 403, 200, 200, 403, 200, 200, 404, 404` | `6b9a4927f1300bb5557e33ae99276acfeb97d6b3fded1a75e26d93cd6983a552` |
| vulnerable | `val-s26-sentinel-vulnerable-562bf07a09a1` | `201, 201, 403, 403, 200, 200, 200, 200, 200, 404, 404` | `1b4f9474e8c6f91be000bfe6e7a939d12ca49100bc3ea4e289743aafef3d8655` |

The archived files are `ledger-20261204T134153409540.jsonl` and
`ledger-20261204T134204146768.jsonl` in VAL `var/ledger`. A separate admin
read after the test reported `terminal_state=clean`, zero outstanding owned
objects, and restoration of the pretest S24 vulnerable scenario. The result
still grants no finding or promotion authority and is not native UI or live
H1 proof.
