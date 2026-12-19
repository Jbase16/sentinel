# Owned VAL S26 paired first-read HTTP proof, 2026-12-19

Status: **production-wired and focused-tested on the recorded Sentinel source;
observed against the running owned VAL HTTPS target**. This is a controlled
lab result, not a native UI run, external HackerOne effect, finding, report,
or payout result.

## Contract and authority

The mounted `GET /v1/foundry/anonymous-one-use/val-s26-race-profile` exposes a
distinct profile and workflow. `POST /v1/foundry/anonymous-one-use/val-s26-race-run`
requires an approved envelope for both the workflow and exact profile on
`https://app.sentinel-lab.test:8443`, and spends a durable one-use receipt
before creating a synthetic artifact. It sends one creation, two synchronized
first reads through independent clients, one retire, and one post-retire read.
The two reads share one pacing slot and each reserves its own proof-budget slot.
Redirects, missing or mismatched target pair markers, ambiguous effects, and
changed authority refuse a completed observation. The ordinary sequential S26
profile and route remain separate.

The owned lab's opt-in `race-reveal` route waits for two valid arrivals on the
same artifact before either commits. Its secure twin uses an atomic use-limit
write; its vulnerable twin uses the same precheck followed by a write without
that predicate. A lone arrival times out without consuming the artifact, and
a later sequential read is denied. Both paired responses must carry
`X-Lab-Overlap: 2` and the same target-issued pair marker. Sentinel compares
the response content with its private canary and retains only content-free
phase references and an authority-free verdict.

## Exact source and run

- Sentinel base HEAD before this slice: `c942a40284bab508bd1378156b51ee23ae8ee301`.
  SHA-256: route `fed7f8cb8b9a79d39fcaf96662ab570caad0e985fca5815f1a4f5254260a1092`;
  receipt validator `bf33db8e20aa89cad7c2271810903ecaaa098fe0a61895d038f12a991bca8fb3`;
  opt-in acceptance test `3f293c802117a2230115f36e0621b9a8803c9bcf27db28507d1a8b8b5c410165`.
- VAL target route SHA-256:
  `e967cca6113d575a7931253432bba03d4fd8206488866c2c2bbd73fea4539ed2`;
  focused test SHA-256:
  `f9c20fb5f797688652588d9723958298ddfee03d1565fd5fc201d9e54998fbbd`.
  The target image ID was
  `sha256:1ae1827ac838a53fa68c01e79346cd9c7c8b19a1e9438d466593592d81f8c525`.
  These VAL files and their route mount were present in a dirty sibling
  worktree, so its HEAD alone does not reproduce this target build.
- `make lab-guard` passed before the run: the published ports were loopback
  only, the admin and SMTP ports were unpublished, and target/control egress
  was blocked. `make lab-health` passed before and after the run.
- `SENTINEL_RUN_LIVE_VAL_S26_RACE=1 python -m pytest
  tests/acceptance/test_val_s26_anonymous_one_use_race_live.py -q` returned
  **1 passed in 9.19s**, with two existing pytest configuration warnings.
  The test entered Sentinel's mounted ASGI route, supplied a fresh signed
  owned-lab envelope, and let Sentinel's real HTTP client reach the separate
  HTTPS VAL container. It bypassed only Sentinel's local API-token dependency.
- Sentinel's focused route and receipt partition returned **51 passed** with
  the same two pytest warnings. The VAL S26 focused file returned **7 passed**.
  Ruff passed on the changed Sentinel and VAL files. The local security gate
  passed with no new findings when run with the repository's existing
  `.analysis-venv` tools; its recorded baseline debt remains.

| Twin | VAL run ID | Five target statuses | Archived ledger SHA-256 |
| --- | --- | --- | --- |
| secure | `val-s26-sentinel-race-secure-6b1b01ee3be2` | `201, 200, 403, 200, 404` | `4a3cc08521bbf77d1c3980f421bab7e89d1c5964042f9a80ad5086b7abd914be` |
| vulnerable | `val-s26-sentinel-race-vulnerable-8cccbdb99d2a` | `201, 200, 200, 200, 404` | `7ed834ce30e68b518a0e26a38cb276a30a23dcb69c2a2af6d7e6d8c6e0a55fd5` |

The ledger files are `ledger-20261219T213012409371.jsonl` and
`ledger-20261219T213016216135.jsonl` in VAL `var/ledger`. Sentinel classified
the secure result as `one_use_honored_under_overlap` and the vulnerable result
as `concurrent_double_reveal_observed_cleanup_unverified`. Independent VAL
admin reads reported `clean` and zero anonymous artifacts after each run.
The acceptance test restored the prior S25 secure scenario. The route's
receipt retains `cleanup_verified=false`, `finding_authority=false`, and
`promotion_authority=false` because that admin witness is outside its trust
path.

## Next boundary

The existing Doppler Share two-session route is sequential. A synchronized
HackerOne trial requires its own reviewed profile, fresh synthetic Share,
current scope and conduct review, one-use receipt, and effect adapter. This
owned-lab result establishes the paired dispatcher behavior only for S26.
