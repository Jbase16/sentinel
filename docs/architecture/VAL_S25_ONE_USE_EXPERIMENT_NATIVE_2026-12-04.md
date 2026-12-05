# Owned VAL S25 native one-use experiment, 2026-12-04

This record identifies the local build and the retained evidence for one native
secure/vulnerable twin run. It is **lab-attested**, not a live HackerOne result or
an accepted bounty report. The opt-in acceptance path is
`tests/acceptance/test_val_s25_one_time_experiment_native.py`.

## Build and boundary

- Sentinel checkout: `codex/authority-conservation` at base
  `97775c5c5684860e49a1ca89e790e0dd21f97065`, with uncommitted changes.
  The base SHA alone does not identify the tested code; the production route,
  compiler, independent witness, canonical ledger, report path, and acceptance
  test were present in the working tree.
- Owned VAL target image:
  `sha256:354d0e23d419fdbf90ee2e920ef2f3fa89ba3e83074b89564708b546bae6f989`.
  Native app code-bearing dylib:
  `sha256:e8e9743fb68ecb8499fe5cade707c143a5d0205bc3ed2af4045afe3804c3ffc9`.
- Isolated Sentinel API on port 8767; the standing port 8765 instance was not
  used for this acceptance run. The target was the owned local VAL at
  `https://app.sentinel-lab.test:8443`.
- Opt-in native partition: **1 passed in 19.69 seconds**. The test ran both
  twins. The lab was reset to a fresh run for each twin. Acceptance test SHA256:
  `0e895bbceb2c658013334c0cfd69b8585279e1ced189715074484e69618393d0`.
- Selected production file SHA256 values on the tested working tree: one-use
  route `578e109f2d6c9aa95bdd36e7e5d41eac4d78d35bdddfed0997e9f3a724f03d60`,
  compiler/runner `6004b9f4b7c4186a1c66afcba4572b3dc605c6128a9c35692799ccc39298c42e`,
  independent witness `8015a9db8cadffa473d116e8ca8ad9c4726a56fee89cc1289a18fc9b7414b9bb`,
  canonical evidence `c1b90e3b1acef5fe65efbf0924a534cc18e1ffee2a4a47471ecd104cceba16c9`,
  and report builder `adef72695ee09762ae817ec032a5055025cadd0b64e9ff6d04b1ab6d1c7f4a59`.

## Observed result

| Twin | Run ID | Receipt | Governed experiment | Canonical result |
| --- | --- | --- | --- | --- |
| Vulnerable | `val-s25-one-use-vulnerable-dde339605597` | `behavioral-19b7c13de4ac021a64899880acc915d41b3bfe077e69ab726494ee2ae793cd23` | `vulnerable_one_use_replay_effect` | One finding and one redacted report candidate |
| Secure | `val-s25-one-use-secure-c5f969c10000` | `behavioral-0d0b1c5f0e6b474069201e60cd5b564a0ec4a8731962261cbe68bdf4f80da6bf` | `secure_one_use_honored` | No promotion or finding |

Each run's VAL ledger recorded 32 requests total, including native capture,
identity checks, owner inspection, and **exactly 14 requests added by Sentinel's
governed experiment**: four native identity reads and ten ordered control,
replay, owner-read, cleanup, and post-cleanup requests. Each native capture
contained one successful first read by the member. The exact second read
returned HTTP 200 with the owned effect on the vulnerable twin and HTTP 403 on
the secure twin. Wrong actor returned 403, wrong artifact 404, and the
post-cleanup export 404. Wrong candidate, changed reviewed profile, and spent
authority were refused before target requests. An independent lab admin read
after the partition showed `terminal_state=clean` and zero outstanding owned
documents.

The vulnerable receipt's phase evidence is
`derived_one_use_phase_evidence:b7388bb5cb78f746711e97d3ec77ca942c8be368f75d6665fec1ed14e5f85a81`;
its independent witness is
`derived_one_use_independent_evidence:12fe1233f1b2bb99dafbcb31d2095ab7708cc0d3db3bf3f26c4c114951f41997`.
The secure receipt's corresponding references are
`derived_one_use_phase_evidence:099f2d8dbfc9d491b99bed7960e87608f055a9df1578bbf1196d913de1258e21`
and
`derived_one_use_independent_evidence:f4d4226100686d649c14aed3f2cd1e5036a69dabd5bd93e81c33c32ba0608cfc`.

The vulnerable canonical assessment session is
`f39b93f1-eb9b-4133-a07f-e778fd149c80`, observation
`obs-d8af9e1f6f35ae1d5856015803c8312166f08be38142620de38ff12be94457d3`,
finding
`find-fe77f1bb4845886174391eae8bc4868ca2edd24f692001f4c970329c2962264d`,
and report candidate digest
`submission_candidate:4bb176840d89db4e84374a955400e78e42752efa2d2a7711c59bb2981a7aa14d`.
The report is a non-replayable evidence attestation with fresh-owned-object
reviewer guidance. The acceptance test checked that the public report omitted
the raw marker, export handle, account emails and IDs, and owned resource IDs.

## What this proves

The current production route can consume a privately retained native first
use, run bounded cross-account and wrong-artifact controls, distinguish this
one-use replay effect from the secure twin, independently validate a durable
receipt, and produce a redacted canonical finding/report in the owned lab. The
run used an explicitly reviewed target-specific profile; it does not establish
automatic profile derivation for arbitrary sites or a live-program finding.

## Current-tree rerun after receipt preflight change

The native partition was rerun on 2026-12-04 after the one-use route and runner
changed. The backend was restarted from this working tree on isolated loopback
port 8768 with `SENTINELFORGE_BEHAVIOR_PRIMARY=1`; the same owned VAL target
image (`sha256:354d0e23d419fdbf90ee2e920ef2f3fa89ba3e83074b89564708b546bae6f989`)
and native app dylib
(`sha256:e8e9743fb68ecb8499fe5cade707c143a5d0205bc3ed2af4045afe3804c3ffc9`)
were used. This was a dirty-tree rerun, not a new commit.

`SENTINEL_RUN_NATIVE_VAL_S25_FULL=1` with the project Python environment:
**1 passed in 19.05 seconds**. The vulnerable run was
`val-s25-one-use-vulnerable-3e967e0e2339`, with completed receipt
`behavioral-19e472e37051303675c0a76ce47766deed8b2af01b8ab01fe1b41b62b87c2ec3`.
The secure run was `val-s25-one-use-secure-85aaa43e9df2`, with completed
receipt `behavioral-27caa84fbf27f8c2093e92e4c0877bdf23f36941b7d50141eb71195a8572f7cd`.
The test asserted the vulnerable finding and redacted report, secure no-finding
result, phase controls, one-use replay result, and exactly 14 governed requests
for each twin. The independent VAL ledger has 32 total requests for each run.
A separate lab-admin cleanup read after the partition returned `clean` with zero
outstanding owned objects.

Current-tree SHA-256 values for this rerun: native test
`0e895bbceb2c658013334c0cfd69b8585279e1ced189715074484e69618393d0`,
one-use runner `2d465254a50841cdd04ec9eca7d3ae89925c922de06c50b80dae6c515a6efefa`,
route `a2aa1a051afcfd036c8be626135527e9d120b40d15c94f7d3e84ff6d1607e068`,
independent evidence `8015a9db8cadffa473d116e8ca8ad9c4726a56fee89cc1289a18fc9b7414b9bb`,
and receipt contracts `fe84de157e3e64a58653d2f31b5349c94e455527f0319619adf0b3c0a11c0366`.
One preliminary rerun reached a pretraffic HTTP 409 because the isolated
backend lacked the required feature flag; no one-use experiment requests were
sent in that attempt. The passing rerun used the flag above.
