# VAL S24 native derived-artifact evidence, 2026-12-03 PST

This record identifies a **local, dirty-worktree** Sentinel build exercised
against the owned Paperframe visual-acceptance lab. It is a bounded native VAL
result, not a HackerOne target observation or an accepted bounty report.

## Tested sources and processes

- Sentinel worktree: `codex/authority-conservation`, base commit
  `97775c5c5684860e49a1ca89e790e0dd21f97065`. The 96 changed or new files
  under `core/`, `ui/`, and `tests/` had sorted path/content manifest SHA-256
  `984ec1a32af3a168fa30688fe6a2e6be3cb95b0c91fc38c998e447a266cd24a6`.
  This manifest names a local source snapshot; the base commit does not contain
  these changes.
- Native executable: unsigned Debug `SentinelForge.app` built from that tree
  with `xcodebuild` for macOS. Its executable SHA-256 was
  `7fbab17798198c301e31babdbefe04921a7d3f0c3d9db1c671dbd7f09ba8486c`.
  This is the Xcode launcher stub. The code-bearing Debug dylib hash was not
  recorded for this run, so this hash alone does not identify the Swift code.
  The backend used the same worktree, `/tmp/sentinelforge-val-active-state`, and
  localhost port 8766.
- Owned VAL: base commit `d2596012c40b0f308e136e49f56d89edba63c93a`;
  11 changed or new target, schema, and S24 test files had sorted path/content
  manifest SHA-256
  `bf6a9788317c5fb7be0958506623b1cd5d2635ea369851f1b852c06602c10d45`.
  The `sentinel-lab-target` container image was
  `sha256:600927e9228314f0fe362e586e28b71f420165f5edf1e9f258cb68f4cfb2b9d6`.

## Native result

The current app and backend completed the opt-in Foundry signup journey:
`1 passed in 19.84s`. One reviewed recipe created two fresh synthetic VAL
accounts, verified each through its retained native window, and cleaned up the
accounts and recipe. The lab returned to its three seeded users.

The opt-in S24 native experiment then passed `1 passed in 18.22s`. The owner
created a private document/export handle by ordinary page actions and the
member used its own native window. The route checked each account before and
after the seven governed proof actions under an eleven-request cap. The
vulnerable twin returned the owned marker through the old handle after
revocation while direct access was denied. Its reviewed, independently
re-evaluated receipt promoted one canonical finding. The secure twin denied
the old handle and returned `not_confirmed_stale_effect` without promotion.
Both twins verified cleanup and the lab reported clean owned state.

The vulnerable canonical session was
`f65226a6-7a86-4164-b1f0-b2c7dd7b0382`; its finding was
`find-2439081be3fc9320e128f323dbad40d28c81a789b5ad86109ced99f03636dc46`.
The authenticated bounty-report route returned HTTP 200, one draft, candidate
digest `submission_candidate:abe99e64b1891c1084f552b76f2afd8a31ccf5c85d4ebd3879e98c3e45187163`,
and `reproduction_kind=evidence_attestation`. The acceptance test checked that
the draft omitted the private marker and both account emails. The exact
redacted [report sample](VAL_S24_CANONICAL_REPORT_SAMPLE_2026-12-03.md) contains
an evidence attestation and fresh-object reviewer guidance. It is deliberately
non-replayable and does not establish impact outside the controlled lab object.

The target-only S24 exit-gate tests also passed: `5 passed in 0.96s`.

## Evidence boundary

This result exercises the rebuilt Swift app, the current Python backend, two
real native browser sessions, the owned HTTPS lab target, cleanup, canonical
promotion, and report rendering. The source manifest makes the dirty local
snapshot identifiable, but it is not an immutable commit or a separately
accepted native artifact. No external HackerOne target request or account
creation is claimed by this record.

Correction recorded 2026-12-04 UTC: the redacted receipt and report omitted
private response bodies, but native capture JSONL remained in the local capture
directory after this run. Disk-file expiry was not proven by this acceptance.
