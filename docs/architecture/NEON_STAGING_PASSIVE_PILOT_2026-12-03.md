# Neon staging anonymous passive pilot — 2026-12-03 PST

This record concerns one authorized HackerOne program, `neon_bbp`, and its
explicitly listed staging URL, `https://console-stage.neon.build/`. It is a
live-observed passive visibility result, not an active vulnerability experiment,
confirmed finding, submitted report, or payout result.

## Authorization and run identity

| Field | Value |
| --- | --- |
| HackerOne structured-scope digest | `00c47a095b4932d989460119a79351807b6aceac4bafcbb9fb6ba84b2cff9cc0` |
| Program policy and submission-state digest | `520f7896992240aad42efd37c29690c86f2d05d8e3efc665dfba535ab9fd6f74` |
| Combined review digest | `326c83e249ab4df80908652a0900a336e8a217022daed6ff8e67f75773cdb71f` |
| Approved envelope ID | `44c11a2b1c7144348dc8ed2f797ee224` |
| Scan session ID | `8e349de5-6efc-4b91-9612-ae815d6c2355` |
| Base Git SHA | `97775c5c5684860e49a1ca89e790e0dd21f97065` |
| Worktree state at run | Dirty; the base SHA does not identify the exact runtime code |

The pilot fetched current program policy and structured scope via the HackerOne
API and matched their combined review digest to the approved envelope before
target traffic. The scan used the program-required `X-Bug-Bounty` researcher
attribution header, a five-request-per-second ceiling, a fifteen-request total
ceiling, and per-request same-origin structured-path admission. No account was
used. The profile skipped ordinary scan tools, adaptive experiments,
verification, and report promotion.

## Observed result and limits

The persisted session started at `2026-12-04T01:45:50.048530+00:00` and ended
at `2026-12-04T01:45:50.904944+00:00` with status `completed`. The live scan
summary reported `passive_visibility_observed`, **three GET requests**, zero
discovered pages, and zero findings. No mutation, cleanup, execution receipt,
or bounty report occurred. The database retained the terminal session state,
but the version used for this pilot did not retain the request count or exact
per-hop response statuses. A later code change adds durable bounded behavioral
phase summaries for future runs; it does not retroactively strengthen this
record. The exact worktree state was not committed, so this pilot is not an
immutable-build acceptance gate.

An earlier Whatnot passive attempt received HTTP 403 at its homepage and
generated no finding. It did not complete a passive observation and is not
used as evidence for the Neon result.
