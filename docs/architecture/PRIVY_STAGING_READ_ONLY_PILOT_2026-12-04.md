# Privy HackerOne read-only staging, 2026-12-04

This is an authorized **live-observed signup-path reconnaissance**, not a
cross-account experiment, vulnerability finding, or report. No account, project,
or organization was created.

Before target traffic, Sentinel's current HackerOne API admission accepted
`https://dashboard.privy.io/` for the open `privy-bbp` program, with scope digest
`457912746d38122aebb05b4154b0a296b063358cc8c5837b2ca358e295dacce6`
and review digest
`f87a7e99f9f767202de0c3f8572806746a3f14fe648125ba2576b5b7b89d91bf`.
The review had no typed report-category exclusions or report hold. The review
was refreshed before the direct requests and the rendered visits.
The program's account instructions call for a hacker alias, `(BBP)` in an
account or project name, and HackerOne in the organization name. Its policy
excludes effects confined to the researcher's own team, so a meaningful
cross-account proof would need two unrelated owned organizations. No Privy
account-creation audit exists in the current Foundry vault.

All **70 sent target requests were same-origin GETs** with redirects disabled or
blocked, a credential-bound `X-HackerOne-Research` header, and at least one
second of pacing during browser visits. Off-origin requests, writes,
WebSockets, service workers, and beacons were blocked before send.

| Pass | Sent | Observed result |
| --- | ---: | --- |
| Direct client | 4 GETs | `/` returned 200 twice; `/signup` returned 403; `/login` returned 404. The root HTML was a JavaScript login shell. |
| Rendered browser, first cap | 20 GETs | All 200; the cap stopped the page before login controls rendered. 29 attempted resources were blocked before send. |
| Rendered browser, expanded cap | 46 GETs | All 200, below the reviewed 60-request ceiling. The page briefly rendered `Login or sign up`, an email input, and `Get started`; confirmation-code and authenticator-code states were visible. 24 attempted resources were blocked before send, including one same-origin analytics POST and two off-origin requests. |

No form was submitted, no email or code was entered, no terms were accepted,
and no login was attempted. The observed UI did not show a terms link or a
separate signup URL at its first step. The confirmation-code flow and creation
of two unrelated owned organizations remain unverified; a one-submit Foundry
recipe cannot be assumed from this observation. The page later blanked when
the stopped route blocked additional dynamic chunks, so the brief rendered
state is the observed result rather than a completed account flow.
