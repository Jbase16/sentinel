# Faraday HackerOne signup scope pilot — 2026-12-04

This is a **live-observed signup boundary check** on the current dirty Sentinel
worktree, not an account proof, vulnerability experiment, or report. The
program policy fetched from the authenticated HackerOne API explicitly directs
researchers to `https://app.faraday.ai/signup`. The [current scope admission
record](FARADAY_H1_ADMISSION_2026-12-04.md) binds the open `faraday_inc`
program, scope digest
`a6e0bb6e4c59098225335cb72f15b3e8db97ee7b86460077107679a244a1f22a`,
and app review digest
`a7d33fb8873ac23477f5dcb1a7f90b379b0efb9e675b1403f68a8613bf326bfb`.
The exact app origin was admitted under a signed, ephemeral review envelope.

The current Foundry vault contains owned HackerOne alias personas, but no
Faraday signup recipe or Faraday account-creation audit. No existing account
was treated as provisioned for Faraday.

| Pass | Sent target requests | Result |
| --- | ---: | --- |
| Direct client | 1 same-origin GET | `/signup` returned 200 and a 490-byte JavaScript shell with no static form. Redirect following was disabled. |
| Rendered Chromium | 4 same-origin GETs | `/signup`, two app JavaScript chunks, and `/api/environment.js` returned 200. Requests were paced at least one second apart, capped at 55, and carried the credential-bound `X-HackerOne-Research` header. |

The browser route allowed only same-origin GETs. It rejected off-origin
requests, non-GET methods, support-chat paths, images, fonts, media, and
WebSockets before send; beacons and service-worker registration were disabled.
The recorded network list showed four failed attempts to reach
`login.faraday.ai/authorize` and one failed off-origin Sentry POST. The app
redirected the browser to the login URL with a signup hint, leaving the page
at `chrome-error://chromewebdata/`. The authorization URL's transient state,
nonce, and challenge were not retained in this record.

The current exact HackerOne scope admission rejects
`https://login.faraday.ai/authorize` with
`h1_active_target_not_bounty_eligible`: that host is not among the program's
listed eligible assets. The visible signup route therefore crosses a scope
boundary before any form can be completed. No login-host request was sent, no
signup form was filled, no terms were accepted, no account was created, and no
Faraday API or support-chat action was performed. This observation leaves the
two-account Faraday experiment unstarted; it does not broaden the program's
scope by inference from an app redirect.
