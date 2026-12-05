# Files.com HackerOne signup scope pilot — 2026-12-04

This is a **bounded live signup-path observation**, not an account creation,
vulnerability experiment, finding, or report. The authenticated HackerOne API
showed the open `files` program, with program digest
`9508a74dd34b34dbb3e797ab595cd1bac03e8bbe08ec432f03b1f19482212bd9`,
scope digest
`3fa8924bdfd05dc2186a2b7e0fe156118b5545e316e476fa49f0c8c32562fe61`,
and scope-exclusions digest
`70ad123cea7b9f567d24b6591614c11c44945f57966383378acb688402cea932`.
At the time of the visit, an exact local classifier for its out-of-scope
`In-App AI Assistant` record allowed a signed review of the listed
`www.files.com` origin (review digest
`0a576aec644ebbf32bbe40b50105014e64f810d8ec7dd327b81a97735fda71e6`)
while retaining a report hold. Independent review then found that a URL-level
predicate cannot reliably exclude that in-app feature on an otherwise admitted
host. The Files classifier and test were removed; no further Files traffic was
sent.

The program policy permits up to four researcher-owned `[BUGBOUNTY]` trial
sites in 90 days, requires a HackerOne alias work email, limits combined
automation to two evenly paced requests per second, and explicitly prohibits
interacting with its in-app AI Assistant. The current Foundry vault had no
Files account or signup recipe.

| Observation | Sent target requests | Result |
| --- | ---: | --- |
| Direct read | 2 GETs | `www.files.com/` and `/signup` each returned 200. The latter was a JavaScript page with no static signup form and an `Ask Files.com AI` button. |
| Rendered browser | 23 GETs | The same-origin `/signup` page and its static chunks loaded. Requests carried the credential-bound `X-HackerOne-Research` header and were paced at least 500 ms apart, with a 55-request cap. |

All **25 observed sent requests** were GETs to `www.files.com`, an asset listed
as bounty eligible. Browser routing blocked off-origin requests, non-GET
methods, AI-assistant paths, nonessential media, WebSockets, beacons, and
service-worker registration before send. Four off-origin requests were blocked
in the browser observation. The rendered app navigated toward
`https://signup.files.com/signup`; that request was blocked before send and
the browser showed a navigation error. A fresh H1 admission check rejected
that unlisted host with `h1_active_target_not_bounty_eligible`.

No AI Assistant control was clicked or called. No signup form was filled, no
Terms of Service was accepted, no account was created, and no target write was
sent. The browser session was closed and its generated snapshot was removed.
