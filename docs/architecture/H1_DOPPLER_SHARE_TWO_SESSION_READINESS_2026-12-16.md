# Doppler Share two-session effect readiness, 2026-12-16

Status: **completed as a live-observed replay denial on `e92902c`**. See the
[live result](H1_DOPPLER_SHARE_TWO_SESSION_LIVE_2026-12-16.md). The `44ed188`
source passed focused tests and owned VAL acceptance; the revised v3 usage
controls passed 221 Share tests and the repository security gate. Sentinel commit
`75a220b9dc7c38c283a7041dfde1d8a9c399f0d7`
adds a fresh one-share creation stage and a four-request, two-session effect
stage. Commit `60eaafd045bee7f95c051ea176db108440e13fc5` also requires
the first read to report that its requested single view is exhausted before
the second POST. Neither change sent a new Doppler Share target request. The
prior live receipt remains `replay_inconclusive`; no bounty finding, report,
or cleanup verification has been promoted.

## Why the next trial differs

The [December 16 live record](H1_DOPPLER_SHARE_LIVE_EFFECT_2026-12-16.md)
proved one owned canary read. The first response omitted the refreshed CSRF
value expected by the original replay route. A later fresh-homepage replay
returned an expired-or-nonexistent HTML page, but its CSRF/session and one-view
causes were not isolated.

The new route opens two independent clients and prepares their receive forms
and CSRF tokens before either reads the share: **GET A, GET B, POST A, POST B**
to the same privately held, exact-scope link. It requires distinct cookies and
CSRF values, the reviewed page contract on both GETs, and independent
decryption of the first POST to the locally generated canary before POST B.
The first response must also return `success=true` and the exact observed
`views_left` exhaustion signal; otherwise the route stops before POST B. A
second successful read without that first-view condition would not isolate a
one-view control failure.

The effect route also requires distinct, nonempty Cookie headers on the two
planned POST requests, then refuses if the actual dispatch builds different
Cookie headers. Different cookie-jar contents alone cannot establish that the
target receives two distinct sessions; a cookie scoped away from the Share
path is insufficient.

The second response is classified as repeated owned access, an exact observed
denial, or inconclusive. A denial page does not establish which internal check
rejected the request. All results keep `finding_authority=false`,
`promotion_authority=false`, and `cleanup_verified=false`.

The additive v3 creation route needs the completed v2 creation receipt, with
no elapsed-time wait for a separate synthetic share. It has a new reviewed
profile, signed workflow, and durable one-use fingerprint; it can create at most one new
synthetic encrypted share with one requested view and one requested day. The
effect route binds that new capture and its signed creation envelope to a
current HackerOne review and a separate exact-origin signed effect workflow.
It checks the current program before each of at most four application
requests, with a shared one-second pacer, verified TLS, bounded responses,
no redirects or retries, and no other target URL. The link, fragment,
ciphertext, canary, and response bodies stay in private custody. Cookies and
CSRF values are used in memory and are not retained; public receipts contain
redacted references and dispatch order.

## Local and retained-response proof

The final Share partition passed **140 tests** after both the storage-capacity
and first-view-exhaustion negative cases.
The repository security gate passed: no new prohibited calls or hardcoded
secret patterns, Python syntax passed for 511 files, and no new Bandit or Ruff
findings relative to the recorded baselines. The final tracked implementation
worktree was clean at `60eaafd`.

The `44ed1887cc01a0223bbd36d7026f7a58eeaa1747` follow-on Share
partition passed **221 tests**. Its security gate passed with no new
prohibited calls, hardcoded secret patterns, Bandit findings, or Ruff findings;
Python syntax passed for 512 files. These are focused checks, not a new
two-session target observation.

A read-only check of retained private December 16 responses found two
different CSRF values under the same strict receive-page contract. The actual
first response was HTTP 200, `success=true`, and decrypted to the owned
canary without a refreshed CSRF field. The later retained HTML response
matched the exact denial-page classifier. The retained first response also
matched the new exact exhaustion signal. These are local interpretations of
already captured traffic, not a new two-session live observation.

At `91a6307`, the private response store permitted eight active diagnostics.
Independent review found that the six retained December 16 diagnostics left
too little room for a new create response and four effect responses. That
source also waited 24 hours after the completed v2 creation receipt. The
receipt completed at `2026-12-17T00:58:02.916613Z`; the old wait would have
ended at `2026-12-18T00:58:02.916613Z`. Under the old eight-slot limit, five
slots would have become available after approximately
`2026-12-18T01:13:00Z` (December 17, 5:13 p.m. Pacific), assuming no new
diagnostics. These were Sentinel usage and evidence-custody controls, not
HackerOne or Doppler policy or proof of target expiry or cleanup.

The revised v3 contract keeps the completed-v2 receipt prerequisite but does
not wait for its requested one-day expiry. The response diagnostic store alone
has a bounded 16-entry capacity; private capture and pending-payload stores
retain their eight-entry limits. Six retained diagnostics plus the five
planned new responses fit within 16. A locked preflight still requires room
for all five before v3 creation reaches HackerOne or the target, and rechecks
four free slots before the effect. Diagnostics retain their 24-hour lifetime.
An isolated check against the existing Share data root confirmed the completed
v2 receipt and five available response slots under the revised bound, without
making a Share application request.

The port 8766 Doppler account-pilot backend used a separate **account** data
root and was stopped after its current-build evidence. The next Share run
needs a dedicated backend with the existing
`/Users/jason/.sentinelforge/pilots/doppler-share-discovery-20261204-t1`
root so it can load the v2 creation receipt. Keep that root free of concurrent
Share diagnostic writers between the five-slot create preflight and four-slot
effect preflight; the capacity checks do not reserve slots across stages.
An actual `60eaafd` backend started on loopback port 8770 with that Share
root returned authenticated `200 ready` health and HTTP 200 for both mounted
v3 creation and two-session effect profiles. Direct checks against the same
root returned `doppler_trial_prior_v2_share_wait` and
`doppler_private_response_limit` for the required five slots. This local
smoke sent no Doppler target request; the backend was stopped afterward.

The follow-on trial router has an authenticated homepage preflight route for
the next attempt. Its separate signed workflow is returned by `profile-v3`.
The local API call dispatches only one admitted, paced, TLS-verified target
`GET /`, capped at 16 KiB. It stores the bounded response in a separate 0600
private diagnostic root before checking the strict form contract, then writes
a nonpromoting fixed one-shot receipt bound to the v3 trial profile. The route
requires the completed v2 creation receipt and five free create/effect
diagnostic slots before any HackerOne or target request. A changed form
leaves a terminal receipt and private diagnostic; it does not create a share.
The separate root preserves all five available slots needed by v3 creation
and the four-response effect sequence. The route and strict receipt shapes
have focused positive and negative tests; no new Doppler Share traffic has
been sent through this preflight.

The v3 create route waits at least one second after a completed or
GET-dispatched aborted preflight receipt before its own homepage GET. An
unsettled preflight receipt refuses creation before HackerOne or target
traffic; a proved no-dispatch abort does not become a new create prerequisite.

The read-only `scripts/verify_h1_doppler_share_two_session.py` can recheck a
completed effect against its retained private capture and four diagnostics
before their retention periods end. It recomputes the owned first canary,
exhausted-view signal, replay classification, and receipt bindings and emits
only redacted references, hashes, and status. It cannot independently prove
the wire sessions or request order because those request details are not
retained. A positive replay still requires separate reporting review.

A fresh authenticated HackerOne API review at
`2026-12-17T05:28:59.955910Z` found the Doppler program open, the retained
owned Share link admitted, the same active-review marker, `report_hold=false`,
and zero reviewed report prohibitions. This was a read-only review with no
Share target request; scope must be checked again for the next live run.
A second read-only conduct review at `2026-12-17T05:58:56.538955Z`
confirmed the exact `share.doppler.com` URL asset is bounty eligible for
access to shared secrets or bypass of secret-access controls. The program
rules prohibit brute force, spam, disruption, privacy violations, social
engineering, and unowned-account interaction; they give no numerical rate
limit or blanket automation ban. The planned one homepage preflight GET,
create GET and POST, and four effect requests total **seven** bounded target
requests with one synthetic share and no retry. The current reviewed rules
show no concrete conflict with that sequence. A positive replay would still
need detailed reproduction and supporting validation material, impact
review, and a separate reporting decision. The rules and scope must be
refreshed at dispatch time.

An actual `44ed188` backend using the existing Share data root on loopback
port 8770 returned authenticated HTTP 200 `ready`, HTTP 200 for the v3 and
two-session profiles, and a mounted homepage-preflight route in OpenAPI. The
smoke made no HackerOne or Share target request, created no v3/preflight
receipt, and left the six existing response diagnostics unchanged. The
backend was stopped afterward. On the same source, owned VAL URL-to-report
acceptance passed one ordinary Scan case and seven native cases with clean
terminal cleanup; that lab result does not prove the external Share effect.
A separate `44ed188` S26 run also passed its secure and vulnerable owned
HTTPS one-use twins with target-side ledgers and clean independent cleanup.
It exercises the mounted anonymous one-use route, not this Doppler-specific
two-session route.

## Planned live gate, completed on `e92902c`

The procedure below is retained as the pre-run plan; its observed outcome is
recorded at the end of this section and in the linked live record.

After the revised source passes focused and exact-build checks, verify the
completed v2 receipt and diagnostic capacity, then obtain a new current
authenticated HackerOne program/scope review. Sign the separate exact-origin
homepage preflight workflow and run its one bounded target GET and strict page-profile
check before the one-use v3 route; a changed form then does not spend the
create receipt. Then sign separate, exact-origin v3 create and two-session
effect envelopes and run one v3 create followed promptly by one effect
against its privately captured synthetic share. Preserve both receipts and
all four private responses, verify the owned canary and second-response
classification,
and record any later exact-link access-unavailability observation separately.
The target exposes no reviewed storage-deletion witness for an anonymous
share, so `cleanup_verified` remains false even if an expired-link denial is
observed. A repeated canary would require separate impact and reporting
review; a denial or inconclusive result is an honest no-finding stop. No
report is submitted by these routes.

The prior v2 capture remains locally loadable for 36 hours after creation,
approximately until December 18, 4:58 a.m. Pacific. Its first-response
diagnostic has a 24-hour retention and will age out near the five-slot
opening. Any later exact-link access observation for that prior share must
bind to its completed creation receipt and retained capture, not require the
expired raw response diagnostic. The existing receipt, response hash, and
redacted live summary remain the historical first-read evidence.

The current-source trial completed the planned homepage preflight, synthetic
creation, and four-request two-session route. It observed a first owned-canary
read and a second-session denial, with no finding or report promoted. The
separate [live record](H1_DOPPLER_SHARE_TWO_SESSION_LIVE_2026-12-16.md)
contains the bounded request counts, independent retained-response check,
source-specific owned VAL result, and private-link logging remediation.
