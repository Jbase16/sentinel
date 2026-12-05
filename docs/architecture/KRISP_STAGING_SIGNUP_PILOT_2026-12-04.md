# Krisp HackerOne staging signup pilot — 2026-12-04

This record separates an initial **live-observed, read-only signup-path check**
from a later user-approved Alice signup attempt. That attempt did not prove an
account. The authenticated HackerOne API showed the open `krisp` program and admitted the
exact staging URL `https://stage.app.krisp.ai/sign-up` under the program's
explicit instruction to register a `@wearehackerone.com` account on staging
before verifying a finding on production. Current digests were:

| Source | SHA-256 |
| --- | --- |
| Program conduct and submission state | `db80f27018e86716c1083418485fbbf244158d07f54f4d80dcacbd44ab2346c7` |
| Structured scope | `1af4667d46b80a796b1e796e0ff42612a6c96822558f9bb6039307ffe9c1276b` |
| Typed exclusions | `2b74cf2371c0ac96d63a3507b865ebcbb72f249471c3558b9579d7ba53d7e337` |
| Staging origin review | `685fd3a2c267318438d2d0a6217be7620a80c452f71c42ea7a354baf57793dfb` |

The review had no report hold. The current Foundry vault had three owned
HackerOne-alias personas whose local parts match the authenticated researcher
handle, but no Krisp account-creation audit or stored Krisp recipe.

| Observation | Sent target requests | Result |
| --- | ---: | --- |
| Direct GET | 1 | `/sign-up` returned 200 with a 1,788-byte JavaScript shell. |
| Rendered browser | 24 | Same-origin GETs loaded the signup page and its first-party scripts, CSS, translation, and icon. The browser route paced requests at least one second apart, below the policy's five-per-second automation ceiling. |

All **25 observed sent requests** were stage-origin GETs with the
credential-bound `X-HackerOne-Research` header. The rendered browser blocked
four off-origin attempts (Sentry and the cookie consent CDN) and one font
request before send. It blocked non-GET methods, WebSockets, beacons, and
service-worker registration. It sent no account-creation or API write.

The current page displayed `Continue with email` with
`data-test-id="continueWithEmail"`, a `name@company.com` email field, and
`Sign up` with `data-test-id="signUpButton"`. These match the reviewed
Krisp staging recipe's pre-submit selectors. The page states that continuing
agrees to the [Krisp Terms of Use](https://krisp.ai/terms-of-use/) and
[Privacy Policy](https://krisp.ai/privacy-policy/) and says it is protected by
reCAPTCHA. The Terms of Use page was dated March 4, 2026 and the Privacy
Policy November 30, 2026 when read. No `verifyForm` state was observed during
the initial check because the signup button was not pressed then. The later
attempt is recorded below.

Local production-path changes after this observation bind the exact Krisp
recipe and current H1 researcher identity to the generic H1 signup attempt
ledger. A completed browser replay now remains `unverified` with a counted
submitted attempt until a separately reviewed, same-session identity check
succeeds. The focused Krisp and generic H1 tests passed on the changed tree;
this local test result does not attest to a live signup or identity proof.

## Local launch preparation

On December 4, a fresh authenticated H1 API fetch returned the same four
digests above, an open submission state, no report hold, and current admission
for both `/sign-up` and `/verify`. The saved reviewed recipe is
`eb1fad5bd6a349b8b896dbe41acfbc12`. Its exact review token and marker are
bound in approved envelope `e41f46dc19c14d16a1a5648936c63b98`, which
allows only the Krisp staging origin and signup workflow for two existing,
distinct H1 alias personas: Alice `674e8fe79ac842329806fc3a23816433`
and Bob `e1ba181c750148ba9f9195213faec31c`. The envelope permits two
account attempts and expires at `2026-12-05T10:51:48Z`. The production
recipe-review route returned the same marker and exact recipe token. The Krisp
attempt audit remained empty. These were local store writes and H1 API reads;
no new Krisp target request, browser launch, or signup submit occurred.

At this checkpoint the listener on `127.0.0.1:8765` was running from the root
checkout, while the reviewed code was in `.worktrees/authority-conservation`.
The native app was not running. A live proof must bind the rebuilt native app
and backend to the reviewed worktree; the app's Auto backend selection favors
the root checkout and therefore does not establish that binding by itself.

## Alice live attempt and post-submit uncertainty

The user explicitly approved Krisp Terms acceptance for two owned H1 alias
test accounts. An isolated worktree backend on `127.0.0.1:8766` returned an
authenticated `200` from `/v1/ping` and accepted the rebuilt native bridge.
The native app's debug dylib SHA-256 was
`67dff52785dbe230940ae7b6e0f99469cd5f7e5c02d3f236efab25c98695c5ff`.
The first and only signup job was Alice
`17fe594f4274403482a0a1132d6433e5`. It executed five recipe steps,
including the marked Sign up click, and then failed the expected `/verify`
navigation observation: the browser remained on `/sign-up`. The local account
audit contains `reserved` followed by `submitted_unverified` for that job.
There was no challenge-bus entry or retained pending window under that build.
No authenticated identity proof, vault `success`, independent no-account
determination, or audit correction was recorded. Bob was not started.

The native bridge log proves the click command and repeated current-URL reads,
but the signup path did not enable WebKit request/response capture. The exact
signup POST count, URL, response, and whether an account was created remain
unknown; the submitted attempt therefore stays counted. A later, separate
read-only analysis sent two more admitted same-origin target GETs with the H1
research header: `/sign-up` returned `200` (1,788 bytes), and
`/assets/index-PhUvJ2lI.js` returned `200` (5,958,312 bytes). Four further
admitted, one-second-paced first-party JavaScript GETs returned `200`:
`/assets/index-opILQgqC.js` (14,321 bytes),
`/assets/index-DSwLStBH.js` (4,922 bytes),
`/assets/index-Yo4nKs6r.js` (5,531 bytes), and
`/assets/index-DQh9Oq0U.js` (876 bytes). These six read-only GETs are
separate from the initial 25 GETs and Alice's uncaptured native traffic.
The public bundle's stage runtime points
its email signup client to `https://stage.api.krisp.ai/v2/`, with candidate
POST paths `auth/email/web-sign-up` and `auth/web-sign-up/enterprise/`.
The first native signup fence allowed only `stage.app.krisp.ai`; it would block
the staging API origin. This is a code-backed explanation for the unchanged
page, **not** a captured API POST or response.

The H1 API separately admitted both staging API candidate paths under eligible
`*.krisp.ai` scope. Its API-origin marker was
`h1_active_review_sha256:1bcf32672d7e89eb6a8cd2725774f0f4f31824bff684d31e163f10adce5a56b1`,
distinct from the app-origin marker above. The later local Krisp v6 change
requires both current markers and both exact origins in the signed signup
contract, then rechecks both before the submit click. That local change has
focused tests but no second live submission at this checkpoint.

The cached first-party index bundle also refers to a `GET /user/profile/2`
through its stage API `/v2` client. Its auth helper reads the `auth` local
storage key and sets a Bearer header; its profile consumer reads
`data.email`. Those are static client-code observations, not an observed
authenticated response. The local pending-window verifier now reviews the
exact stage API identity URL, requires an anonymous `401` or `403` followed
by a Bearer-only `200` with the owned account email, and keeps the account
unverified otherwise. No live Krisp identity proof has occurred.

The current H1 program text says, “Please use a rate limit of 5 requests per
second when using automation.” Explicit Sentinel reads above were paced at
one per second. WebKit's prior native page/resource request timing was not
captured, so that prior click does not establish compliance for every browser
subresource. Future native traffic must be measured against this limit.

## Fresh v6 read-only preflight

A fresh authenticated H1 review returned unchanged app/API markers, then a
new v6 recipe `bd275cc033684af79e4bab356a64562f` and signed two-origin
envelope `0bc4115b9ef84a6ab8585fbf0853a1e5` were stored locally for the
two existing owned aliases. The isolated worktree backend ran on port 8766
and the native app debug dylib was `4044d09a36183e852f04013da602806707e70821bf932a73a21c659d8810ab39`.
The authenticated recipe review returned both current H1 markers. One
read-only preflight opened a two-origin fenced native window, explicitly
navigated to `/sign-up`, expanded the email form, observed the email field,
and attempted to close the window. It did not fill an address or press Sign
up. Its result was `page_preflight=observed_form`, no visible error markers,
and `recaptcha_readiness=unobserved`: no Enterprise script, iframe, or
`grecaptcha.enterprise.execute` was present before submit. This is consistent
with lazy challenge loading; it is not evidence the challenge would succeed.
The preflight did not capture WebKit subresource request counts or statuses.
The later audit check still showed Alice `reserved` then
`submitted_unverified`, and no Bob audit records.

One additional admitted, H1-attributed GET fetched the current
`/assets/AuthScreen-DpwqDouP.js` chunk: `200`, 14,351 bytes, SHA-256
`b53c9dbe650fa7233846ba3afb841188b48bc196076e5842cbaef7512a7600c5`.
The current first-party chunk calls `Qt("send_email")` for reCAPTCHA before
`K.emailAuth(...)`, then routes to `/verify`; it does not call
`validateEmail`. This is the seventh separately paced read-only GET after
Alice, in addition to the initial 25 GETs. The local metadata-only fetch/XHR
hook added after this preflight has focused tests and an isolated native
build, but no live invocation yet. Its observations are page API diagnostics
kept in the current process's job state; they are neither durable wire
receipts nor proof that an unobserved POST was never sent.

## Bob one-time submit and challenge failure

After the metadata hook and its duplicate-call fix passed focused tests and
independent review, an isolated native app rebuilt at
`/tmp/sentinel-h1-wire-final-build/Build/Products/Debug/SentinelForge.app`
had debug dylib SHA-256
`c5431af5dca57a16c6db0c026ac60472de97378ab2508cd08d4385d9bd8a88b5`.
It connected to the worktree backend on port 8766. A fresh authenticated
recipe review returned the same app/API H1 markers, and a second read-only
preflight returned `observed_form`, `wire_hook_ready=true`, and
`recaptcha_readiness=unobserved`. Bob's vault audit was empty at that point.

The single user-approved Bob signup job
`73a0f2bda0e349dfb7b99e6040d844d7` reserved attempt
`d8b312c37f6a4aeea4e0cfda8f501edc`, then recorded
`submitted_unverified` before the marked Sign up click. It executed five
recipe steps. The following observation failed because the page remained on
`/sign-up` instead of moving to `/verify`; the job is `unverified` and the
native window is retained for inspection. The installed page-level fetch/XHR
hook reported `not_observed` for the two exact candidate signup POST URLs.
This means only that its page API wrappers recorded no matching invocation;
it does **not** establish zero wire POSTs or that no account was created.
The hook snapshot lives in the current backend process's job state, not in
the durable vault ledger.

Read-only accessibility inspection of the retained native window showed
`ReCaptcha timed out` and the browser's message: “Could not connect to the
reCAPTCHA service. Please check your internet connection and reload to get a
reCAPTCHA challenge.” No reload, second click, email code, account
verification request, or further signup submit was made. The current
first-party AuthScreen chunk places reCAPTCHA `send_email` execution before
`emailAuth`, so this visible error is consistent with the missing page API
signup observation; it is not a captured HTTP response. The native run made
one explicit stage-app navigation for preflight and one for Bob's replay;
WebKit subresource counts/statuses and exact signup wire POST count were not
captured. The final audit check showed Alice and Bob each at `reserved` then
`submitted_unverified`, with zero verified Krisp account successes. Both
attempts remain counted and no further account submit is authorized in this
two-persona pilot.

## Isolated no-submit reCAPTCHA dependency probe

After Bob's visible `ReCaptcha timed out` and service-connection error, a
separate native app/backend/data directory preserved his pending window. A
new signed, probe-only envelope with zero account budget bound the unchanged
current H1 app/API review markers and the SHA-256 of the public staging site
key observed in the first-party `index-PhUvJ2lI.js` bundle (bundle SHA-256
`e226d112279c030b3d1601b641b942f37ea2169110f5d0142d3306a659b3bdc7`).
The route re-read that envelope and refreshed both H1 admissions immediately
before its one claimed native navigation. One-use receipt
`20e5cb5a977b3207ee740977b1fb2062` records one navigation, one Google
loader, and one `execute('send_email')`; the returned challenge token was
discarded without calling Krisp email authentication or clicking Sign up.

With the existing script-only Google exception, the loader reported `loaded`
and `grecaptcha.enterprise.ready()` reported `ready`, but `execute` remained
pending at the 23-second observation limit. The bounded diagnostic observed
the Google Enterprise script path, a gstatic release script, and an attempted
`https://www.google.com/recaptcha/enterprise/anchor` iframe. These are
resource-path observations, not response receipts. The page-level signup
POST hook reported `not_observed`; it cannot prove that no wire POST occurred.
The probe reserved no account attempt. It made one explicit native navigation
to the staging signup URL. WebKit's first-party and Google subresource request
counts, statuses, and per-second timing were not captured. The current rule
allows only the two Google script paths, so the observed anchor iframe is a
specific candidate for a narrowly scoped child-document exception. Lockdown
Mode is also enabled in this WebKit profile and remains a separate plausible
cause of challenge failure until isolated evidence distinguishes it.

The native resource rule was then changed only to admit
`https://www.google.com/recaptcha/enterprise/anchor` as a
`child-document` when the top page is the exact staging `/sign-up` URL.
Its URL, top-page, host, path, and resource-type positive/negative tests
passed, as did native rule compilation. A second isolated app build had
debug dylib SHA-256
`bf89b58ec4df866ef92abd5de86baf44147e1c870204911f9b1430343ca1d7d8`.
A new signed, one-use envelope and receipt
`eeef8793ed0d01527fac5998a07a2dc4` repeated the same no-submit probe
with unchanged H1 app/API markers. Google loader and `ready()` again
succeeded, and `execute('send_email')` **resolved** within the 23-second
window. The diagnostic observed the anchor iframe and a performance resource
entry for that path, along with the same Enterprise and gstatic script
families. The challenge token was discarded; no signup button, email
authentication API call, or account attempt was initiated by the probe.
The page-level signup POST hook again reported `not_observed`, with its
known partial-coverage limit. This before/after phase change supports the
anchor block as a product-path cause of Bob's timeout, but does not establish
that it was the sole cause or that a complete signup would now work.

Across the two probes, Sentinel issued exactly two explicit staging-page
navigations, one per signed receipt, and no explicit staging API request.
WebKit's dependent staging and Google resource counts/statuses/timing were
not captured. Krisp's HackerOne conduct limit remains five requests per
second for automation, so these observations do not establish that every
WebKit subresource burst met that limit. Alice and Bob's vault states remain
`reserved` then `submitted_unverified`, with no verified account proof;
neither account submit was repeated.

The final local vault re-read confirmed both personas still have exactly
`reserved` then `submitted_unverified` and zero active Krisp account
successes. Bob's original backend job remained `unverified` with a pending
native window; Alice's durable audit remains, while her earlier in-memory
job is unavailable after its backend restart.

At a later 2026-12-04 native VAL preflight, the previously retained Bob app
and backend processes on port 8766 were no longer running. Their exit cause
was not established; the VAL runner did not stop them. Bob's pending native
window and in-memory job therefore cannot be used for same-session account
verification. The durable Alice/Bob audit records remain counted and
`submitted_unverified`.

A later read-only account-state check found no Krisp message dated since
December 1 in any of the three connected Gmail accounts, including Spam and
Trash. Exact-alias searches also found no Krisp message; an unrelated
forwarded message showed that at least Alice's alias has routed to the main
mailbox. The first page of iCloud Inbox and Junk searches had no match, but
those searches were not paginated to completion. Missing mail does not prove
that Krisp created no account. The live vault still shows two counted
`submitted_unverified` attempts, zero verified Krisp successes, and no
evidence-backed correction. The service-wide two-attempt budget therefore
refuses another submit for these or other alias personas. No new Krisp
request or signup submit was sent in this check.
