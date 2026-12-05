# Northern.tech Mender staging pilot — 2026-12-04 UTC

This is a live-observed, read-only signup-surface pilot for the open HackerOne
program `northerntechhq`. It has not created an account, verified an identity,
run an active vulnerability experiment, or produced a report. The only
application origin visited was `https://staging.hosted.mender.io`.

## Authority and build

| Item | Observed value |
| --- | --- |
| H1 program policy digest | `2c0f62921ba6f63c97370b0b8f1ddd27cb85c757da546c4a46a88b986202757f` |
| H1 structured scope digest | `57f39fa43e54874abc06a2fc2d26e3c5e4d053e50da4c79ce3e9729d2a7d576b` |
| H1 category exclusions digest | `69830425b527c140f72ad8c058788053101bb6e7884ab203492332f58de4bc35` |
| Combined active-review digest | `b572480b47a1c9573bbf507df763c1f2b9b31dee84e31cacfc6b4a77c30fd951` |
| Program state and HTTP asset | Open; bounty-eligible `staging.hosted.mender.io` URL asset |
| Explicit excluded production URL | `https://hosted.mender.io` |
| Report eligibility | Held for 10 current report-category exclusions; no report decision was made |
| Git base | `97775c5c5684860e49a1ca89e790e0dd21f97065`; worktree dirty |
| Native code-bearing dylib SHA-256 | `32b67b1cbde44e9f1ad8fffd914cbcbed39160e6b14132a389e0acf17cd734df` |

The current H1 program text directs testing on staging with a HackerOne email
alias, says not to test production, and says researchers **should** add a
header such as `X-HackerOne-Research` with their H1 username. The pilot sent
that header on all six direct HTTP GETs and on the two native main-frame
navigations. WebKit subresources are not proven to inherit the main-frame
header. The separately controlled browser observation set the header on its
allowed requests. No username or header value is retained here.

Each observation fetched a fresh H1 program, scope, and exclusions snapshot,
matched the digests above, and used a separately signed, exact-origin,
navigation-only envelope. The direct sender used `H1ActiveSnapshot.admit`, a
one-request `PolicyExecutor` budget, and a Merkle provenance sink per request.
The native observations installed exact-origin WebKit resource rules before
navigation and counted one page-load **action** each. No signup recipe was
used for observation, since a navigation-only Foundry signup recipe would
incorrectly audit account success.

## Traffic and observations

| Observation | Result | Count that is actually known | Private receipt SHA-256 | Capsule SHA-256 |
| --- | --- | --- | --- | --- |
| Direct GET `/` | HTTP 301 to admitted same-origin `/ui/`; 162 response bytes; no redirect followed | 1 HTTP GET | `f991b6bdbab7a2bae691b9f4398534e7cf7eda0d6fe83e49146acab38094aa66` | `91418dc356bbb6bd0b5710db5ae92e168fe8930a8dfdea87341b9585d7be9190` |
| Direct GET `/ui/` | HTTP 200 HTML; 839 response bytes; no redirect followed | 1 HTTP GET | `7713ad24fbca7179f97483496f5f6ff519708cb82b1e146da67b02fac11d3964` | `73ecbc8a368459f99ba252c7d203edb636170d9d561ab4f52c30bedc939956fa` |
| Native rendered `/ui/` | Login view; 11 visible controls; same-origin signup anchor resolved locally to `/ui/signup`; no terms or CAPTCHA text marker | 1 page-load action; 3 unique same-origin script URLs observed | `9a09768ffa4633dcfa397c433c2decd75e88fdca28af4adcaab4ec56e7b6471f` | `854a04534df4a48a55614711472d8f219f1881c6bd46ddec38b297b932032f8d` |
| Native rendered `/ui/signup` | 14 visible controls, including one text input and two password inputs; terms marker present; no CAPTCHA, email-verification, or completion marker | 1 page-load action; 2 unique same-origin script URLs observed | `7c8047be8cf662aa50fcaf67372a03d9d6d9b8b2f0ddf780787aafce199f7fda` | `65ae6713e0bd885ba6cfcf8f126b55a1a677e1f795b7783cb8b7b326e6c1b460` |
| Bounded browser form observation `/ui/signup` | Exact form structure below; no fill, click, or submit | 8 admitted same-origin GETs, all HTTP 200; hard cap 20; zero off-origin or non-GET requests sent | `965292cbc88e82127b46643212d6b75ca4dc8d437d8ebad9ac66078250eea027` | Not a native or policy-executor capsule |
| Bounded browser script-path observation `/ui/signup` | First-party scripts `/ui/main.min.js`, `/ui/env.js`, and `/ui/@sentry/react.min.js`; one off-origin request blocked before send | 8 admitted same-origin GETs, all HTTP 200; hard cap 12 | `0b59387b3aa950be68761a80a282757461085a9cef4066f9a4d1d174879ecdd3` | Not a native or policy-executor capsule |
| Direct GET `/ui/signup` | HTTP 200 HTML; 839 bytes; exposed `/ui/env.js` as shell script | 1 HTTP GET | `b0a9373dbbf1c093bebda35f435cc225a76cf92289fea1268dc5a1ca2378227c` | `e0991aaa71eaad99073ea50390f562d846a35481e69428a8985d79efa7a9566b` |
| Direct GET `/ui/env.js` | HTTP 200 JavaScript; 933 bytes; no own-user endpoint hint found | 1 HTTP GET | `cca846ec68b5801cb8cb2ad83069d9ac9305cde7eef081029e11a46936fea9c7` | `6231daf6af20c9a87c50e18281e716280f1b17f54d5e8630a7f171d11aee0a24` |
| Direct GET `/ui/main.min.js` | HTTP 200 JavaScript; read first 2 MiB of declared 3,797,177 bytes, then closed stream | 1 HTTP GET | `9023e80541f451484add5ca5b0866e3317bdd02b0d661135f19bd4200504d1da` | `55dc96b12e4f68d5f0346d3139253e32522ce379545796de79b10da43bfa86b1` |
| Direct Range GET `/ui/main.min.js` | HTTP 206 for exact remaining bytes `2097152-3797176/3797177`; found own-user path fragments in memory | 1 HTTP GET | `7e046f06f4bab8ee1d001e90a72dccc7e05a48f5113e3dcded6b8ce52f168916` | `3a007942c896292364a715df1e5516a36694b26f6681abf7de239b223e1f5cb4` |

The eight Merkle capsules and ten sanitized receipts are owner-only files under
`~/.sentinelforge/pilots/mender-stage-20261204/`. The native bridge does not
expose a complete HTTP subresource count, so the two native page loads cannot
be converted to an exact network-request total. The observed script-URL counts
are neither total resource counts nor proof that every reference was fetched.
The bounded browser observation counted eight actual routed GETs: one document,
three scripts, one stylesheet, two fonts, and one other resource. Its Resource
Timing count was eight. **Twenty-two** explicit HTTP GETs are counted across
the direct sender and two bounded browser observations, plus two native page
loads whose underlying request count is unknown. Static script bytes were
scanned in memory; no bundle or raw page body was saved in the repository.

## Signup form and account plan

The browser-observed form has `input#email[name="email"][type="text"]`,
`input#password[name="password"][type="password"]`, and
`input#password_confirmation[name="password_confirmation"][type="password"]`.
The password inputs have HTML `required=true`; the email input carries an
`Email *` placeholder but HTML `required=false`. One `Sign up` submit button
was disabled while the form was empty. No checkbox was present among the three
inputs. The exact public terms and privacy links are
`https://northern.tech/legal/hosted-mender-agreement-northern-tech-as.pdf` and
`https://northern.tech/legal/privacy-policy`. They open a new tab outside this
pilot's admitted application origin; neither link was clicked.
The rendered page had no observed CAPTCHA or completion cue before submission.
The DOM form method appeared as GET, but JavaScript may own the actual signup
request; this record does not infer the submit transport.

For Alice, the proposed Foundry recipe uses a fresh H1 review and a signed
envelope binding `northerntechhq`, the current review marker, the exact staging
origin, the reviewed recipe, the effective linked H1 username for the
attribution header, and the selected owned vault persona. It starts with an
exact `/ui/signup` NAVIGATE, waits for the email field, fills email and both
password fields from that persona, pauses at an explicit human terms decision,
and only then enables a bounded reviewed submit action. No legal link is
opened by this stage-only recipe. A post-submit observation must record the
actual page or response state without credentials; the job remains unverified
until independent account evidence exists. The existing two distinct owned
H1-alias personas have one available `mender_staging_signup` slot each under a
per-persona cap of one; their identifiers and addresses are not included
here. Bob is held until Alice is verified. A completed click sequence, an HTTP
202, or a native window alone is not account proof.

The visible three-field form does not establish the full trial flow. Mender's
[trial-organization API reference](https://docs.mender.io/api/create-trial-account/)
documents `POST /api/management/v2/tenantadm/tenants/trial`, a possible
organization and plan step, and a `g-recaptcha-response` field. It documents
202 accepted, 401 reCAPTCHA failure, and 409 duplicate email outcomes. The
observed staging form has no CAPTCHA marker before submission. The stage app
may show another step, an interactive challenge, or a failure only after the
first submit; no current evidence proves this form directly calls that API.
The recipe must stop at an observed challenge and must not solve or bypass it.

Mender's [Hosted release notes](https://docs.mender.io/release-information/release-notes-changelog/hosted-mender)
describe email verification for multitenant installations; its API references
document [starting](https://staging.docs.mender.io/api/initiate-email-verification-request/)
and [completing](https://staging.docs.mender.io/api/complete-email-verification/)
email verification. After Alice submits, inspect the observed stage flow and
owned alias mailbox for a verification message before deciding whether those
steps apply. Treat an email send, an accepted trial request, and account
creation as distinct states. No verification email has been observed in this
pilot.

The current identity gate binds a retained native session to an anonymous
HTTP 401/403 control followed by an own-user email read, with an exact
vault-persona match before a signup is counted as verified. [Mender's own API reference](https://docs.mender.io/api/show-own-user-data/)
documents `GET /api/management/v1/useradm/users/me` with an `email` response
field, so this remains a **candidate** post-login identity URL until observed
on staging. [Mender's API guide](https://docs.mender.io/server-integration/using-the-apis)
says it needs a JWT Authorization header. The reviewed Mender mode now reads
the app JWT only inside the locked native WebKit window for the credentialed
GET; the token is not returned to Python. The verifier has a two-request
policy budget and a redacted provenance capsule. The route and bridge policy
passed focused tests and a native build; the earlier pending-window rekey
passed an isolated native loopback smoke before this differential was added.
The deployed stage JWT behavior and exact
post-submit success marker remain unobserved.

Foundry's new signup-review route refreshed the current H1 snapshot for the
stored Mender recipe on 2026-12-04 and returned a matching review marker and
server-computed recipe token without contacting the staging target. The UI
can sign that recipe and selected H1 alias personas into an exact envelope.
The next pilot step is Alice's submitted signup and same-session identity read,
then Bob's independent identity read and distinct-session check before a
two-principal experiment. Signup submission awaits the human acceptance of
the staging service terms; this record does not authorize additional target
traffic by itself.

This pilot expands observed target traffic through explicitly admitted staging
reads. It does not expand offensive capability or execution authority and did
not exercise account creation or vulnerability proof.
