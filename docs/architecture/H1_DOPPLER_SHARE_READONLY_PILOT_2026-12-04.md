# Doppler Share read-only pilot, 2026-12-04

Status: **live-observed discovery only**. No share was created, viewed, replayed,
or submitted. This record does not claim a vulnerability or a report candidate.

## Authority and conduct

The authenticated HackerOne `doppler` program was open and accepted submissions
at the time of each active recheck. The bounty-eligible `URL` asset
`share.doppler.com` limits bounty eligibility to access to shared secrets or a
bypass of secret access controls. Its instruction excludes CAPTCHA and rate
limiting reports. The program policy limits researcher-created accounts to
three, requires the HackerOne alias format for test accounts, and prohibits
activity that could disrupt service. It did not specify a numeric request rate
in the policy inspected for this pass. This read-only pass used no account and
sent no state-changing request.

The H1 scope digest was
`f57d182dae7cfbc211e4a6ae32ac4ea1deebb16bac0befb366b41a6ed1913373`;
program digest was
`a1db5b53d5cd5a7d212aa6a5f03d83d28712e76d24fe46eb79362e3acc42a66d`;
report-category exclusion digest was
`2f103c8d6aa5649bd20fb8256bbe48d43be7daca0a877929839ea23eaf29daf6`.
The signed active review marker was
`h1_active_review_sha256:a8d1c6b094e1c256d522bac8500c3cbeed43a40a59edb968ef96a148d7bb8cd4`.
The complete H1 DTO still contains the out-of-scope `OTHER` record for
`https://github.com/DopplerHQ/awesome-bots`, with the exact instruction
"This is a public collection of resources maintained by the community."
The reviewed HTTP exception for that disjoint record is bound into the active
review marker. It does not grant GitHub traffic. Independent review cleared
that exact admission code and its focused tests before any Doppler target GET.

Each GET used a signed Foundry envelope with the exact whitespace-delimited H1
review marker, current H1 recheck, production H1 URL admission, a same-origin
egress preflight, TLS verification, a 20-second timeout, no redirect following,
and a 256 KiB response cap. Asset GETs used the shared 1-second H1 pacer.
The first envelope attempt was refused at H1 admission because punctuation was
attached to the marker token in the basis. It made **zero Doppler target
requests**; the basis was corrected and freshly signed before the first GET.

## Bounded requests and observations

All requests below were `GET` to `https://share.doppler.com`. No redirect was
followed. Content hashes are SHA-256 of the bounded response body; none was
truncated. The original homepage response was not retained, so its script
references were initially copied from sanitized parser output. A later
homepage response was privately retained to resolve exact `src` attributes.

| Order | Path | Status | Bytes | Body SHA-256 | Observation |
| --- | --- | ---: | ---: | --- | --- |
| 1 | `/` | 200 | 12,544 | `110ba1f816b9a17fe630e47a890e8bd01194dbded1c20dddce6612433a7863a2` | Anonymous HTML homepage; `POST /send` form, client-encryption fields, first-party script references. |
| 2 | `/js/min/3961f9184a940e718d7f163f8cb04b29e9a5f327acdf69552fe7682356bcc9f1/send.js` | 200 | 2,763 | `3961f9184a940e718d7f163f8cb04b29e9a5f327acdf69552fe7682356bcc9f1` | Send behavior below. |
| 3 | `/js/min/717a580883ed2234bfbb4a1b7dfda9bcd75f94517ef08b1605b209989a8af3b/shared-crypto.js` | 404 | 9 | `0019dfc4b32d63c1392aa264aed2253c1e0c2fb09216f8e2cc269bbfb8bb49b5` | **Local URL transcription error:** the final `3` was omitted from the hash directory. This is not evidence that the site asset was unavailable. No retry was sent to this URL. |
| 4 | `/` | 200 | 12,544 | `c7ac7a2599b537d12dd4eb8c46e6f189c8049ad273b711b87f3df338754a525d` | Exact script `src` retained privately; the crypto script URL had no query or fragment. |
| 5 | `/js/min/717a580883ed2234bfbb4a1b7dfda9bcd75f94517ef08b1605b209989a8af3b3/shared-crypto.js` | 200 | 3,030 | `717a580883ed2234bfbb4a1b7dfda9bcd75f94517ef08b1605b209989a8af3b3` | The exact parsed `src` was admitted after a fresh H1 recheck; current crypto behavior below. |
| 6 | `/js/min/90754869c1e498e371aa83b9e21dce5aa177f4f38dde8b8a6d529fc25510c31c/global.js` | 200 | 10,262 | `90754869c1e498e371aa83b9e21dce5aa177f4f38dde8b8a6d529fc25510c31c` | Exact `src` parsed from the retained homepage and admitted under a new signed envelope after unchanged H1 source and review digests. Its submit helper is described below. |

The later homepage and helper responses and exact script URLs were held in
isolated local 0700 temporary directories with 0600 files for this analysis.
No raw response, cookie, URL fragment, generated password, CSRF value, or
secret value is included here. The sixth request used the same 256 KiB cap,
one-second pacer, TLS, no-redirect rule, current H1 recheck, and exact-origin
admission as the earlier asset reads; no source or review digest had drifted.

## Observed browser contract

The homepage has one form with method `POST`, action `/send`, class
`ignore share-send`, and callback name `callback`. Its plaintext textarea has
class `raw-secret` but **no name**, so the form serializer does not include
plaintext. The form has hidden inputs named
`encrypted_secret`, `hashed_password`, `encryption_kdf`, and
`encryption_salt_rounds`. The `expire_views` select offers
`1, 2, 3, 5, 10, 20, 50, -1`; `expire_days` offers
`1, 2, 3, 7, 14, 30, 90`. The one-view choice is `expire_views=1`.
The first-party `send.js` prevents the default submit,
reads the secret textarea, calls `CryptoLib.encrypt`, fills those hidden fields,
and calls `window.submit_form`. Its callback expects a `link` field, normally
adds the encoded generated password as a URL fragment, and exposes an option to
share the password separately. The UI also offers view-count and day-expiry
choices. The observed `global.js` defines `window.submit_form`: it serializes
the form to JSON, adds `_csrf` from the page's private `window.config.csrf`, and
sends an AJAX `POST` to the form action with
`Content-Type: application/json; charset=utf-8`. On success it handles a JSON
`next` navigation first; otherwise it refreshes the CSRF value and invokes the
named callback. This establishes the client request format and callback path.
The homepage embeds the CSRF value as a quoted string property of an inline
`window.config` object before loading the external helpers. The value is
private and is not recorded in this note.
No server create response or receive/decrypt page was observed. The retained
homepage links only to `/` and `/slack` on the same origin; none identifies a
receive path. The observed `global.js` contains no receive-flow reference.

The exact `shared-crypto.js` creates a random 64-character alphanumeric
password and its SHA-256 hex hash. It derives a 256-bit AES-GCM key with
PBKDF2-SHA256, a random 16-byte salt, and 1,000,000 iterations. Encryption
uses a random 12-byte IV and 16-byte authentication tag. The submitted
`encrypted_secret` is base64 of salt, IV, tag, then ciphertext. The script
requires browser WebCrypto. This establishes the current client asset behavior
only; no share or receive protocol was exercised. The homepage and these two
scripts were readable without signing in, but successful anonymous share
creation remains unproven.

## Next implementation boundary

The existing H1 one-use exemplar and runner require two provisioned account
personas and JSON identity checks. Setting their account count to zero would
not create an anonymous contract. A generic anonymous one-use path should bind
two isolated browser sessions and one researcher-owned synthetic canary to a
fresh H1 review and signed envelope, use the site's own client-side send and
receive code, and privately retain the full link and fragment. Its public
receipt must contain only redacted source references and an independent effect
assertion, not a link, password, ciphertext, or canary. A status-only replay
does not prove secret access: the first and repeated reads must be checked for
the owned canary or an equivalent reviewed effect.

The owned VAL secure and vulnerable twins should first prove that an exact
one-view link is readable once, that the replay is denied on the secure twin,
and that the vulnerable twin reveals the same owned effect twice. Both must
prove refusal before traffic for changed H1 scope, changed signed review,
changed link or session binding, excessive budget, and any off-scope
redirect. A proposed live budget is **one synthetic share, at most two reads of
that share, and at most one invalid-link control**, with a maximum of eight
application requests after page and asset discovery, at least one second
between request starts, and no account creation. These numbers require review
against the actual receive flow before live mutation. Any observed request to
another origin, including `api.doppler.com`, needs its own exact H1 origin
admission and signed envelope binding before that request; the current
single-origin admission cannot silently widen to it.

No live share mutation is authorized by this read-only evidence. The receive
request and server enforcement contract remain unknown until the generic
anonymous path and owned VAL proof are independently reviewed.
