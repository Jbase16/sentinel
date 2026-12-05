# SMTP2GO HackerOne account-acquisition pilot — 2026-12-04

This is a **live-observed signup-path check**, not an account creation,
vulnerability experiment, finding, or report. The authenticated HackerOne API
returned an open `smtp2go` program. Its current policy permits up to two free
trial test accounts using the researcher's exact `@wearehackerone.com` alias
and `+test` alias, and names `https://www.smtp2go.com/pricing/` as the
registration page. It requires good-faith avoidance of service degradation
and prohibits excessive traffic; it states no numeric automation rate for
this path. The program's structured bounty-eligible HTTP assets are
`smtp2go.com`, `app.smtp2go.com`, and `api.smtp2go.com`. The only structured
out-of-scope asset is `support.smtp2go.com`. The policy-named `www` page is
absent from structured scan scope.

| Current H1 source | SHA-256 |
| --- | --- |
| Program policy and submission state | `4042e5915ed84798560ef49098790d62e1192150eaa5c21d2af976da612402a4` |
| Structured scope | `49295ac53cf054243efc62f22ffa74732a7ce6b083b2f7fa8966f1d9910b1454` |
| Typed exclusions | `0e822a2bfffbf3016bee9d29db4a935eed1495abe1985f2fe3ea03f28f81bffd` |
| Exact pricing-page acquisition review | `67f5980793884f60cb659a1f31502ed663ac8f4f125494c939c83ed4fac892bd` |
| App-origin active review | `465fafbcaa8dbf15e6c6d950e9c037c56b44597dbbe54c43dc5787fd1baf1f50` |

The acquisition review is separate from active scan admission. It requires
the current exact policy clause, a current H1 API snapshot, two local personas
with those exact aliases, and a signed envelope limited to the `www` origin
and the acquisition workflow. Its durable one-use reservation is created and
synced before the one allowed GET. Redirects and discovered links are never
followed under this exception. Generic Foundry signup cannot reuse its
envelope, and the ordinary scanner still rejects the `www` page.

| Observation | Sent target requests | Result |
| --- | ---: | --- |
| Root-domain pricing check | 1 GET | `https://smtp2go.com/pricing/` returned `301` to the policy-named `https://www.smtp2go.com/pricing/`. The next hop failed ordinary active admission and was blocked before send. |
| Signed account-acquisition probe | 1 GET | `https://www.smtp2go.com/pricing/` returned `200`, with no redirect and no signup link in the bounded, safe-path anchor extraction. The route returned `smtp2go_acquisition_signup_path_not_observed`. |
| Separate in-scope app entry check | 1 GET | `https://app.smtp2go.com/login/` returned `200`. Its `Create one for free!` anchor points to `http://www.smtp2go.com/pricing` (HTTP and no trailing slash). That URL failed the app-origin active admission and was not followed. |

The two local H1 alias personas are `cf7e8b52ebb74a2caefe42fc584c857b` and
`883dbb1c2a624b66b9cfaac671e3155a`. They are local vault records, **not**
verified SMTP2GO accounts. The one-day acquisition envelope was
`30495d416168467cb398a7ca25dac170`. Its durable reservation receipt is
`~/.sentinelforge/authorizations/smtp2go-acquisition-probe-30495d416168467cb398a7ca25dac170.json`,
reserved at `2026-12-04T12:11:46.861003+00:00`, and binds the exact pricing
URL and acquisition review digest above. The separate app read used signed
read-only envelope `efeefd7c5d554c739ad5decf88a4eb01`.

The [current pricing page](https://www.smtp2go.com/pricing/) also exposes an
inline **Start your free account** form on that same URL. The rendered page
lists work email, full name, company, password, and contact phone fields,
then describes a five-digit SMS code and an email activation link. This
separate rendered-page observation explains why the anchor-only probe found
no signup URL; it does not reveal the form's submission endpoint or establish
that either local H1 alias passes the page's private-domain validation.

All three explicit Sentinel target requests were GETs with redirects disabled
and the H1 researcher header. No field was filled, no form was submitted, no
Terms acceptance was sent, no target account was created, and no account
verification occurred. A real SMS-capable phone and code, followed by email
activation, are necessary for an account attempt. Any submit requires a
separately reviewed exact form action and current policy/scope authority; the
existing one-use envelope cannot be replayed or treated as submit authority.
