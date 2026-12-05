# Doppler Share one-shot protocol discovery, 2026-12-04

Status: **live-observed but inconclusive**. Sentinel sent one anonymous
homepage GET and one synthetic encrypted `/send` POST through its mounted
authenticated API. It has no verified returned link, secret read, replay,
finding, or report. No second create request was sent.

## Authority and exact run

The current authenticated HackerOne `doppler` snapshot was open and admitted
`https://share.doppler.com/` and `/send`. Its required active-review marker
matched the [read-only pilot](H1_DOPPLER_SHARE_READONLY_PILOT_2026-12-04.md):
`h1_active_review_sha256:a8d1c6b094e1c256d522bac8500c3cbeed43a40a59edb968ef96a148d7bb8cd4`.
The local signed envelope ID was `60bacbd5ac174b64bf91fb6d5dbf433f` and
bound only this origin and
`h1_doppler_share_discovery:h1_doppler_share_form:1e608a090c4a2780101712d1609fb261131919b7a817597451f1f97f84c224db`.
The form reference pins the reviewed HTML/client contract and the expected
JSON response media type. No test account or login was used.

The route reserved one durable receipt before target traffic, rechecked H1
admission before POST, paced requests at least one second apart, capped the
GET response at 256 KiB and POST response at 16 KiB, and refused redirects
and retries. The POST body contained one locally encrypted synthetic canary
with `expire_views="1"` and `expire_days="1"`. The requested expiry has not
been independently verified. These statements describe the route and the
recorded dispatch; the target's internal state is unknown.

## Observed outcome and retained evidence

The local API returned HTTP **409** with symbolic detail
`doppler_create_response_ambiguous`. That branch is reachable only after the
target returned HTTP **200 or 201** with JSON media type. The bounded body
failed the exact reviewed `link` schema, or failed strict JSON decoding. The
body was not retained by this first version of the abort path, so the reason
cannot be narrowed further from this run. In particular, a target success
response with extra metadata and a response without a usable link both remain
possible. A dispatched POST may have created one synthetic share.

The durable local receipt is
`behavioral-8664c30a4ba4d22bd179150582e776843c673267beb74a98da2c0069d8cd8f2e`
at `~/.sentinelforge/pilots/doppler-share-discovery-20261204-t1/behavioral_receipts/`.
The 0600 receipt file SHA-256 was
`e551cfd452ac0fbf86ff43717b7f0f5a840a7bfa63a7ae6fccfa76b74e1a5772`.
Its state is `aborted`, its terminal schema is v1, and its flags are
`post_dispatched=true`, `orphaned_owned_state_possible=true`,
`one_day_requested=true`, `finding_authority=false`, and
`promotion_authority=false`. The private share capture store contains zero
validated links for this run. The signed envelope file is 0600 under the
0700 pilot directory. The exact dirty source build was not recorded as a file
hash at dispatch; the reviewed form reference and durable receipt identify
the run's contract and observation without pretending to pin all source code.

## Consequence for the next experiment

The spent receipt prevents another create under this reviewed target/form/H1
snapshot, including with a freshly signed envelope. A returned-link GET or
replay is not possible from this run because no link was retained. No claim
that the target share expired or was cleaned up is supported.

After this run, Sentinel added focused-tested private bounded diagnostic
custody for a POST response *before* schema parsing. New v2 terminal evidence
contains only a typed private response reference; the original v1 receipt
still loads unchanged. The parser also accepts bounded extra response metadata
alongside a unique string `link`. These changes cannot recover the discarded
response from this run. The current first-party `global.js` passes a
parsed JSON object to `send.js`, which reads `link`; the official Doppler
[`Share Security` documentation](https://docs.doppler.com/docs/share-security)
does not specify the web `/send` response's exact JSON keys. The
[encrypted API example](https://docs.doppler.com/reference/share-secret-encrypted)
describes a different endpoint and cannot establish this web response.
That source analysis is informative, not evidence of what this response
contained. A new attempt would need an independently reviewed mutation budget
and current signed H1 scope after the possible one-day state resolves.
