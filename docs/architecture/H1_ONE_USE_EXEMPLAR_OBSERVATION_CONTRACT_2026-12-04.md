# H1 one-use exemplar observation contract, 2026-12-04

This is a reachable, operator-guided API path for deriving a private one-use
artifact profile from native observations on a currently admitted HackerOne
origin. It is not a URL-only scan or a live-target validation result.

## Caller and evidence flow

`core/server/api.py` mounts `core/server/routers/h1_one_use_exemplar.py` at
`/v1/foundry`. The caller takes only server-retained native capture references,
candidate identifiers, persona identifiers, a signed envelope, the reviewed H1
handle, and an exact identity URL. It does not accept raw exchanges, phase URLs,
assertions, or value locators from the client.

1. An existing Foundry paired capture records owner creation of A and B,
   one-use handle issuance, and the member's first successful use. `start`
   loads that capture, binds its two native sessions and source refs, refreshes
   H1 scope/conduct, and checks the exact signed admission and provisioned
   accounts. Each native account must return 401/403 with credentials omitted
   and 200 with its own email when authenticated at the same identity URL.
   These are four bounded, paced GET requests per `start` call.
2. Ten `observe-phase` calls attach a native capture hook to the existing
   owner or member window in fixed order. The hook does not navigate or send an
   action. The operator performs one ordinary action during each bounded
   capture window. The route admits exactly one captured `fetch` record per
   phase and checks its actor, native session, H1 URL scope, method, status,
   order, and source attestation. A successful replay in the secure exemplar
   is refused before a profile is proposed. `status` exposes only the next
   phase and role, without captured values.
3. An independent fresh paired Foundry capture supplies a new A/B/handle set.
   `finish` rechecks admission and native sessions, repeats the four-read
   account differential, loads the fresh retained capture, and calls the
   target-agnostic S25 compiler. The compiler derives exact locators, request
   shapes, and assertions from the secure exemplar and binds them to the
   fresh records. The response is an inert private profile plus its exact
   reference; its public proposal summary contains no raw handles, markers,
   resource IDs, or emails. The existing one-use runner still requires a
   separate signed envelope reviewing that exact profile before it sends
   controlled experiment requests. On the H1 runner path, preflight reserves
   an 18-request ceiling: four native identity reads, ten proof phases, then
   four identity rechecks. Both identity rounds require the anonymous-denied
   and authenticated-own-email differential in the exact provisioned native
   sessions. The owned VAL runner retains its 14-request contract.

The route uses a local operator bearer, no-store proposal and phase-write
responses, a 15-minute in-memory phase session, bounded records, and an exact
native-window session binding. A canceled capture clears its live state so the
session can be canceled or retried. Session expiry, cancel, and
`review_expires_at` retire
private handoff state only; they do not retire target-owned A/B documents.
The operator must verify and clean up abandoned owned state under the program's
rules. A lost or restarted session cannot claim automatic cleanup.

## Authority and execution limits

The pre-hook native content rule fences the selected HTTPS origin and blocks
WebSockets. Because this fence is origin-only, the H1 caller refuses
path-specific same-origin URL assets and exclusions before observation. It
refreshes current H1 admission before every phase, but a captured URL check
after the request cannot retroactively prevent a manual page action. The
operator must follow the program's conduct and rate rules for those manual
actions and any other page-driven traffic during the capture window. The
route's four identity GETs are governed by their own policy budget and pacer;
the ten manual phase actions do not have an enforced pre-send per-request
budget. No external H1 target traffic was sent to test this path.

The local hermetic route and transport tests cover secure and vulnerable
exemplars, anonymous identity controls, native mode attestation, refusal of
raw client exchanges and path-specific scopes, and cancellation cleanup.
They establish focused-tested behavior. The separate owned VAL native S25
record establishes lab-attested compiler/runner behavior on its identified
build, not native H1 operation or an accepted bounty report.
