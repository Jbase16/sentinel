# Doppler Share two-session effect readiness, 2026-12-16

Status: **focused-tested and source-locked; external two-session effect not yet
observed**. Sentinel commit `75a220b9dc7c38c283a7041dfde1d8a9c399f0d7`
adds a fresh one-share creation stage and a four-request, two-session effect
stage. This change sent no new Doppler Share target request. The prior live
receipt remains `replay_inconclusive`; no bounty finding, report, or cleanup
verification has been promoted.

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
The second response is classified as repeated owned access, an exact observed
denial, or inconclusive. A denial page does not establish which internal check
rejected the request. All results keep `finding_authority=false`,
`promotion_authority=false`, and `cleanup_verified=false`.

The additive v3 creation route needs the completed v2 creation receipt and at
least 24 hours after its completion. It has a new reviewed profile, signed
workflow, and durable one-use fingerprint; it can create at most one new
synthetic encrypted share with one requested view and one requested day. The
effect route binds that new capture and its signed creation envelope to a
current HackerOne review and a separate exact-origin signed effect workflow.
It checks the current program before each of at most four application
requests, with a shared one-second pacer, verified TLS, bounded responses,
no redirects or retries, and no other target URL. Both stages keep the link,
fragment, ciphertext, canary, cookies, CSRF, and response bodies in private
custody; public receipts retain redacted references and dispatch order.

## Local and retained-response proof

The final touched-path partition passed **81 tests** after the storage-capacity
negative case. A preceding broader Share partition passed **139 tests**.
The repository security gate passed: no new prohibited calls or hardcoded
secret patterns, Python syntax passed for 511 files, and no new Bandit or Ruff
findings relative to the recorded baselines. The final tracked implementation
worktree was clean at `75a220b`.

A read-only check of retained private December 16 responses found two
different CSRF values under the same strict receive-page contract. The actual
first response was HTTP 200, `success=true`, and decrypted to the owned
canary without a refreshed CSRF field. The later retained HTML response
matched the exact denial-page classifier. These are local interpretations of
already captured traffic, not a new two-session live observation.

The private response store permits eight active diagnostics. Independent
review found that the six retained December 16 diagnostics would leave too
little room to retain the new create response plus all four effect responses
at the first 24-hour opening. A locked capacity preflight now requires five
free slots before v3 creation reaches HackerOne or the target, and rechecks
four free slots before the effect. In the current private root, both the
24-hour wait and five-slot preflight refuse a new run. The v2 creation receipt
completed at `2026-12-17T00:58:02.916613Z`, so its wait ends at
`2026-12-18T00:58:02.916613Z`. Based on the present diagnostic timestamps,
five slots become available after approximately `2026-12-18T01:13:00Z`
(December 17, 5:13 p.m. Pacific), assuming no intervening diagnostic is
written. This is a local capacity estimate, not target expiry or cleanup
proof.

## Next live gate

After the wait and capacity checks pass, obtain a new current authenticated
HackerOne program/scope review and separately signed, exact-origin v3 create
and two-session effect envelopes. Run one v3 create and one effect against its
privately captured synthetic share. Preserve both receipts and all four
private responses, verify the owned canary and second-response classification,
and independently check the owned share's cleanup/expiry state. A repeated
canary would require separate impact and reporting review; a denial or
inconclusive result is an honest no-finding stop. No report is submitted by
these routes.
