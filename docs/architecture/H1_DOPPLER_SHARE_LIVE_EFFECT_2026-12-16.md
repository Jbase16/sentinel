# Doppler Share owned one-use effect pilot, 2026-12-16

Status: **live-observed owned first read and inconclusive replay**. One
synthetic share was created. Its first read returned material independently
decrypted to the owned canary. A later exact-link POST returned an HTTP 400
page saying the link did not exist or had expired, but the durable replay
receipt remains `replay_inconclusive`. This record does not claim a one-use
bypass, bounty finding, report, independently verified expiry, or cleanup.

## Authority and source

The authenticated HackerOne `doppler` program was open on the current review.
The bounty-eligible `share.doppler.com` URL asset permits research on access to
shared secrets or bypass of secret-access controls. The current signed active
review marker was
`h1_active_review_sha256:a8d1c6b094e1c256d522bac8500c3cbeed43a40a59edb968ef96a148d7bb8cd4`.
The selected review, exact-origin envelopes, and expiry are retained in 0600
private records under
`~/.sentinelforge/pilots/doppler-share-discovery-20261204-t1/continuation-20261216-share/`.
The redacted private `live-effect-evidence-summary.json` in that directory has
SHA-256 `3de902f2f48000c4414bcc282d7f6ee17b63a02588af709bf4d34fd8afaf865a`.
The mounted create and receive-page requests ran on source commit `fc89e85`;
the first-read route ran on `6036eff`, and the replay continuation on
`631d08f`. The later read-only HTML classification uses `4478d95`, with
mounted-route classifier tests finalized on `afc4268`.

Each trial stage used a separately signed workflow, a current H1 recheck,
one-origin admission, one durable one-use receipt reserved before target
traffic, TLS verification, a one-second request pacer, bounded responses, no
redirects, and no retry. The share contained only a locally generated and
encrypted synthetic canary, requested one view and one day, and used no
account. The complete capability URL, fragment, canary, ciphertext, CSRF
values, and response bodies remain in private custody.

## Observed sequence

| Step | Target requests | Outcome and evidence |
| --- | ---: | --- |
| Initial v1 trial create | One homepage GET; zero POST | Refused on an overbroad consent-keyword check triggered by a static outside-form Legal link. The immutable aborted receipt `behavioral-a50a2dcf165ac594e2b55ab4c4e0963c2007824c297bb0013d732426f668136f` records `post_dispatched=false`, no pending payload, and no captured link. Its file SHA-256 is `467233c84235bf379fc503ed55966c13a8ceea822744cd3784e11262478ddcb8`. |
| Private bounded homepage review | One exact-origin GET | HTTP 200, 12,568 bytes, SHA-256 `7bcca51fea0d150a0cb0f6fa224a86ec288d776741e158a4b20105c30417f3d5`. The sole keyword match was an inert outside-form Legal href. The reviewed send form, fields, options, and first-party script paths were otherwise unchanged. |
| V2 create | Homepage GET and one `/send` POST | HTTP 200 from Sentinel, `created_link_observed`; the target returned a validated same-origin link held privately. The private pending payload was saved before POST and the bounded target response before schema parsing. Receipt `behavioral-c34b99f5ae5d89cede0f5d193c98e756f0817c13dd1d6ffdfdac9b5add3e6886`, file SHA-256 `abd83fabf28c7032cb444b558e951dab9a5f2ab9b36976423a824853bc4e1ebf`. |
| V2 receive page | One exact private-link GET | HTTP 200 HTML, 8,844 bytes, SHA-256 `92ca3f17cb18fb76eb02ec68bb8a7bef13b1485b72db2563d6164ed77a2af6bc`. Receipt `behavioral-6b18c46b94a94a82d1a4a382300ceb639eeb8a7690b3406d10575ca2ef6925ca`, file SHA-256 `c80d8164edec0907b1aa9221a90422609bad4f5100991a5bfb11a3a301be2b8b`. The GET is conservatively counted as possibly consuming a view. |
| Receive helper assets | Two separately signed, exact-path GETs | Current `receive.js` (1,165 bytes) and `global.js` (10,262 bytes) both returned HTTP 200 `application/javascript`; their SHA-256 hashes matched the hashes in their first-party asset paths. Their bodies are 0600 private files. |
| First owned read | One fresh exact-link GET and one POST | The page returned HTTP 200. The POST returned HTTP 200 JSON, 298 bytes, body SHA-256 `95747810f91245d291b61bd18642548da17f29020e4e66aa56b714cbf4235b56`. Independent private decryption matched the owned canary, `success=true`, and the response said `This link has now expired.` It supplied no refreshed CSRF value. Sentinel stopped before a replay POST. The immutable aborted receipt is `behavioral-03cf9e8304ac79e915873ddc0edd042970a257a3f66a65daeb4d415994f0bd6f`, file SHA-256 `ed96cfa780e03524c4051b2b382d49a6eb1102619d7f37a41b9597f47583422c`. |
| Replay continuation | One homepage GET and one exact owned-link POST | A fresh same-client homepage supplied CSRF and cookie. The POST returned HTTP 400 HTML, 4,443 bytes, body SHA-256 `6048ade185ce1a9e9bd4303e4f88856ad176a3509dc2e0bfb822067eecea1144`, with visible text `This link does not exist or has expired.` No owned canary was recovered. Completed receipt `behavioral-1ee2242d03e6d1de735169ecdbcdb45f5e4ff92ebcddfa730a7ed827790e41c6`, file SHA-256 `8f8ce12cfef20d5552e3f7bb1d270444995dd8d00e8ac3afaed9fe6f8792b835`, records `replay_inconclusive`, not a verified one-view denial. |

The current receive page renders a form. Its first-party client code hashes the
fragment passphrase into the `hashed_password` field, adds the page CSRF value,
and sends JSON by POST to the exact owned share path. The first live response
provided encrypted material for client-side decryption but omitted the CSRF
refresh expected by the three-request route. Its one-use receipt stopped before
replay. The separate continuation used a fresh homepage token, retained its own
two-request receipt, and sent no second share-creation POST. The response's
expired-or-nonexistent wording is an observed server denial page. It does not
prove which server check rejected the POST or whether a fresh homepage CSRF was
accepted for the receive path. The public `replay_inconclusive` classification
and its immutable receipt remain authoritative.

After the live run, an exact-shape HTML 400 classifier was applied **read-only**
to the retained private replay response. It matched the visible
expired-or-nonexistent page. This is a later interpretation of the same target
response, not a new target observation or a change to the completed receipt.
It does not establish the server's one-view decision or a vulnerability.

The sequence sent **11 target application requests on December 16**: the
nonmutating v1 refusal and separate private homepage review used one GET each;
the v2 create, receive-page, two helper assets, first read, and continuation
used nine. The mounted Share stages and the exact-path asset reads had separate
reviewed envelopes and bounded traffic. The manual read-only homepage review
used the current signed admission and one bounded GET. No account or second
share was created.

## Evidence boundary

The prior December 4 one-day share had no retained link. Elapsed time clears
the route's wait gate but does not independently verify its expiry or cleanup.
The new December 16 share also has no independent target cleanup witness yet.
All public Share receipts set `finding_authority=false` and
`promotion_authority=false`. The owned first read is live-observed; the target's
later error page is live-observed; a one-view mechanism or repeat-access
vulnerability is not established. A status-only replay or model label cannot
promote this run. No report was submitted.

The focused Share partition passed **108 tests** after the HTML classifier,
with two existing pytest configuration warnings. The local security gate passed
with no new prohibited calls, hardcoded secrets, Bandit findings, or Ruff
findings. These checks are local proof; the target responses above are the
separate live observations. A future unambiguous one-view differential needs
two independently admitted receive sessions and CSRF tokens prepared *before*
the first POST, followed by a fresh reviewed one-share budget and private
canary checks on both POST responses.
