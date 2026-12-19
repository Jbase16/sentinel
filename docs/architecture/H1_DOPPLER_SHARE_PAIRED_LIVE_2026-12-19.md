# Doppler Share paired-read live result, 2026-12-19

Status: **one owned live pair dispatched; target denied the second read;
effect receipt aborted; retained responses classified offline**. There is no
demonstrated bypass, completed effect receipt, bounty finding, report, or
submission. The test ran on Sentinel HEAD `118041c` before the exact denial
parser update recorded below.

## Authority and bounded execution

An authenticated HackerOne API review at approximately 21:34 UTC found the
Doppler program open and the exact `share.doppler.com` URL asset in scope and
bounty eligible. Its review marker was
`h1_active_review_sha256:a8d1c6b094e1c256d522bac8500c3cbeed43a40a59edb968ef96a148d7bb8cd4`;
`report_hold=false` and zero report prohibitions. The asset instruction makes
only shared-secret access or bypass of secret-access controls eligible on
Share. The reviewed conduct prohibits DoS, brute force, spam, and service
degradation. The test required that digest again immediately before target
work, and each production target request refreshed H1 admission against it.

The opt-in acceptance command used the existing private Share data root,
persisted two signed exact-origin Foundry envelopes, and entered the mounted
`create-v4` and `race-run` API routes. It used the committed v4 and paired
effect profiles with verified TLS, bounded response bodies, no redirects or
retries, a two-request creation budget, and a four-request effect budget.
Sentinel created one synthetic encrypted Share requesting one view and one
day. It then prepared two independent receive sessions and released exactly
two POSTs from a local two-party barrier. The private link and canary were
never printed or stored in this document.

The command returned **1 failed in 12.90s**. The v4 creation receipt
completed; the paired effect returned HTTP 409 to the acceptance harness and
its receipt was durably **aborted** as
`h1_doppler_share_race_effect_incomplete`. The terminal record has all four
dispatch flags true and four private response references. The failure was the
effect classifier's refusal of a target page it had not yet reviewed.

| Effect request | Target status | Retained response SHA-256 | Private interpretation |
| --- | ---: | --- | --- |
| GET A | 200 | `9e5435c92016c55bb5c238cd62e34052b13a0a524c6a0d8b2301ffa563cbdfcb` | Valid receive page |
| GET B | 200 | `098ec4bc47aac39ce7109fdcd1ed2c5fa8bc3464325dd4ff4551d070223919b6` | Valid receive page, distinct CSRF |
| POST A | 200 | `455bef0f2cd2b0a21c8e6abb91faeb887020b5e14fd716fc10514ad85fe9c9dd` | Decrypted exact owned canary |
| POST B | 400 | `f66c31acab51bc5d0f939169238e2d06d5c312f537f1f46ba473d3f412bbc7dd` | Target page: `Share secret not found.` |

POST B's page had the reviewed `page_not_found` body class, Doppler Share
title, no form, and no ciphertext or canary. Its message differed from the
previous sequential trial's `This link does not exist or has expired.` page.
The parser now recognizes these two exact observed page messages under the
same strict structure and excludes CSRF, CAPTCHA, challenge, and rate-limit
pages. Focused parser, paired-route, and verifier tests cover the new page.
The parser change does **not** retroactively complete or alter the aborted
live receipt.

The read-only `verify_h1_doppler_share_race.py --aborted` path reloaded the
completed creation receipt, aborted effect terminal, private capture, and all
four response diagnostics. It rederived `paired_read_denied_observed`, with
POST A owned-canary true and POST B strict target denial true. The saved
redacted summary SHA-256 is
`c4000d906490a82e3086581251bb6f649f9cfe6b2fc834d2e587b23a0fdf4d4c`
under the private `acceptance-evidence/h1-doppler-share-race-20261219T2144Z/`
directory. The private data root and evidence directory were mode `0700`;
the summary and retained response files were mode `0600`.

## Claim boundary

The local barrier establishes synchronized client dispatch, not simultaneous
processing inside Doppler. Neither the route nor the saved responses
independently prove wire-session binding, exact server request order, target
cleanup, or the server's internal reason for the 400. The owned canary was
revealed once and the other request was denied, so this run does not show a
one-view bypass. The stored summary and route both keep
`server_overlap_verified=false`, `cleanup_verified=false`,
`finding_authority=false`, and `promotion_authority=false`.

This v4 creation and effect fingerprint are spent. Any later live attempt
needs a distinct reviewed one-use trial identity and a fresh synthetic Share;
the existing receipt must not be replayed or rewritten.
