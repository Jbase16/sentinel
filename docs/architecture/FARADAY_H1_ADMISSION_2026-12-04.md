# Faraday HackerOne scope admission — 2026-12-04

This is **current HackerOne API scope metadata and focused local admission
proof**, not a Faraday target visit, vulnerability experiment, finding, or
report. No request was sent to `faraday.ai` or its application/API hosts. No
account was created and no report was promoted.

The open `faraday_inc` program currently lists `app.faraday.ai` and
`api.faraday.ai` as bounty-eligible URL assets. Its four out-of-scope assets
include the URL assets `faraday.ai` (marketing) and
`faraday.atlassian.net`, which remain URL denials, and these exact `OTHER`
records:

| Identifier | Instruction | Admission treatment |
| --- | --- | --- |
| `s3://faraday-uploads` | `No longer used.` | Non-HTTP bucket label; retained as a report prohibition. |
| `Support Live Chat` | `Support Live Chat is provided by Hubspot. If you have any security issues to report, use https://hackerone.com/hubspot` | Named third-party feature; retained as a report prohibition. The HubSpot chat UI is excluded from any later target interaction. |

The active admission classifier recognizes only these exact handle, asset type,
identifier, and instruction tuples when bounty eligibility is false. It keeps
both records in the original scope snapshot and review digest, removes them
only from HTTP URL matching, and sets `report_hold=True`. An unknown or changed
`OTHER` exclusion, including an HTTP-like identifier or a duplicate with a
different eligibility flag, still refuses admission. A signed review envelope
and the other active-scan gates remain necessary before target traffic; this
metadata read did not create one.

| Current HackerOne API digest | Value |
| --- | --- |
| Program conduct and submission state | `4a1b90b1390945819cf9b0d2fd7f73d0c3c6fed078a9eb22c0eb19d457b3b92e` |
| Structured scope | `a6e0bb6e4c59098225335cb72f15b3e8db97ee7b86460077107679a244a1f22a` |
| Typed report-category exclusions | `14c16ab1a352c363e3b1bf86918adecb849c15b57b47182acabdef29a3506f13` |
| Active review for `https://app.faraday.ai/` | `a7d33fb8873ac23477f5dcb1a7f90b379b0efb9e675b1403f68a8613bf326bfb` |
| Active review for `https://api.faraday.ai/` | `a3b237321040d3c10115982f3aee517e3796399ebc0b3480beae1bbfb43738ee` |

A fresh authenticated H1 API read after the code change produced an active
snapshot for each origin, with two report prohibitions and `report_hold=True`.
The HTTP path decisions denied both marketing and Atlassian URLs. Focused
validation passed: `80` tests across `test_h1_active_admission.py` and
`test_h1_path_scope.py`, plus Ruff on the changed code and test files. These
results establish admission behavior for this fetched scope only. The chat
feature is not identifiable from a URL-level predicate when embedded in an
admitted page, so a later active plan must avoid its UI and traffic explicitly.
