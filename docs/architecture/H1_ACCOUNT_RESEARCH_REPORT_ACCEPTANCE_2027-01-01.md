# Verified accounts into the existing H1 research and report workflow

This slice connects the URL account coordinator to the existing native H1
artifact discovery and guided proof path. It reuses the current planner,
capture stores, controlled experiment, canonical promotion, cleanup receipts,
and original-scan report lookup.

## Production flow

The authenticated target-profile API accepts optional
`research_mode: "h1_derived_artifact_capture"`. Existing profiles without a
research mode retain their ordinary scan behavior. The native scan request
remains a URL, Bug Bounty mode, and `account_flow: true`; callers cannot inject
an unrelated behavioral profile or persona list into that account request.

During scan preparation, the server derives the existing H1 behavioral profile
from the saved configuration, actual selected pair, and signed child envelope.
After signup, reuse, or login recovery, the coordinator supplies the exact native
sessions which passed independent identity verification. The capture boundary
compares those bindings before traffic and retains its existing checks during
and after capture. A changed or missing session cannot silently replace the
verified account context.

The configured research phase follows the existing phase-only H1 contract. Its
completed original-scan summary can retain either artifact candidates or a
zero-candidate observation from which the existing guided initial-discovery
workflow continues. The current account context is public reference data under
`account_flow.research` and persisted `behavioral_one_click.account_flow_research`:
program, origin, identity adapter, source and peer personas, and source envelope.
Native session IDs stay private to runtime bindings; no cookies or passwords are
exported to ordinary tools or reports.

The native initial-discovery and guided-proof handoffs decode this bounded
context and prefill the existing program, identity, account, and source-envelope
fields. Original scan references remain attached when an initial lead is
retained. Scope, origin, distinct actors, reference shapes, and the admitted
research mode are checked before using the context. The H1 summary explicitly
persists that mode; the witness result itself does not supply it.

Existing controlled lifecycle and exact-profile reviews remain separate from
the account/capture grant. The initial account context is not authority to
invent or dispatch arbitrary resource mutations.

## Fresh-account VAL fixture

Existing VAL S24 helper pages accept an optional exact `peer_email` query.
Owner pages select the fresh recipient; recipient pages select the fresh owner.
This removes their dependency on seeded Alice/Bob and ambiguous member selection.
The ordinary document/export APIs and vulnerable/secure enforcement remain
unchanged. Wrong, self, unverified, blank, and duplicate peer selections are
refused, and the original unparameterized seeded pages remain supported.

The exact lab changes are preserved in the versioned
[fresh-pair fixture patch](patches/VAL_ACCOUNT_RESEARCH_FRESH_PAIR_2027-01-01.patch).
The separate VAL checkout already had an untracked S24 route and other unrelated
scenario work before this slice, so the patch contains only this slice's route
delta and new focused test. It does not package that older scenario backlog.
It applies to the existing S24 fixture with route SHA-256
`8bb465b1af9f2fb36b623058eda71704fa2276d8e1bbd64ec6ced46c48b52032`.
Applying it in an isolated copy reproduced both tested VAL files byte-for-byte;
use `git apply --check` before applying it to another lab checkout. The active
lab checkout already contains these changes.

The new opt-in native test starts with zero vault accounts and three untouched
seed users. A normal URL account scan creates two new, email-confirmed identities
and performs the real H1 paired observation. The test then exercises the existing
guided controls with those actual identities: initial creation/issuance/read,
verified initial retirement, exemplar lifecycle, fresh capture, locator/profile
review, bounded experiment, cleanup, and original-scan report retrieval.

The harness supplies the operator's guided actions and selections. It does not
inject findings or proof receipts and does not replace account, capture,
experiment, promotion, or report implementations. HackerOne snapshots are
synthetic for the owned VAL origin, and the test selects the H1 admission branch
instead of VAL's separate local-lab branch. No live program or submission is
claimed by this fixture.

The VAL acceptance invokes the existing guided backend endpoints and drives
native buttons on the product pages. It does not open the Swift research sheets
or visually assert their field contents. The native build and focused Swift
tests separately check decoding, acquired-account propagation, and rejection of
malformed or mismatched handoff context; the sheet prefill implementation was
also reviewed.

The two native cases cover fresh creation through report. Reuse and expired-login
recovery were native-tested in the preceding
[account lifecycle acceptance](H1_URL_ACCOUNT_FLOW_VAL_ACCEPTANCE_2027-01-01.md).
This slice's focused tests additionally check that reuse exports the same private
session bindings and recovery exports the verified replacement session while
preserving its peer. It does not repeat the full report lifecycle for each of
those account-source variants.

## Executed acceptance: January 1, 2027

Both cases ran on the freshly built background-only native app
`com.sentinel.SentinelForge.VALH1AccountResearch20270101`. The final native
acceptance exited 0: **2 passed in 498.85 seconds**.

| VAL S24 twin | Fresh verified accounts | Observed effect | Canonical reports | Target requests |
| --- | ---: | --- | ---: | ---: |
| Vulnerable | 2 | `vulnerable_stale_artifact_effect` | 1 | 120 |
| Secure | 2 | `secure_revocation_honored` | 0 | 118 |

Each case made exactly two successful signup POSTs, completed two email
confirmations, retained the same native account pair through proof, and verified
both initial retirement and final proof cleanup. The secure case additionally
required an ineligible promotion and empty report/assessment lists. Generated
reports retain the existing redacted, receipt-bound draft format.

The owned test app and isolated backend exited after each case. Generated mail
was removed; the original runtime, three seed users, zero sessions, and clean
artifact state were restored. The final `make lab-health` passed, with the
original S25 secure configuration and no faults or clock offset.

Original scan and independent ledger bindings:

- Vulnerable scan: `d633b076-34f7-4138-bb08-d5f621996937`.
  Run: `val-account-research-vulnerable-b82af628f7a7`.
  Ledger SHA-256: `1514357f1bbc07870c9b85a2a41aa0a6a9ace842d2cc8abf0db8f1ddcc9409bc`.
- Secure scan: `34d86fe4-a217-43e4-8596-6c5d18851451`.
  Run: `val-account-research-secure-f02800dc17c7`.
  Ledger SHA-256: `74cc85026e9c0910760c490b1648ec7005d7fe4b864e57d40548e5050732a30c`.

Local evidence:

- [Native acceptance log](/private/tmp/sentinel-account-research-native-final.log)
- [Vulnerable evidence](/private/tmp/sentinel-account-research-native-final/test_fresh_account_url_scan_re0/account-research-evidence.json)
  and [draft report](/private/tmp/sentinel-account-research-native-final/test_fresh_account_url_scan_re0/report.md)
- [Secure evidence](/private/tmp/sentinel-account-research-native-final/test_fresh_account_url_scan_re1/account-research-evidence.json)
  and [no-finding report](/private/tmp/sentinel-account-research-native-final/test_fresh_account_url_scan_re1/report.md)
- [Native build and test manifest](/private/tmp/sentinel-account-research-native-20270101/native-build-evidence.json)
- [Changed source hashes](/private/tmp/sentinel-account-research-source-evidence-20270101.json)

The final build's 67 source/project hashes and three runtime hashes matched
current files, as did the 14 changed Sentinel source/test files and two changed
VAL files recorded separately. Base Sentinel commit:
`36824710a8d76c1a3cc99f6156201e60922294d5`; the source manifest records the
implementation bytes tested before the integration commit.

Other executed verification:

- Full isolated Python regression: **7,504 passed, 28 skipped**, exit 0, in
  609.40 seconds. Two existing `ldap3`/`pyasn1` deprecation warnings remained.
  Native/live opt-ins were disabled for this run; the two native cases above
  ran separately. [Regression log](/private/tmp/sentinel-account-research-regression-20270101.log).
- Fresh native build-for-testing and **11 selected native tests passed**, zero
  failures. The build manifest links the build log, test log, and result bundle.
- **13 distinct VAL tests passed** across fresh-pair pages, legacy guided pages,
  and document-export lifecycle tests. The three new cases were rerun and passed
  after a test-import-only Ruff adjustment. Command from the VAL checkout:
  `.venv/bin/python -m pytest -q tests/exit_gate/test_val_s24_fresh_pair_pages.py tests/exit_gate/test_val_s24_guided_pages.py tests/exit_gate/test_val_s24_document_exports.py`.
- Final `scripts/local-security-check.sh`: **passed**, no new prohibited calls,
  secrets, Bandit findings, or Ruff findings. Existing baseline debt remains
  24 Bandit and 262 Ruff findings. [Security log](/private/tmp/sentinel-account-research-security-final-20270101.log).
- Focused Ruff checks and final `git diff --check`: passed.

An earlier diagnostic stopped in the acceptance helper because an already-open
HTTP client was entered a second time. The helper now closes that client once;
the corrected diagnostic and both final-build cases passed. This was a test
harness lifecycle error, not a change to the target's vulnerability semantics.

## Scope

In plain language, the accounts Sentinel acquires can become the two accounts
used by its existing research workflow, and the UI carries their context forward
without requiring the operator to copy their IDs. The resulting proof and report
belong to the URL scan that started the work.

This is integration of the existing guided research capability. It does not add
an autonomous unfamiliar-site workflow compiler, bridge native cookies into the
legacy HTTP verifier, or close the separate durable-promotion restart boundary.
It expands configured account-to-research automation and its scoped observation
traffic, while preserving target scope, execution authority, proof requirements,
and report-promotion rules.
