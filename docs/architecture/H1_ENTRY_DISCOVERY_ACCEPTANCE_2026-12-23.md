# H1 entry discovery and Airtable staging observation

Status: **suite-proved entry discovery with a live-observed signup-link handoff.**
The native signup form is not yet usable under the existing single-origin
resource policy. No Airtable account was created and no external vulnerability
proof or report was produced by these observations.

Implementation checkpoints: `50dc026` (reviewed Airtable desktop exclusions)
and `7f6b263` (entry discovery and the native recipe-authoring caller).

## Implemented production path

The current shared H1 admission compiler recognizes Airtable's two exact
desktop-app exclusion records as downloadable executables when reviewing
`https://staging.airtable.com`. It preserves the fetched records as `OTHER`,
keeps every HTTP exclusion, binds the interpretation into the current review
marker, and refuses changed or additional unknown exclusions. This is not a
generic exception for `OTHER` records or for other origins.

Foundry's **Author H1 Recipe** sheet now invokes this complete entry flow:

1. Review an exact admitted HTTPS origin root, or an exact query-free entry URL
   present in the current program policy or an eligible in-scope asset's
   instructions.
2. Sign a separate observation-only envelope with zero account allowance and
   no persona or signup recipe bindings.
3. Observe at most three paced, attributed GETs, with same-origin redirects
   checked before following. The decoded HTML has a fixed 2 MiB ceiling.
4. Retain a server-owned observation reference bound to the exact review,
   researcher, origin, policy digest, document digest, and up to eight exact
   observed signup links. Selection expires after 15 minutes or process exit.
5. Review one retained link, preserving any policy-named signup restriction,
   then enter the existing complete-recipe review and separate signed signup
   authorization. Discovery itself has no account-creation authority.

The parser retains eligible signup anchors separately from the display list.
An earlier form, query-bearing duplicate, or 64 unrelated links cannot hide a
later exact signup link within the bounded document. Form actions, guessed
URLs, modified URLs, expired evidence, researcher substitution, and changed
current policy do not acquire observed-link authority.

## Live observations

The authenticated HackerOne program was open. Its current review marker was
`h1_active_review_sha256:d34e8965490d3e448a84652f480fc8004e3e3aa14eb425067e1e81fba517647e`.
Report hold was false; automatic report and submission eligibility remained
false. The policy limits testing to the staging web environment and excludes
production and desktop applications. The API scope instructions explicitly
provide `https://staging.airtable.com/account` as an account entry URL.

The production review, envelope, and observation endpoints were exercised with
the real H1 client and isolated local stores:

| Attempt | Observed result | Target requests |
| --- | --- | ---: |
| Staging origin root | HTTP 301 to another origin; redirect refused | 1 |
| Documented `/account`, original 128 KiB limit | Same-origin redirect, HTTP 200 HTML; body limit refused | 2 |
| Documented `/account`, fixed 2 MiB limit | 279,103-byte login document; exact `/signup` anchor retained | 2 |

The final attempt returned `html_entry_observed`; a subsequent current-scope
review of the exact retained `https://staging.airtable.com/signup` URL returned
`observed_signup_candidate` with native signup supported. These five GETs did
not follow the out-of-origin redirect or create an account. The review result
establishes the handoff contract, not that the page can render or signup can
finish.

After the implementation checkpoint, the operator also walked the actual
native **Author H1 Recipe** controls in the background: review the documented
`/account` entry, **Observe signup links**, then **Review signup link** for the
retained `/signup` URL. The UI displayed `2 request(s) · html_entry_observed`,
the reviewed staging origin, and the current H1 marker. It populated the
recipe-authoring context but kept **Save local recipe** disabled because no
actual form selectors were available. No placeholder recipe was saved. This
adds two entry GETs, bringing the bounded entry-observer total to seven,
separate from the native public-page inspection below.

A separate public-page native inspection used the existing controlled
observation workflow, a separate signed zero-account envelope, fresh H1
admission, and the native browser's exact-origin lockdown. The app stayed
behind the operator's windows. It reached `/signup`, but returned zero controls
and a blank screenshot. The document declares the multistep signup entrypoint
and polyfills on `static.staging.airtable.com`, along with other declared
resources on `static.airtable.com`, `accounts.google.com`, and
`transcend-cdn.com`. Those declarations do not establish permission to treat
those hosts as active test targets or prove that allowing them will complete
signup. The inspection added no origin exception, filled no field, and
submitted no form. Its inspection window was closed.

The next concrete integration boundary is the
[native resource manifest work order](H1_NATIVE_RESOURCE_MANIFEST_WORK_ORDER_2026-12-23.md).
It distinguishes approved page resources from navigation, replay, and proof
targets, and covers the actual signup, login, and capture callers. The existing
account-creation and independent identity-verification path remains required
after the form renders. The isolated inspection/authoring app and backend were
stopped at 00:13:07 UTC; both processes were independently confirmed absent.
There were no account actions, and foreground state remained preserved.

## Validation and evidence

- Full Python suite: **6,455 passed, 25 skipped, two warnings**, 478.18 seconds.
  The warnings are existing `ldap3`/`pyasn1` `tagMap` and `typeMap` deprecations.
- H1 active-admission and path-scope partition: **99 passed**.
- Final entry partition before the body-limit adjustment: **41 passed**;
  subsequent large-document positive and over-limit negative checks:
  **2 passed, 40 deselected**. The complete final source is covered by the full
  suite above.
- Native build-for-testing passed; **four focused XCTest cases passed**, zero
  failures and skips. These intercepted client requests. The separate live
  native-control observation above proves the entry/link review portion of
  the authoring sheet; neither check is a completed live signup.
- `scripts/local-security-check.sh` passed: 524 Python files compile, no new
  prohibited constructs or suspected hardcoded secrets, and no new Bandit or
  Ruff findings. The recorded baseline retains 24 Bandit and 262 Ruff findings.
- Independent source review covered the admission interpretation, entry
  authority separation, link-retention corrections, and the body ceiling.

Two earlier full-suite attempts were intentionally interrupted when the live
entry observations identified additional required changes. They are not
counted as successful suite runs. The completed run above tested the final
Python source after those changes.

Private evidence is retained at
`/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/h1-entry-discovery-20261223T000248Z/`.
It includes current reviews, bounded observation outcomes, the native public
form observation and screenshot, source identities, and final validation logs.
API tokens, vault credentials, and reusable authorization envelope files are
excluded. The separate
[native proof walkthrough](H1_SCAN_BOUND_NATIVE_UI_WALKTHROUGH_2026-12-22.md)
establishes the actual operator-control path on frozen `8606367` in owned VAL;
that lab claim is independent of these external entry observations.

This change expands explicitly reviewed, bounded entry discovery and correctly
recognizes the reviewed staging web scope. Offensive proof capability and
account-submission authority are preserved. Additional external traffic was
limited to the described entry reads and public native-page inspection.
