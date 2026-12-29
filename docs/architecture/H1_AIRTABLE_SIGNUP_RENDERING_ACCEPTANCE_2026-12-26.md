# Airtable signup rendering and resource completion

Status: **live rendering, two owned account signups, email confirmation, independent account verification, and backend recovery proved.**

This follows the [native resource implementation](H1_NATIVE_RESOURCE_MANIFEST_ACCEPTANCE_2026-12-23.md).
The current user request authorizes fixing Airtable's remaining rendering issue,
adding the resource permissions it actually needs, and verifying the existing
signup flow without another continuation checkpoint.

## Observed cause

A fresh native observation still found nine direct declarations and no import
map. With the four staging resources permitted, the signup entrypoint emitted
a resource-load error and the page contained no forms or inputs. An attributed
read of that exact staging entrypoint returned HTTP 200, JavaScript content,
and the expected CORS header. Its syntax tree contains **237 distinct module
imports**. The earlier manifest covered the entrypoint but not its imported
chunks.

The observed entrypoint was 41,399 decoded bytes, SHA-256
`2d665cab59d67196addaac0cd67007200e96f4b57f4c0ab888df9f82630f85e3`.
This identifies the tested deployment; a changed deployment requires a new
observation and exact resource review.

An owned HTTPS WebKit fixture established that blocked module imports do not
appear in resource timing. No private WebKit API was introduced. Source-backed
module discovery supplies the missing evidence.

## Implemented production behavior

- Native rendering diagnostics retain bounded load/error events, fixed runtime
  error categories, and control counts. They omit input values, raw error text,
  DOM text, and resource query strings. Separate budgets reserve runtime errors
  even after a large module graph exhausts the resource-event budget.
- Native page observation identifies module preloads and explicitly records
  whether an import map is present. Unknown or present maps cannot authorize
  the module traversal implemented here.
- A separate signed `h1_native_module_observation_v1` workflow binds the exact
  native observation and resource-manifest digest. It grants zero account
  actions. The production route parses actual script sources with Tree-sitter;
  it never executes downloaded JavaScript.
- Traversal recursively reads static imports and export-from dependencies only
  when currently scope-eligible or explicitly approved as exact script URLs.
  Literal dynamic imports remain deferred candidates unless explicitly selected
  as roots or also needed by a static import. Other imports remain candidates
  without requests. Requests carry research attribution, inherit no client credentials,
  and do not follow redirects. Authorization is checked around pacing, before
  every send, and before retaining a completed receipt. Scope is refreshed
  after collection.
- Bounds cover 512 exact resources/requests, 2 MiB decoded source per file,
  64 MiB total source, 600 seconds, and bounded graph metadata. The native
  manifest remains limited to 160 KiB. Computed dynamic imports are counted
  as unresolved rather than guessed; unsupported resolution or source syntax
  cannot produce a partial approved graph.
- Existing v1 resource manifests retain their scope-only semantics. Version 2
  adds an explicit per-resource page-dependency basis for selected public HTTPS
  resources outside active target scope. The exact basis is digest-bound through
  recipe, signup, login, native retention, and capture. No resource host becomes
  an active navigation, replay, or proof target.
- Version 3 additionally binds 2–8 exact native page observations, each with
  its URL and document hash. The review requires fresh receipts for the same
  researcher, program, current scope review, and origin. WebKit uses exact
  context matches, including query values and fragments. Foundry can observe
  additional pages while retaining the original module graph and requires
  explicit selection before signing those contexts.
- Capture preserves the full browser URL. For a fragment-bearing URL that
  exactly matches a signed v3 context, HTTP scope checking uses the URL without
  its local fragment. Existing no-fragment behavior is preserved, and unselected
  fragments do not gain permission.
- Page contexts support canonical uppercase percent escapes in query values,
  preserving the exact encoded bytes. Malformed/lowercase escapes, decoded
  percent signs, controls, and DEL are rejected. Host, path, fragment, resource
  URL, and v1/v2 restrictions are unchanged. Signup admission, final submit
  revalidation, recipe review, and capture use the same selected-context HTTP
  scope mapping. Replay waits for the exact selected URL rather than only its
  origin and path; legacy observation behavior is unchanged.
- Foundry exposes module observation and an explicit selection action for
  in-scope startup resources. Deferred imports and outside-scope dependencies
  require individual selection.

The actual deployment also exposed a JavaScript grammar gap for reserved names
in named imports (`if as ...`). The parser normalizes only the exact known AST
recovery shape in temporary parser input, then requires a completely error-free
reparse. Original source hashes and dependency-string offsets are retained;
normalized source is never executed or returned. Positive reserved-name cases
and malformed near-misses are covered by focused tests.

Local reconstruction from already fetched sources found 238 startup modules,
15 deferred-only candidates, and no missing static dependencies. The earlier
collector reached its resource limit by following optional lazy feature imports;
the corrected traversal stays within the same limit without fetching those
features. This cached analysis is not itself a live rendering or account result.

The parser dependencies are pinned in both `pyproject.toml` and
`requirements.txt`: `tree-sitter==0.27.0` and
`tree-sitter-javascript==0.25.0`.

## Verification record

The final live static graph completed with 239 paced source GETs and 6,771,458
decoded bytes. Three successful traversals were retained as the page-context
implementation evolved; each had those counts. These numbers describe the
recorded traversals, not aggregate implementation-session traffic. Selecting its startup resources produced four forms, 17 inputs,
eight visible interaction controls, and zero runtime errors in native WebKit.
The five original outside-scope script declarations remained blocked and were
not required to render the email form. This is live-observed form readiness,
not account creation evidence.

The actual first email form posts to `/auth/getLoginTypeForEmail`. An owned
alias submission redirected to `/signup?email=<owned-alias>#name_and_password`.
That page was blank because the existing resource manifest applied only to the
initial exact page URL. The first recipe stopped before its account-creation
submit; its vault audit records `reserved` followed by `released`.
Exact observed continuation-context support is implemented and passed the
owned HTTPS WebKit fixture. The later live continuation and account results
are recorded below; no wildcard query, fragment, or resource-host permission
is implied.

The live literal-plus continuation rendered one profile form, 12 inputs, and
zero runtime errors, but its bootstrap email contained a space in place of the
owned alias's `+`. No account was submitted from that page. The recorded flow
now observes that actual transition and explicitly navigates to the separately
observed encoded-plus continuation. Each persona has its own recipe, and the
private live check compares the rendered bootstrap email with the vault email
before permitting the test submission. Independent signed-in identity proof
remains a separate requirement for recording account success.

The encoded continuation also exposed a native navigation race: WebKit's
cancellation of an older form navigation could fail the newer awaited explicit
navigation. The production window now pairs its continuation with the exact
`WKNavigation` returned by that load. Only matching success/failure callbacks
settle it. Four real-WebKit tests cover cancellation, genuine failure, overlapping
requests, and a blocked redirect followed by an authorized navigation.

After that fix, both Alice and Bob completed their separate production Foundry
recipes without a replay error. Each reached `UNVERIFIED` in a distinct retained
native session, with generated credentials stored in the local vault. Airtable
sent each owned HackerOne alias a confirmation email. These are actual account
submissions, not fixture results or an account-success receipt.

The independently fetched authenticated root response was HTTP 200,
`text/html; charset=utf-8`, and 174,658 UTF-8 bytes without truncation. Its
SHA-256 was `86d4778275d60c345b435eab086a06a7fc4ef2eeaf6cd53a703c7503c55b5e96`.
The new bounded parser reads literal `window.initData` and
`window.resolveLiveappDataPromise(...)` objects without executing JavaScript.
It requires agreement between both session IDs and the selected
`rawUsers[sessionUserId].id`, logged-in state, and no public-share state. The
actual response contained several users; only the session-owned user matched
the vault persona. The initial email-verification flag was false.

The browser's credential-omitted manual fetch returned opaque status 0, which
does not establish the underlying redirect. A separately authorized,
credential-free HTTPX preparation GET with the same explicit research header
observed HTTP 301, exact Location `https://www.staging.airtable.com/`, and the
67-byte text body `Moved Permanently. Redirecting to https://www.staging.airtable.com/`.
No redirect was followed. The Airtable verification profile explicitly names
the separate anonymous HTTPX and authenticated native-cookie transports and
binds that exact response contract. It does not relabel an opaque response as
a denial or claim both reads used the same browser transport.

## Owned email confirmation

Opening the confirmation link requires the original signed-in account session.
A separate anonymous observation redirected to login, so it was not used as
confirmation-page evidence or granted broader resources. The retained account
page supplied the exact verifier entrypoint. Its attributed source GET returned
HTTP 200 and 2,695 decoded bytes, SHA-256
`7a8484dc782e54d1bcecfaa96a5abb78ff3f1d63da6bdc976589291f3d27ac1f`.
The actual entrypoint and its already observed request helper establish a POST
to `/auth/verifyEmail`, JSON fields `userId`, `verificationToken`, and `_csrf`,
and the `X-Requested-With: XMLHttpRequest` header. No request schema was guessed.

Foundry now reviews and separately signs this ordinary owned-account setup
action. The zero-account envelope binds the exact pending job, original signup
authority, persona, retained native session, resource manifest, current H1
review, confirmation-link hash, request contract, and three-request budget.
It performs an authenticated root GET and an exact confirmation-page GET,
requires their session-owned identity and mailbox token to agree, then sends
one confirmation POST through the existing ordinary native session transport.
The CSRF value remains in the JSON body as in the actual page implementation.
Current authorization and native binding are checked around requests; a durable
pre-dispatch claim prevents repeating a POST with the same envelope after a
transport failure. Redirects are not followed. Receipts retain hashes and
status, not email links, tokens, cookies, HTML, or response bodies.

Confirmation never changes the signup job to verified. An already confirmed
owned identity needs no POST. The separate account-verification workflow still
requires both its explicit anonymous control and authenticated identity with
`isEmailVerified` true before it can issue account success. The native UI has
a secret link field, review and confirmation actions, fixed redacted errors,
and a separate verification action. Mailbox-link retrieval remains an owned
mail handoff rather than a universal unattended mailbox integration.

## Completed live account result

Both production confirmation calls returned HTTP 200 with `submitted` and
`account_verified: false`. Each used exactly two authenticated GETs and one
confirmation POST; all three responses were HTTP 200. The subsequent,
separately signed independent verification returned `verified` for both Alice
and Bob with `airtable_hydration_cookie`. Each persona has exactly one active
account-success record, a valid identity capsule, and a valid verified restart
receipt. Their personas and native sessions are distinct.

The capsule byte hashes are:

- Alice: `sha256:4d6f58903456c8584c7faf3cf3ac75cb8930ce9b922dea0ae4a367f1b09aeece`.
- Bob: `sha256:1ce64442539b66b66071ceb9c4c886cb3c510684f79de50aeafc072276e5369c`.

The existing capsule validator verified stored bytes and Merkle blocks; the
verified receipt loader independently rebuilt the signed authority and audit
linkage. A backend-only restart then restored both jobs through the production
verified-resume endpoint. It sent no target-site requests and preserved both
original native sessions. The private attach helper initially attempted to
load the superseded pending receipt; selecting the validated verified receipt
corrected that harness issue without changing production code or proof rules.

Live execution used the production Foundry API and actual retained native
WebKit sessions. The final confirmation UI was compiled and exercised by
XCTest; it was not clicked in the live run because that would require replacing
the app process holding these nonpersistent account sessions. The windows
remained in the background. Credentials and mail links remain in the private
local pilot/vault, outside the repository and the sanitized acceptance archive.

## Final validation

Focused backend, parser, native, and real HTTPS WebKit checks passed. The
module fixture proves that exact parent and child scripts load during initial
load, capture, and capture restart, while raw fetch of the same child remains
blocked. It also proves that a late runtime error survives more than 64
successful resource loads. The final full Python regression completed with **7,066 passed, 25 skipped,
and two existing ldap3/pyasn1 deprecation warnings**, exit zero, in 525.51
seconds. The exact command was
`/Users/jason/Developer/sentinelforge/.analysis-venv/bin/python -m pytest tests -q`
with the analysis venv on PATH and an isolated temporary `SENTINEL_DATA_DIR`.
No backend source changed after this suite started. The focused confirmation
gate separately passed all 66 positive and negative tests, including production
route registration and actual FastAPI validation-error redaction.

This change expands explicitly authorized static-resource loading and bounded
module-source observation. It additionally implements a separately signed, bounded owned-account email
confirmation action and independently verified Airtable account completion.
It preserves offensive capability, active target scope, the original account
creation budget, and report-submission behavior. Resource grants remain
resource-only; confirmation grants do not authorize scans or findings.


The final native gate used `xcodebuild build-for-testing` and
`test-without-building` on macOS arm64 with a separate derived-data directory
and bundle identifier. All **23 selected XCTest cases passed** with zero
failures. This test build disabled code signing and excluded Metal sources;
no Metal or model surface was changed. The separate owned HTTPS WebKit probe
passed exact parent/child module loading, capture/restart persistence, query
and fragment context restrictions, and raw-request/navigation denial. The
Python/Swift URL comparison covered **2,196 cases with zero mismatches**.

The final `scripts/local-security-check.sh` passed: 529 Python files compiled,
no new forbidden calls or potential hardcoded secrets, and no new Bandit or
Ruff findings. The existing baselines remain 24 Bandit and 262 Ruff findings.
`git diff --check` passed, and independent integration reviews found no
remaining material issue in the affected paths.

## Evidence and repository state

The sanitized durable archive is
`~/Library/Application Support/SentinelForge/acceptance-evidence/h1-airtable-signup-20261226/`.
It retains the changed source/test/document bytes, full test and security logs,
URL alignment and owned WebKit results, and sanitized rendering/account/resume
summaries. Its index hashes every retained file. Original account evidence,
credentials, mail tokens, envelopes, and downloaded target sources remain
private and are excluded. The archive is also checked against the known pilot
passwords, API token, and confirmation tokens before retention.

The implementation was accepted on `codex/authority-conservation`, based on
`94e9920`. The archive preserves the validated worktree snapshot before the
subsequently authorized commit and push. The unrelated `.playwright-cli/`
directory was excluded. Both native sessions and the backend were retained at
the acceptance checkpoint; later work must recheck their current availability.
This closes the Airtable signup dependency; it is not a vulnerability finding,
completed bounty report, submission, or payout claim.
