# Airtable authenticated workspace handoff

Status: **suite-proved implementation; live-observed existing-account identity,
authenticated resource observation, and session-preserving policy handoff for
both owned accounts. Full workspace dependency collection remains open.**

This follows the [signup acceptance](H1_AIRTABLE_SIGNUP_RENDERING_ACCEPTANCE_2026-12-26.md).
The user authorized the authenticated workspace handoff and next implementation
slice, with a hard one-hour limit. Work began at 06:47:19 UTC on December 29.
The implementation and live actions below were completed within that limit.

## Production implementation

Existing-account login now explicitly supports `airtable_hydration_cookie` for
the reviewed Airtable staging origin and root identity endpoint. It preserves
the existing cookie-only login contract. Verification compares the owned vault
email against the session-owned, verified user in bounded native-cookie HTML.
The separate credential-free HTTPX control retains its actual HTTP 301 response
and exact redirect contract; it is not relabeled as a 401/403 or a native result.
Successful login retains the existing account window and its identity capsule.

The same identity format now reaches actual guided/exemplar, initial retirement,
derived-artifact, and one-use proof callers. The Airtable derived proof accounts
for 17 requests, including eight explicit identity/control reads; legacy proofs
remain at 13. The larger identity-endpoint allowance does not raise the existing
five-request ceiling on effect endpoints. Secure and vulnerable local fixtures
exercise these routes. No external artifact-effect proof is claimed here.

Foundry exposes an authenticated resource review and observation for an already
verified login. The backend rechecks the original signed login, current HackerOne
review, identity capsule and provenance, exact persona/session, page, and policy
digest. Its native caller reads the retained DOM under the same bindings and
rejects pending windows, active capture/recording, navigation, and overlapping
native operations. It retains resource declarations and evidence references,
not page HTML, credentials, cookies, or mailbox data. The observation performs
zero navigation and zero observer-initiated target requests. This is not a claim
that arbitrary page background JavaScript is globally network-idle.

A separate review/sign/apply flow installs selected resources into that same
verified window. It binds the old and new policy digests to the current page,
account proof, session, current H1 review, and exact retained observation chain.
Module observations must trace back to that authenticated observation. The new
zero-account envelope includes the transition reference, review marker, and
replacement manifest digest. The original login review is immutable.

Before dispatch, the backend writes a private, fsynced, exclusive claim. Native
WebKit compiles the replacement with the old rules still installed, checks the
retained registry and idle state again, then adds the new rules and removes the
old ones without an asynchronous suspension. Pre-install failure leaves the
old policy in place. The same webview, cookie store, persona and session remain.
Navigation, native scripts, interaction and capture cannot overlap this change.
The command itself never navigates or reloads the page.

A completed receipt supplies the separately validated active policy digest.
A lost response is reconciled by checking current state without redispatching
installation. Reconciliation still requires current authority, the original
observation's 15-minute freshness window, and a live login context. This slice
does not add durable recovery of an expired or restarted provisioned-login
context; future work must recheck or renew current session/evidence availability.

The production Foundry sheet includes review, sign/apply, and reconcile controls.
These client/native controls were compiled and tested. Live execution below
used the production API and native bridge from private background helpers;
it was not a click-through acceptance of every new SwiftUI control.

## Live result

The previous pilot's app and backend processes had exited. Their owned accounts
and vault credentials remained available. This run created no replacement
accounts. Private databases were backed up before reopening the existing store.

The public login module graph completed with 44 source GETs, 2,919,969 decoded
bytes, and 45 selected startup resources. A new native runtime required a fresh
retained observation, so this graph was collected twice. These counts describe
the recorded graph operations, not all browser or implementation-session traffic.

The first email continuation changed the actual page to `/login#password`.
The initial `/login`-only resource context did not render its password controls.
A separate native observation and existing v3 context review bound exactly
`/login` and `/login#password`. With those contexts, the password form rendered
and posted through its observed `/auth/login/` form. The first pending attempt
was preserved as expired/unverified and its window was closed; no verification
or account-success receipt was fabricated for it.

Both Alice and Bob then signed in with their existing vault credentials, reached
the authenticated staging root, and passed the production independent identity
verification. Each has a distinct retained native session and a valid identity
capsule. Each authenticated DOM observation returned nine resource declarations;
three in-scope direct resources were selected for an explicit handoff.

Both handoffs returned `applied`, `session_preserved: true`, one resource-policy
change, zero navigations, and zero handoff-initiated target requests. Bob's
subsequent explicit reconciliation returned `reconciled` without repeating the
native installation. The app remained behind the user's windows; foreground
checks continued to report Codex. Both verified windows and the background
backend were retained at the live checkpoint.

## Exact remaining workspace boundary

The workspace module collector refused `h1_module_graph_resource_limit`; it did
not retain or approve a partial module graph. The directly observed three-resource
handoff is therefore not evidence that all workspace modules render or execute.
No reload was performed by the handoff.

One separately attributed, credential-free read of the already selected workspace
entrypoint produced 423,021 bytes, SHA-256
`766ed2d91c214a66631e9c66030cfd4e3b53e15a020460bbf06db17cd514f2bf`.
Analysis of only those cached bytes found **653 unique static imports, nine
deferred imports, zero overlap, and zero unresolved computed imports**. The
analysis temporarily raised a counting limit in an isolated process; it did not
change production limits, execute target JavaScript, or fetch dependencies.

The current parser and candidate catalog, fetch budget, and selected native
manifest each permit 512 resources; graph collection permits 600 seconds with
at least one-second pacing. If all first-level static imports are eligible,
the root plus those imports alone requires 654 requests, before transitive
dependencies. Increasing only one constant would move the failure downstream.

The next implementation slice is bounded larger-graph discovery and continuation:
separate discovered candidates, admitted fetches, and selected installed resources;
preserve per-request scope/rate checks and source provenance; validate Python/Swift
manifest sizes together; and resume with current authenticated session evidence.
Then prove complete native workspace rendering and continue through the existing
paired capture, owned-resource lifecycle, cleanup and report workflow. This run
created no workspace resource, ran no external artifact-effect experiment, and
produced no vulnerability finding, bounty report, submission or payout claim.

## Verification and evidence

- Final Python suite: **7,184 passed, 25 skipped**, two existing ldap3/pyasn1
  deprecation warnings, exit zero, 541.71 seconds. Command:
  `/Users/jason/Developer/sentinelforge/.analysis-venv/bin/python -m pytest tests -q`,
  with that venv on PATH and an isolated temporary `SENTINEL_DATA_DIR`.
- Focused integration partition: **149 passed**, including 50 authenticated
  resource/transition tests. Airtable proof callers additionally have focused
  secure/vulnerable local-fixture coverage. The full suite includes these tests.
- Native `build-for-testing` passed; **34 selected native/client XCTest cases
  passed with zero failures** using an isolated background test host. Code signing
  was disabled and Metal sources excluded, as in the preceding acceptance gate.
  No Metal or model surface changed. Source hashes match the tested build.
- `scripts/local-security-check.sh` passed: 531 Python files compiled, no new
  forbidden calls, hardcoded-secret matches, Bandit or Ruff findings. Existing
  baselines remain 24 Bandit and 262 Ruff findings.
- `git diff --check` and independent integration/final-diff reviews passed.

The sanitized archive is
`~/Library/Application Support/SentinelForge/acceptance-evidence/h1-airtable-workspace-20261229/`.
It retains the source/test/document snapshot, validation logs, sanitized live
summary, cached-source counts and a SHA-256 index. Credentials, cookies, raw
HTML, target source bytes, private envelopes and full identity capsules remain
outside the repository and sanitized archive. The archive is checked against
the known pilot passwords, owned emails, and local API token.

The worktree is `codex/authority-conservation`, based on pushed commit `d00567a`.
This slice remains uncommitted. The unrelated `.playwright-cli/` directory is
preserved and excluded. This expands authenticated identity compatibility and
separately authorized exact-resource policy transitions. It preserves active
target/navigation/replay scope and account, effect and report authority. Live
traffic consisted of authorized account login/identity and resource observations;
no broader offensive target traffic was introduced.
