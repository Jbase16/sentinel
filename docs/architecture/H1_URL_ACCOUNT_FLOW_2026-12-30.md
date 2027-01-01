# URL-driven Foundry account flow

This slice connects the existing HackerOne admission, Foundry recipes, vault,
native login verification, signup orchestrator, and cross-principal scan path.
The account coordinator is shared across targets. Target configuration is data;
there is no new target-specific signup implementation.

## Operator entry and production path

In Bug Bounty mode, the native scan view has a **Reuse or create Foundry test
accounts** switch. Its request is equivalent to:

```json
{
  "target": "https://notes.example.test/app",
  "mode": "bug_bounty",
  "account_flow": true
}
```

The switch is opt-in and is incompatible with explicit persona JSON, normalized
scope JSON, behavioral profiles, or separately selected account/scope envelopes.
Existing callers retain their existing behavior. An explicit HackerOne handle
is optional; supplying one still uses current API admission.

The production dependency chain is:

1. `ScanControlView` → `HelixAppState` → `SentinelAPIClient` → `/v1/scans/start`.
2. `begin_scan_logic` resolves the URL's program, preferring a saved exact-origin
   target association. Without one, it inspects the accessible HackerOne program
   catalog and complete structured scopes. Ambiguous matches require an explicit
   handle. Catalog resolution sends no requests to the target.
3. Existing current HackerOne admission, program conduct, exclusions, manual
   scope narrowing, and native-origin checks run before account preparation.
4. `prepare_account_flow` loads the exact target profile and signed parent,
   checks current review and recipe bindings, selects existing account identities,
   and persists only missing identity allocations in the vault.
5. The scan's background runner calls `execute_account_flow` before the selected
   research phase, election, reasoning, tools, or active verification. It prepares
   the two owned worlds required by the existing paired-account paths.
6. A saved `research_mode = "h1_derived_artifact_capture"` selects the existing
   H1 native research phase using that verified pair and its signed child
   envelope. The original scan retains the references used by guided discovery
   and report continuation. Without a research mode, existing ordinary account
   scans retain their provisioned-account election path. This account phase
   creates no finding and changes no report promotion or submission rule.

## Recorded target configuration

The authenticated `/v1/foundry/target-account-profiles` POST/GET routes and
`/{program_handle}?origin=...` GET route store references to existing Foundry
recipes and personas. Profiles are private, atomic files under
`SENTINEL_DATA_DIR/target_account_profiles` (or the existing user data root).

A profile contains the program, exact HTTPS origin, login recipe, identity-read
URL and email pointer, optional signup recipe, permitted signup flag, account
budget, existing/provided persona references, and optional native resource
manifest. It also references an approved parent envelope permitting
`h1_account_acquisition` and the existing `behavioral_object_authorization`
workflow. Target profile registration sends no target requests and grants no
authority on its own.

The optional `research_mode` currently supports the existing H1 derived-artifact
capture workflow. It selects the existing behavioral-phase-only contract; it
does not combine native account sessions with legacy HTTP persona authentication.
Research context is exposed as `account_flow.research` and persisted under
`behavioral_one_click.account_flow_research`. It contains program, origin,
identity configuration, persona references, and the capture envelope reference;
it contains no passwords, cookies, or native session IDs. Native guided sheets
prefill these references while retaining existing exact action/profile reviews.

See the [account-to-research integration record](H1_ACCOUNT_RESEARCH_REPORT_ACCEPTANCE_2027-01-01.md)
for the current execution and validation boundary.

An optional `recorded_research` configuration now lets the URL scan execute the
reviewed initial research lifecycle and verified retirement using those acquired
accounts. The no-traffic `/v1/foundry/recorded-research-review` endpoint returns
the exact content marker to bind in a signed parent that explicitly permits
`h1_recorded_research`. The saved profile retains the normalized steps and
retirement locators. See the
[recorded research integration record](H1_RECORDED_RESEARCH_ACCEPTANCE_2027-01-01.md)
for the six-phase execution and acceptance boundary.

The parent must bind the current HackerOne review, researcher, origin, lifetime,
and budget. Explicit parent persona/recipe constraints remain binding. A parent
with empty source maps delegates bounded selection/allocation at that target;
an explicitly empty origin-bound source list does not. Incompatible narrower
capture/per-persona recipe contracts are rejected instead of discarded.

Login recipes use the existing `SignupRecipe` representation with
`provenance.purpose = "login"`, persona-bound credentials, same-origin navigation,
and a bounded completion observation. Signup recipes retain the existing
reviewed account-submit boundary and independent account-verification contract.
The profile binds complete recipe hashes, so editing a saved recipe requires
an explicit profile update. Profiles contain no passwords or session cookies.

## Account lifecycle

- Existing or program-provided identities are selected before new allocations.
  Previous account records remain reusable across signup-recipe revisions.
- A retained session receives an anonymous control and an authenticated identity
  check. Mere window existence never establishes current authentication.
- A closed session replays the saved login recipe. Explicit authentication
  rejection permits retirement of only the exact owned native window, followed
  by login using its existing credentials. Other identity, scope, transport,
  or native-session mismatches do not trigger a new signup.
- Signup and login can use different recorded resource manifests. A healthy
  retained signup window is proved under its own current manifest without
  navigation; an expired session is reopened using the login manifest.
- Signup creates only the missing identities. Allocations and counted attempts
  survive reruns. Submitted or uncertain attempts recover via verification or
  login rather than another registration.
- A verified signup whose native rekey temporarily failed resumes its original
  local handoff before a fresh identity check; it does not orphan another window.
- Scan cancellation and the bounded signup wait stop the exact replay and await
  cleanup. Pre-submit cancellation releases the reservation. A submission that
  may have reached the target remains an unverified, retained, counted attempt.
- Login envelopes have an account-creation budget of zero. Derived envelopes
  bind the exact signed parent; withdrawing or changing that parent invalidates
  its children at existing action checks. Historical standalone envelopes keep
  their previous semantics.
- Foundry's existing challenge handoff remains available for interactive email,
  MFA, and anti-bot steps.

## Evidence and operational boundary

The implementation is exercised through the real coordinator, saved profiles,
vault, envelope store, recipe replayer, signup orchestrator, and independent
identity verifiers on multiple fictional target origins. External HackerOne
responses and native transport are controlled test boundaries. Separate scan
tests reach the registered production start handler and prove account readiness
precedes the existing election/reasoning handoff, while failures stop it.

Validation on the final working tree:

| Partition | Result |
| --- | --- |
| Catalog/resolver, current active/path admission, and real coordinator composition | 185 passed: 43 resolver, 99 existing admission/scope, 43 coordinator |
| Parent/legacy authorization, profiles, login recovery, provisioned login, driver capture, signup/cancellation, scan routing, account sources, and election | 488 passed |
| Scan account-phase status/cancellation after its final update | 13 passed; supersedes the 12 scan-account cases in the preceding partition |
| Recovery after removal of an unused, non-probing session-lookup helper | 45 passed; supersedes those same cases in the larger partition |
| Isolated native build and selected request/retirement tests | Build succeeded; 6 tests passed |
| Native tested-source check | All 5 recorded source hashes still matched |
| Registered production routes | Scan start and target-profile OpenAPI paths present |
| Local security gate | Passed: syntax, Bandit and Ruff; existing baseline findings unchanged |
| Final diff whitespace and focused Ruff | Passed |

These partitions cover **674 distinct passing Python cases**; repeated narrow
checks are not counted again. The broadest test command for account integration
was:

```sh
/Users/jason/Developer/sentinelforge/.analysis-venv/bin/python -m pytest -q \
  tests/unit/test_h1_target_resolution.py \
  tests/unit/test_h1_active_admission.py \
  tests/unit/test_h1_path_scope.py \
  tests/unit/test_h1_account_flow.py --tb=short
```

The local security gate used the existing analysis environment's `bandit` on
`PATH`. Its first attempt occurred during an in-progress helper edit and lacked
that executable on `PATH`; the final invocation passed after the import fix and
environment correction. No failing check is counted as successful evidence.

The native app was built in an isolated background test bundle. Request
construction and exact pending/retained window-retirement policies were tested
without replacing the user's running diagnostic app or its retained sessions.
Native evidence is in `/private/tmp/sentinel-url-account-flow-native.xcresult`;
the setup and source hashes are in
`/private/tmp/sentinel-url-account-flow-native-setup.json`.

The evidence above records the original focused-tested implementation and native
build/test checkpoint. The subsequent
[native VAL account lifecycle acceptance](H1_URL_ACCOUNT_FLOW_VAL_ACCEPTANCE_2027-01-01.md)
adds lab-attested creation, retained reuse, and genuine session-expiry recovery
through this coordinator. It requires a recorded target
profile and a supported independent identity check; it does not learn an unseen
website's signup/login sequence from a URL. Cross-origin federated login is not
introduced by this slice. A cold catalog lookup can be slow because complete
structured-scope discovery is paced to HackerOne's endpoint limit; saved
exact-origin profiles avoid that enumeration for configured targets.

The slice expands account preparation and session-recovery automation. It adds
no vulnerability family or finding authority. It automates bounded account
traffic only under the existing current scope and operator authorization.
