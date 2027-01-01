# Production execution of recorded initial research actions

This slice moves the initial six research actions from the native acceptance
harness into the production URL scan. It extends the existing
[account-to-research integration](H1_ACCOUNT_RESEARCH_REPORT_ACCEPTANCE_2027-01-01.md)
and reuses its paired observation, guided lead store, verified retirement, and
original-scan proof/report continuation.

## Saved contract and authority

An optional `recorded_research` object on the existing target account profile
contains six ordered phases: owner create, owner issue, member baseline,
owner baseline, owner retire, and owner absence. Each phase uses the existing
Foundry `RecipeStep` model: one exact-origin navigation, bounded waits/fills,
and one final click. The existing retirement-locator contract identifies the
resource and marker that cleanup must independently verify.

Target-specific page URLs, selectors, values, and locators remain configuration.
Reviewed navigation can declare email query bindings such as `peer:email`, which
are URL-encoded from the actual acquired counterpart. Supported fills use
literal values or the vault's existing email/extra-username bindings. The
runner does not support vault-password or native-session value bindings.

The authenticated, no-target-traffic endpoint
`POST /v1/foundry/recorded-research-review` accepts `program_handle`, `origin`,
and `recorded_research`; it returns normalized configuration,
`authorization_marker`, and `workflow`. Saving that configuration requires a
current signed parent that explicitly permits `h1_recorded_research` and contains
the exact content marker once. Review returns a binding, not execution authority.
The configuration is checked again when loaded and immediately before actions;
an altered selector, actor, phase, locator, or value binding cannot use an old
grant. Existing profiles with no recorded configuration retain their behavior.

## Production execution

The normal URL/account request obtains and independently verifies its two native
accounts, then performs the existing paired H1 observation. If recorded research
is configured, the scan durably saves that original completed zero-lead witness
before invoking `run_recorded_research`. The outward scan status remains running
until the continuation finishes.

The coordinator validates the original source through the existing guided start,
derives distinct capture and retirement children, and journals cleanup
responsibility before the first recorded navigation. It checks the current
saved profile, parent, H1 review, scope, actor identity, and exact native session
before navigation and before every recorded action. The native driver also
checks its retained session before sending the command.

For each phase, navigation and initial waits position the account. The existing
observer starts native capture, then awaits a server-private callback that
performs the recorded fills/click. There is no polling of private `phase_live`
state and no detached action task. Capture shutdown waits for callback completion
or cancellation. Public request data cannot supply that callback.

After create/issue/read, the existing guided finish retains the lead under the
original scan. The coordinator then executes owner baseline/retire/absence, and
the existing retirement verifier must return a verified cleanup receipt before
the continuation can complete. Status is exposed under
`account_flow.recorded_research`, including the original lead, six completed
phases, cleanup result, and retirement receipt reference.

An uncertain action is not retried. Failure or cancellation stops subsequent
actions, exposes an incomplete/cancelled continuation, preserves the original
completed witness, and leaves any unresolved cleanup obligation durable. The
coordinator does not manufacture a finding or change the original observation
summary.

## Native acceptance boundary

The new opt-in cases start both owned VAL S24 twins from a normal URL/account
request and an empty vault. The test configures the recorded workflow and
handles the existing email-confirmation handoff. During the scan, test-operated
research click helpers are forbidden. Before any downstream test-operated proof
steps begin, the independent lab ledger must contain exactly these six ordered
product requests: document create, artifact issue, artifact read, owner read,
retirement, and owner post-retirement denial. The retained lead and verified
cleanup must already exist under the original scan.

The test then exercises the existing guided exemplar/fresh-capture/proof/report
continuation to verify that the automatically retained lead still reaches the
canonical report flow. Those later phases remain test-operated in this slice.
HackerOne snapshots are synthetic for the owned VAL origin; target actions,
native capture, receipts, retirement, proof, and reporting are real. No lab
implementation or Swift source changes are required by this slice.

## Executed native acceptance: January 1, 2027

Both selected native cases passed on the same unchanged production bytes:
vulnerable **1 passed in 255.46 seconds**, secure **1 passed in 245.51 seconds**.
The tests were selected separately; the successful vulnerable case was retained
when the secure case ran, without repeating a successful unchanged proof.

| S24 twin | Production initial actions | Initial lead | Initial cleanup | Later proof/report result | Total target requests |
| --- | ---: | ---: | --- | --- | ---: |
| Vulnerable | 6 | 1 | Verified | Confirmed stale-artifact effect; 1 draft report | 120 |
| Secure | 6 | 1 | Verified | Revocation honored; 0 vulnerability reports | 118 |

Each case created and email-confirmed exactly two owned accounts, kept their
native pair through proof, and made 54 target requests through account creation,
observation, and production initial cleanup. The independent ledger checked the
six product actions in order before the later guided proof continuation. Final
proof cleanup passed, both owned app/backend processes stopped, two generated
mail messages per case were removed, and the original runtime, three seed users,
zero sessions, and clean artifact state were restored. The final
`make lab-health` passed with the original S25 secure configuration, no faults,
and zero clock offset.

Independent evidence bindings:

- Vulnerable original scan: `f091ca51-9c7a-4534-977d-a4bb68980091`.
  Run: `val-recorded-research-vulnerable-4768283f6658`.
  Ledger SHA-256: `21a116ce5daa5d90194b9078129bc07033bcc04a11d8134fbd49b0a84f3e1def`.
- Secure original scan: `159d9bc0-7c33-45b7-9300-cfacad2381d6`.
  Run: `val-recorded-research-secure-dce24a6aa67c`.
  Ledger SHA-256: `3b4243eb016fdf58a8c476195d16aa55c4ca6c6ad43f093ba800f5eac11b4e64`.

Local artifacts:

- [Vulnerable native log](/private/tmp/sentinel-recorded-research-native-debug2-20270101.log),
  [evidence](/private/tmp/sentinel-recorded-research-native-debug2-20270101/test_recorded_url_scan_perform0/account-research-evidence.json),
  and [draft report](/private/tmp/sentinel-recorded-research-native-debug2-20270101/test_recorded_url_scan_perform0/report.md).
- [Secure native log](/private/tmp/sentinel-recorded-research-native-secure-20270101.log),
  [evidence](/private/tmp/sentinel-recorded-research-native-secure-20270101/test_recorded_url_scan_perform0/account-research-evidence.json),
  and [no-finding report](/private/tmp/sentinel-recorded-research-native-secure-20270101/test_recorded_url_scan_perform0/report.md).
- [Source manifest](/private/tmp/sentinel-recorded-research-source-evidence-20270101.json):
  14 changed source/test files based on `2dc31728829a4b7ce777ca802162e3c94c75dde4`;
  both relevant VAL source files remain unchanged from the preceding acceptance.
- [Native build manifest](/private/tmp/sentinel-account-research-native-20270101/native-build-evidence.json):
  all 67 Swift/project source and three runtime hashes matched, so the existing
  background-only app was reused. No Swift build or XCTest rerun was needed.
- [Final lab health](/private/tmp/sentinel-recorded-research-lab-health-20270101.log).

The first diagnostic exposed a real vault-interface mismatch before recorded
research dispatch: `ResearchPersona` has no `.username` property. The runner
now uses filtered `as_binding_dict()` values, including the existing
`extra_username` field. Focused coordinator fixtures now instantiate the actual
persona model. The corrected vulnerable and secure runs above passed.

Focused verification on the final implementation:

- Full isolated Python regression: **7,556 passed, 30 skipped**, exit 0, in
  607.21 seconds, with two existing `ldap3`/`pyasn1` deprecation warnings.
  Native/live opt-ins were disabled; native acceptance ran separately above.
  [Regression log](/private/tmp/sentinel-recorded-research-regression-20270101.log).
  Production bytes were unchanged throughout this run. Its collection preceded
  the three late coordinator drift variations; those are covered by the final
  15-case focused run below.
- Contract/profile suite: **83 passed**.
- Coordinator, scan wiring, guided/source/retirement suite: **113 passed**.
  Three later scope/session/review-drift variations were then added; the final
  coordinator file's **15 cases passed**. These counts overlap.
- Awaited capture callback success, failure, and cancellation: **3 passed**;
  cancellation drains the callback and clears the capture rather than leaving a
  detached action. Existing persona-observation cases also passed.
- `scripts/local-security-check.sh`: **passed**, 539 Python files compiled and
  no new prohibited calls, secrets, Bandit findings, or Ruff findings. Existing
  baseline debt remains 24 Bandit and 262 Ruff findings.
  [Security log](/private/tmp/sentinel-recorded-research-security-20270101.log).
- Focused Ruff, final diff review, and `git diff --check`: passed.

## Product meaning and scope

Given a configured target and its reviewed recorded workflow, Sentinel can now
acquire the accounts, perform the initial research lifecycle itself, retain the
resulting lead, and verify retirement before returning scan completion. For
example, the recorded document-export workflow creates a document, issues its
export to the acquired peer, observes that peer's read, then retires and checks
the initial document without an operator supplying those clicks.

This expands production automation and adds an explicit recorded-action
authorization mode. Configured runs perform the reviewed lifecycle's navigation
and mutations in scope. Existing account-only/observation grants, target scope,
proof requirements, and report-promotion authority are preserved. It does not
learn an unfamiliar site's workflow automatically or automate the later
exemplar/profile-review/proof phases yet.
