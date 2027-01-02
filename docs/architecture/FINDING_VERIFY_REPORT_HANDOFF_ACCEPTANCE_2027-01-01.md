# Finding to Verify to report handoff

This bounded integration slice runs on `codex/authority-conservation`, after
`884d248`. Work began January 1, 2027 at 23:13:01 UTC, including the preceding
commit/push checkpoint. Implementation and executed checks completed by
23:26 UTC, within the one-hour maximum.

## Repository checkpoint

The previously completed work was separated into two authorized commits:

- `391a2d3`: recorded Foundry research in production scans and its acceptance.
- `884d248`: desktop chat approvals, investigation/report/graph state, and the
  broken timeline integration fixes.

The execution tool refused `git push origin HEAD:refs/heads/codex/authority-conservation`
before process creation: approval was required by runtime policy while the
session was configured never to request approval. No alternate transport was
used. These commits remain local. The handoff changes described below remain
uncommitted for review; historical `.playwright-cli/` captures are untouched.

## Implemented production path

1. Findings in Target Scan and Proof Lab, and individual Bounty report cards,
   expose **Open in Verify**. The mounted MainWindow navigation consumes a typed
   request containing the exact canonical owner, finding, and source revision.
   New valid navigation clears the previous displayed report and invalidates
   pending report generation. A scan or source-revision change clears the handoff.
2. Bounty report payloads identify each candidate's canonical owner and the
   owning read model's source revision. Child reports retain child coordinates
   inside a parent scan response. Native list identity includes the owner, so
   equal finding IDs from different assessments do not select each other.
3. Verify lists and reuses the exact workbench, creating one only if absent.
   Session and candidate responses are checked against the requested binding.
   Reopening a freshly validated backend workbench preserves its live transcript,
   persona credentials, and selected origins; a conflicting binding is refused.
   Raw credentials and exploratory transcripts remain memory-only.
4. Verify reads the existing candidate through GET. It does not automatically
   dispatch an exchange or promote exploratory data. The existing backend
   receipt, provenance, lineage, identity, and H1 report-review checks remain
   authoritative. Candidate failure keeps the workbench and displays its error.
5. Candidate responses separately identify `source_session_id`,
   `source_revision`, and `workbench_id`. Existing candidate-specific
   `canonical_revision` semantics remain unchanged. The native client checks
   source/finding/workbench binding and the reproduction shape before display.
6. Both captured request recipes and non-replayable evidence attestations display
   the complete server-rendered submission Markdown. Zero-entry attestations
   are no longer blank. **Copy Report** copies that exact Markdown.
   **Open in Report Composer** carries the exact candidate, identifies its source
   and target, and selects the Report tab without regenerating another finding.

Async open, polling, candidate, Send, and Promote responses cannot repopulate a
superseded selection. A manual Send invalidates cached proof before dispatch,
including on error, and serializes competing candidate/promotion operations.
Explicit finding handoffs enforce the selected revision. Manually selected or
clipboard-opened workbenches can load a newer server-revalidated candidate after
new evidence; they still enforce exact canonical owner/finding/workbench binding.

## Executed verification

The existing analysis interpreter ran the focused backend set:

```sh
/Users/jason/Developer/sentinelforge/.analysis-venv/bin/python -m pytest -q \
  tests/unit/test_verify_handoff.py \
  tests/unit/test_verify_console.py \
  tests/unit/test_h1_scan_report_link.py \
  tests/unit/test_candidate_report_endpoints.py \
  tests/unit/test_ocb_s19_candidate_assembly.py \
  tests/unit/test_h1_report_hold.py \
  tests/unit/test_submission_candidate.py
```

Result: **101 passed**. The new persisted-proof tests exercise both reproduction
shapes with target requests explicitly denied, verify source versus candidate
revision, preserve transcript/persona state, refuse conflicting bindings, and
keep H1 holds effective. The linked-report test checks a parent envelope carrying
the child's distinct canonical owner and source revision. Output was captured
in the tool response, not saved as a separate log.

The separate `tests/integration/test_report_view_consistency.py` run passed
**5 tests**, for **106 passing Python tests** in this slice.

Native validation:

```sh
xcodebuild -project ui/SentinelForge.xcodeproj -scheme SentinelForge \
  -configuration Debug -destination 'platform=macOS' \
  -derivedDataPath /tmp/sentinel-integration-20270101-build \
  CODE_SIGNING_ALLOWED=NO build-for-testing
```

The final build-for-testing passed. The generated test-run configuration was
copied to `Build/Products/VerifyHandoff.xctestrun` in that derived-data directory,
with both test environment dictionaries set to:

- `SENTINEL_BACKGROUND_AUTOMATION=1`
- `SENTINEL_EXTERNAL_BACKEND=1`
- `SENTINEL_API_PORT=18767`
- `SENTINEL_DATA_DIR=/tmp/sentinel-verify-handoff-20270101-test-state`

`xcodebuild test-without-building` ran **36 tests, zero failures**:

- 10 `VerifyHandoffTests`: exact create/reuse, response-binding rejection, stale
  open/read/poll replies, candidate hold/retry, both reproduction shapes,
  navigation invalidation, manual revision refresh, and failed-Send invalidation.
- 18 `InvestigationStateTests`: existing investigation regressions plus six
  handoff cases covering parent/child source identity, stale/missing ownership,
  report selection, source invalidation, and late report generation.
- 5 existing `ActionApprovalTests`.
- 3 existing `CriticalPathTests` scan-start request cases:
  `testScanStartUsesTargetAccountProfileWithoutManualProgramHandle`,
  `testScanStartSendsElectionAndSignupExecutionOnlyWhenSelected`, and
  `testScanStartSendsSignedH1PeerURL`.

The app-hosted test process used background-window mode and isolated state;
native API tests intercepted traffic through URLProtocol. The host did not
start a production backend. XcodeGen registered the new test file; unrelated
project identifier and scheme churn was removed before the successful build.

`scripts/local-security-check.sh`, with the analysis environment on `PATH`,
passed: 539 Python files compiled, no new findings beyond the existing
24 Bandit / 262 Ruff baseline. Final diff and whitespace review passed.

Artifacts:

- `/tmp/sentinel-verify-handoff-20270101-native.xcresult`
- `/tmp/sentinel-verify-handoff-20270101-native.log`
- `/tmp/sentinel-verify-handoff-20270101-build-final.log`
- `/tmp/sentinel-verify-handoff-20270101-report-consistency.log`
- `/tmp/sentinel-verify-handoff-20270101-security.log`

## Evidence boundary and product effect

This is focused-tested native/API integration. It is not a fresh VAL twin
rerun, visual click-through, installed-app replacement, full regression suite,
live-target proof, report submission, or payout evidence.

For an operator, an existing finding can now lead to its retained proof and then
the matching report without copying identifiers or sending another request.
For example, a child assessment's evidence-only finding opens a complete
attestation report even though it has no replay commands. Evidence-only output
does not become a replayable exploit, and a held or invalid candidate does not
become an eligible report merely by opening Verify.

Offensive capability, target traffic, and execution authority are preserved.
This slice improves access to existing proof and reporting capabilities. Manual
research controls remain available under their existing backend checks; no
automatic target request or external submission was added.
