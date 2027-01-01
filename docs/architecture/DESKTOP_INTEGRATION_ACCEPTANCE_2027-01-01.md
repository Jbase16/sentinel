# Desktop integration: approvals, investigation state, and timeline

This slice repairs the existing desktop research surfaces on
`codex/authority-conservation`, based on `2dc31728829a4b7ce777ca802162e3c94c75dde4`.
The previous recorded-research changes remain in the working tree. This record
covers only the integration work described below; it does not renew unrelated
VAL or live-target acceptance.

Work began January 1, 2027 at 22:51:49 UTC with a one-hour maximum.
Implementation and verification completed by 23:06 UTC, within that limit.

## Implemented behavior

- Chat action approval/denial uses the registered `/v1/ai/actions/...` routes.
  The desktop removes a pending action only after a matching action/status
  acknowledgment. Failure remains visible and retryable; simultaneous duplicate
  or conflicting decisions are prevented. Existing backend execution admission
  remains authoritative.
- An explicit active scan session and context generation bind desktop results,
  report requests, diagnostic PoCs, graph requests, and analysis. Scan start uses
  the actual server-returned session ID. Historical SSE start notifications
  trigger authoritative status refresh instead of selecting an old event's ID.
  Results-first startup refreshes status again after establishing its session.
- Switching scans immediately clears old results, cached reports, diagnostics,
  graph state, and old status metadata. Empty new results are accepted. Late
  responses cannot restore the previous investigation or overwrite a newer
  request; missing results clear report and graph displays.
- Results expose their canonical session revision. Generated report responses
  separately expose `source_session_id` and `source_revision`; their existing
  candidate `canonical_revision` is unchanged. Desktop reporting checks source
  identity/revision and invalidates output after result revision changes.
  Bounty requests also check the selected filter/platform and returned session.
- Graph state binds session, graph hash, evidence revision, request order, and
  invalidation epoch. A graph must match the current result revision when known.
  Late analysis/insights are ignored; the renderer consumes only current-bound
  results, and selection is reset when the snapshot changes.
- The broken global Time Travel scrubber is no longer mounted. Its unused view
  helper and underlying event/Audit infrastructure are preserved. This does not
  implement complete historical replay.

## Executed verification

Focused Python suites, with no target transport:

1. `tests/unit/test_ai_action_routes.py`,
   `tests/unit/core/test_tool_execution_admission.py`, and
   `tests/security/test_exec_injection.py`: **59 passed**.
2. `tests/unit/test_candidate_report_endpoints.py`,
   `tests/integration/test_report_view_consistency.py`, and
   `tests/unit/test_ocb_s19_candidate_assembly.py`: **45 passed**.
   The new persisted-ledger test distinguishes source revision changes from a
   stable finding/candidate revision.
3. `tests/unit/test_scan_behavioral_one_click.py`,
   `tests/unit/test_native_graph_snapshot_contract.py`, and
   `tests/unit/test_native_timeline_visibility.py`: **59 passed**.
   The graph contract checks also passed after the final cross-view revision
   guard was added.

Native verification uses the existing Xcode application/test target. New test
files were registered in the project without retaining unrelated XcodeGen
identifier or scheme changes. The test host uses an isolated data directory,
background-window mode, and external-backend mode against an unused loopback
port; API test traffic is intercepted by URLProtocol. No model or target request
is needed for these tests.

- Debug `build-for-testing`: passed.
- Final selected native XCTest execution: **20 passed, zero failures**.
- `ActionApprovalTests`: five cases for route/acknowledgment, failure/retry,
  authentication failure, malformed success, and duplicate/conflicting clicks.
- `InvestigationStateTests`: twelve cases covering positive report/diagnostic
  output, scan changes, late success/error, empty results, revision mismatches,
  filter/request ordering, graph ordering, missing results, and startup races.
- Three existing scan-start request tests: passed with a production-shaped
  session acknowledgment fixture.
- The compiled pure Swift graph freshness harness passed session, request-order,
  hash/revision, cross-view revision, invalidation, and reappearance scenarios.
- `scripts/local-security-check.sh`: passed; 539 Python files compiled, no new
  findings above the recorded 24 Bandit / 262 Ruff baseline.
- Final diff review and whitespace check cover accidental changes and preserve
  the earlier recorded-research work.

Final native result and log paths:

- `/tmp/sentinel-integration-20270101-native-reviewed.xcresult`
- `/tmp/sentinel-integration-20270101-native-reviewed.log`
- `/tmp/sentinel-integration-20270101-build.log`
- `/tmp/sentinel-integration-20270101-python.log`
- `/tmp/sentinel-integration-20270101-security.log`

## Evidence boundary and product effect

This is focused-tested desktop/API integration, with native app-state execution
and a compiled desktop app. It is not a fresh visual click-through, full Python
regression, VAL twin rerun, or live-target finding. Existing unrelated native
compiler warnings remain. No commit, push, installed-app replacement, or external
target activity is part of this slice.

For an operator, approving an action now either receives a confirmed decision or
stays visible with an error. Moving from a scan with findings to a new empty scan
clears the old report and graph, even if the old requests finish later. The
misleading Time Travel control is hidden rather than offering inconsistent
historical state.

This restores existing approved-action behavior and preserves offensive research
capability, target-scope admission, and execution authority. It adds no new
vulnerability technique or automatic target activity.
