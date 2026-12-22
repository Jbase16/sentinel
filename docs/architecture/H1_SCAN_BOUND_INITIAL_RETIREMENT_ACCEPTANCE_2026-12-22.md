# H1 scan-bound initial retirement, 2026-12-22 UTC

Status: **implemented, suite-proved, and owned-VAL lab-attested on the identified
uncommitted source manifest.** The complete zero-lead URL scan to guided
discovery, verified initial retirement, existing proof, and parent report path
passed against both twins.

The user explicitly requested verified retirement of the initial discovery
resource so its cleanup obligation can close and the existing proof workflow
can continue. This extends the historical nonexecuting lead boundary in the
[interactive discovery work order](H1_SCAN_BOUND_INTERACTIVE_DISCOVERY_WORK_ORDER_2026-12-20.md).

## Implemented production path

`h1-initial-retirement-start` accepts the retained original scan/capture/candidate
triple, current H1 program and native owner/member sessions, a fresh signed
controlled-workflow envelope, and typed resource/marker locators. It reloads the
version-two lead and its original private capture. Creation, producer request,
and member baseline must bind one exact synthetic owned resource and marker.
The typed lead loader now preserves version-two fields, including the cleanup
obligation reference, when reconstructing a lead from its manifest.

Before observation, the route reserves a behavioral receipt and commits a unique
per-obligation retirement claim. Migration 013 preserves migration 012's rows
and adds the claim, manifest binding, and completed-outcome digest. A restart or
fresh envelope cannot spend another retirement attempt on the same obligation.

The three native observations must establish:

1. Owner GET 200 for the same resource, with the exact owned marker.
2. Owner PATCH, POST, or DELETE with a successful response whose selected
   retirement field is the Boolean `true`, bound to that same resource.
3. A separate owner GET 404 or 410 at the exact baseline URL, with the marker
   absent throughout the complete JSON response.

Each phase rechecks current scope, envelope signature, exact native account
sessions, identity shape, lead manifest, and durable claim. Ambiguous locators,
duplicate JSON keys, unrelated resources, incomplete responses, wrong actors,
changed sessions, and reused phase attempts are refused. Native capture observes
the operator's action; this route does not automatically dispatch the retirement
mutation.

Finish writes a strict, inert `h1_initial_retirement` receipt with content-free
resource/marker references, exact context bindings, a capture digest, and three
distinct ordered phase references. It grants no finding or promotion authority.
Only this completed receipt can close the matching initial obligation. A failed
database closure after receipt completion can be reconciled locally, including
after restart, without repeating the target action.

Guided continuation checks verified initial cleanup at start, each observation,
and finish. The active effect route also checks it before capture claim and
dispatch. Parent and direct child report paths revalidate persisted cleanup
evidence rather than trusting a `verified` state string. The original URL scan
and its zero-candidate witness remain unchanged.

The native initial-discovery sheet now opens a retirement sheet with the fresh
envelope and locator selection, phase progress, saved-session recovery, and
receipt-only reconciliation. **Continue existing proof** requires a freshly
loaded backend proof bound to the scan, lead, obligation, receipt, manifest, and
three distinct phase references.

## Owned lab fixture

The owned OCB-S24 fixture adds click-triggered `owner-baseline` and
`initial-retire` pages using the existing document read and retirement endpoints.
The prior exemplar retirement page remains constrained to the post-revocation
stage. No product authorization behavior or intentional vulnerable/secure twin
distinction was changed. The lab page tests passed for both twins, and
`make lab-health` confirmed healthy services, loopback-only publication, and
blocked target/control/calibration/canary egress before native acceptance.

## Source and native identity

- Worktree: `/Users/jason/Developer/sentinelforge/.worktrees/authority-conservation`.
- Branch: `codex/authority-conservation`; base HEAD `f31aeac`, with inherited
  uncommitted work preserved.
- Pre-traffic manifest: 1,079 selected source/test/configuration files plus the
  three affected lab fixture files and native binary identities.
- Manifest SHA-256:
  `1ea8c03c2aad2c51132d32ff779ea2fe010d9a8e0242180f022e0c4fefbf48ca`.
- App: `/tmp/sentinel-ui-retirement/Build/Products/Debug/SentinelForge.app`.
- Bundle: `com.sentinel.SentinelForge.VALH1Retirement`.
- Code-bearing debug dylib SHA-256:
  `f7964987cfcb6781035bb2a97b42b8ea72247439b18ab15f815eaf7ffad987a6`.
- Private evidence directory:
  `/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/initial-retirement-20261222T084700Z/`.

## Focused verification

- Retirement route plus initial discovery: 57 passed, including 36 new
  retirement route cases.
- Retirement store: 30 passed; existing cleanup store: 11 passed.
- Initial admission, guided continuation, discovery, and report partition:
  69 passed.
- Isolated native `build-for-testing`: passed.
- Focused XCTest: 9 passed, zero failures or skips, in
  `/tmp/sentinel-ui-retirement-focused.xcresult`.
- Both new lab page cases passed. Affected Python Ruff and tracked diff
  whitespace checks passed.

These focused partitions overlap and must not be added as a unique total.

## Final full-suite and native proof

The final Python suite exited 0: **6,420 passed, 25 skipped, two warnings in
462.20 seconds**. The warnings are the existing `ldap3`/`pyasn1` deprecated
imports. The run used Python 3.12.14 in `.analysis-venv`, an isolated
`SENTINEL_DATA_DIR`, and the existing Bandit environment on `PATH`; the local
security-gate regression passed as part of this suite.

The isolated background native run selected `-k retirement` in
`tests/acceptance/test_val_h1_scan_bound_native.py`: **two passed, three
deselected in 489.49 seconds**. Each run began with a completed zero-candidate
URL scan, retained exactly one guided initial lead, verified initial retirement,
and reconciled its completed receipt after removing the observation session.
The same lead then continued through the existing exemplar, fresh capture,
signed profile review, active experiment, cleanup, and original-scan report.
The original stored zero-candidate scan summary remained unchanged.

| Owned run | Target requests | Initial retirement | Final effect | Original-scan report |
| --- | ---: | --- | --- | ---: |
| `val-h1-initial-discovery-6b6fa16d4e29` | 117 | Owner 200, retirement 200, owner 404; verified | Vulnerable stale-artifact effect | 1 draft |
| `val-h1-initial-discovery-eef61439b2a1` | 115 | Owner 200, retirement 200, owner 404; verified | Secure revocation honored | 0 findings |

Every recorded request host in these ledgers is `app.sentinel-lab.test:8443`.
The vulnerable ledger contains 119 events and hashes to
`3a1b6c551d67ab5ccdf7ba0bf42ef113bf9cc33b56f91d312833e31d5fad23d7`.
The secure ledger contains 117 events and hashes to
`47708998939123862502f8bf52781ce59cc35031f1f907c380777d3010affdf6`.
Both completed retirement receipts and content-free receipt summaries are
archived with the source manifests, full-suite log, native log, build/test logs,
and XCTest summary in the private evidence directory above.

The post-validation manifest is byte-identical to the pre-traffic manifest:
zero selected source, fixture, or native-binary changes. Documentation updates
are outside that source manifest. Final independent admin reads confirmed
`terminal_state: clean`, an empty outstanding list, no cleanup fault, and the
previous OCB-S25 secure scenario restored. The isolated native app never became
the foreground application during either acceptance case.

Validation commands, with fresh isolated data directories for each process:

```zsh
PATH="/private/tmp/sentinel-bandit-gate-20261220/bin:/Users/jason/Developer/sentinelforge/.analysis-venv/bin:$PATH" \
SENTINEL_DATA_DIR="$(mktemp -d /private/tmp/sentinel-retirement-full.XXXXXX)" \
/Users/jason/Developer/sentinelforge/.analysis-venv/bin/python -m pytest -q tests

SENTINEL_DATA_DIR="$(mktemp -d /private/tmp/sentinel-retirement-native.XXXXXX)" \
SENTINEL_RUN_NATIVE_VAL_H1_SCAN_BOUND=1 \
SENTINEL_VAL_H1_APP_PATH=/tmp/sentinel-ui-retirement/Build/Products/Debug/SentinelForge.app \
/Users/jason/Developer/sentinelforge/.analysis-venv/bin/python -m pytest -q \
  tests/acceptance/test_val_h1_scan_bound_native.py -k retirement
```

## Scope and remaining boundary

This adds verified owned-resource cleanup and continuation capability. Existing
offensive proof behavior is preserved. It adds the bounded retirement observation
and identity-check traffic under separately supplied current authority; it does
not broaden target scope, create finding authority, or permit automatic mutation.
The observation contract currently requires complete JSON, an explicit Boolean
retirement result, and owner 404/410 absence. Other retirement semantics need
their own supported evidence contract. An incomplete/ambiguous attempted lifecycle
remains unresolved; it cannot be turned into verified closure by retrying with a
new envelope.

The native tests use a synthetic H1 snapshot confined to the owned VAL. They
exercise real background native browser actions through backend orchestration,
not every control in an interactive walkthrough of the new operator sheet.
No external HackerOne target, report submission, acceptance, or payout is claimed.
No commit or push is part of this request.
