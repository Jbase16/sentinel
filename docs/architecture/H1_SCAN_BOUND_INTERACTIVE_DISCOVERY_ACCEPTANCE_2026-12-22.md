# H1 scan-bound interactive discovery acceptance, 2026-12-22 UTC

Subsequent work: the user-authorized
[verified initial retirement step](H1_SCAN_BOUND_INITIAL_RETIREMENT_ACCEPTANCE_2026-12-22.md)
closes the cleanup obligation from independent owner observations and reconnects
this initial lead to the existing proof workflow. The evidence and stage boundary
below describe the earlier discovery-only build.

Status: **implemented, focused-tested, and lab-attested on an identified
uncommitted source manifest.** This completes the nonexecuting lead boundary
in the [work order](H1_SCAN_BOUND_INTERACTIVE_DISCOVERY_WORK_ORDER_2026-12-20.md).
The HackerOne snapshot is synthetic and restricted to the owned VAL origin.

## Production behavior

A completed H1 scan with an analyzed zero-candidate native capture can start
`initial_scan_lead` in the existing guided capture route. Start and every
observed phase revalidate the original saved scan, signed envelope, witness
receipt, current program review, and exact native account sessions. A fresh
guided envelope admits the three ordered owner-create, owner-issue, and peer-read
observations. Migration 012 commits a unique per-scan cleanup obligation before
creation can be observed. Retries and restarts cannot spend a second attempt.

Finish retains one complete lead with a separate inert receipt and version-2
manifest. Both original and guided receipts and signed envelopes are checked
when loading the lead. The original scan summary remains unchanged. The native
Scan view offers Continue guided discovery, exposes retained lead and cleanup
state after reopening, and hands the lead to the existing exemplar review.
The parent report checks the original zero-candidate summary separately from the
guided candidate and holds descendants while initial cleanup is pending.

## Source and native identity

- Checkout: `codex/authority-conservation`, base `f31aeac`, with inherited and
  current uncommitted changes.
- Pre-traffic manifest: 1,043 selected source/test/configuration files;
  SHA-256 `8404c18867be609d12478b33adbbd867e14b5db358d06dc18619bfc5fcfd8c2c`.
  The post-run rehash found zero changed or missing selected files.
- Native app: `/tmp/sentinel-ui-initial-20261220/Build/Products/Debug/SentinelForge.app`,
  bundle `com.sentinel.SentinelForge.VALH1Initial`.
- Code-bearing debug dylib SHA-256:
  `9452d7872b86ee19d94a26efe92c9df2bc6d20afd263805f008b32d796bc2e5b`.
- Private evidence directory:
  `/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/initial-discovery-20261222T051637Z/`.

## Observed proof

The isolated Python 3.12 backend and background native app ran
`test_val_h1_scan_bound_native.py -k initial_discovery`: **one passed, two
deselected in 43.29 seconds**. The URL scan completed with zero candidates.
Three click-triggered native observations produced one guided lead, a separate
completed witness receipt, and an open cleanup obligation. The persisted original
scan and zero-candidate summary were unchanged. The parent report contained no
finding. The test retired the owned document, independently observed owner 404,
and asserted the VAL cleanup state was clean. That manual lab retirement did not
fabricate a product cleanup receipt: the reminder remained open.

Run `val-h1-initial-discovery-c8706c22a289` has 30 target requests, all to
`app.sentinel-lab.test:8443`, in 32 ledger events. The archived ledger SHA-256 is
`8ae91f58843fece602beacf9ec551a03e7794a78e1a3ed31a53e1ef1f05b4499`.
Two earlier fixture attempts were refused before the initial scan: the first
used an invalid paired-object URL shape, and the second retained signed paired
URLs without supplying a peer URL. The final fixture uses the existing
same-page contract with inert pages; no production admission was relaxed.

The combined affected backend partition passed **88 tests**. Native
`build-for-testing` passed. The result bundle
`/tmp/sentinel-ui-initial-final.xcresult` confirms **five XCTest passes, zero
failures, zero skips**, covering three new cases and two H1 regressions.
The test host required the existing external-backend and background-automation
environment flags to avoid integrated-backend startup during XCTest; no source
change was needed for that test-environment correction.

## Final review and source renewal

Final review closed two failure paths. Direct child-report requests now resolve
their immutable parent scan and enforce initial cleanup across every supported
report format. Initial receipt/manifest publication holds the private capture
claim and discards that capture on terminal persistence failure, preserving only
nonactionable references and the open cleanup reminder. Tests exercise direct
child report refusal and the real native loader after failed publication.

The final pre-traffic manifest selects the same 1,043 files with SHA-256
`0ebc3d0cbeb27b7409baa228188b5b599ebda77760c3b9e083214196ab99e7c1`.
The final native run selected `initial_discovery or vulnerable`: **two passed,
one deselected in 210.67 seconds**. The post-run source and native-binary rehash
found zero changes. The unchanged native binary was reused because these final
changes were Python-only.

| Final owned run | Target requests | Observed result |
| --- | --- | --- |
| `val-h1-initial-discovery-b7253185ca37` | 30 | Original zero-lead scan unchanged; one separately retained guided lead; zero reports; independent lab cleanup clean. |
| `val-h1-scan-bound-vulnerable-2f71f0d1fa80` | 83 | Existing vulnerable-from-start path still produced its exact linked child finding and parent report, with verified cleanup. |

All target requests in those runs went to `app.sentinel-lab.test:8443`.
The archived ledger hashes are respectively
`26031cc220aa209628b146b2f58a7889572b3fb8e36689b84b82585f26997638` and
`10243e105715004fef8de63e8a761db79e1b02bc30089d5d36ae4aa23b9a3ae0`.
An independent post-run cleanup read was `clean`, with zero outstanding items.

The secure twin passed separately before these final review fixes: **one passed,
two deselected in 158.91 seconds**, with no finding or report. Its preceding run
completed its behavioral and cleanup assertions but failed the test's assumption
that the operator would keep the same foreground application throughout. The
test now checks that Sentinel is not foreground, allowing the operator to switch
between other apps. This correction changes only the acceptance harness.

The full Python suite on the final source exited 0: **6,344 passed, 23 skipped,
two dependency deprecation warnings in 468.32 seconds**. It includes the local
security-gate regression, which passed using the existing Bandit environment on
`PATH`. The two warnings come from `ldap3`/`pyasn1` deprecated imports. Focused
Ruff checks and the final tracked `git diff --check` passed. The final full-suite
log, native logs, XCTest summary, source manifests, and ledger archives are
retained in the private evidence directory above. No source file or native
binary changed between the final pre-traffic manifest and post-validation check.

## Boundary

This stage retains a nonexecuting lead and visible cleanup obligation. It does
not verify a vulnerability or automatically run the later exemplar/effect.
Independent retirement and closure of the initial object's obligation are a
subsequent production contract; migration 012 admits only open/abandoned state
for this role. No real HackerOne target, report submission, or payout is claimed.
The native acceptance exercises real browser actions through backend orchestration;
it does not click through every control in the new operator sheet.
