# Native VAL finding to Verify to Report Composer acceptance

The January 2, 2027 slice committed the existing handoff implementation as
`4032ececedfc372b2bb80bf1979eb8558c70512d` and exercised its real desktop path
against retained evidence from both VAL twins. Work began at 00:54:46 UTC with
a one-hour maximum. No push was requested or attempted.

This supplements the
[handoff implementation and focused tests](FINDING_VERIFY_REPORT_HANDOFF_ACCEPTANCE_2027-01-01.md)
and uses the actual persisted results from the
[January 1 native twin acceptance](H1_RECORDED_RESEARCH_ACCEPTANCE_2027-01-01.md).
The earlier acceptance remains historical evidence of the account, research,
proof, and cleanup run. This slice verifies the downstream desktop handoff;
it does not repeat that target scan.

## Runtime and evidence boundary

Each original twin data root was copied into an isolated local runtime. A real
production backend and the built native app loaded those copies. Candidate
responses were not mocked, synthesized, or injected into the app. The earlier
HackerOne snapshots are synthetic for the owned VAL origin; the retained native
capture, receipts, proof, cleanup, and resulting reports came from the real
January 1 lab runs.

The desktop was launched with `SENTINEL_BACKGROUND_AUTOMATION=1` and
`SENTINEL_EXTERNAL_BACKEND=1`, a dedicated loopback backend port, and isolated
state. A temporary native Accessibility helper invoked observed control actions
without activating the window or using global keyboard/mouse input. All
**76 recorded foreground checks** preserved the user's foreground application.
Window captures addressed the test app's own window. No installed application
was replaced.

## Vulnerable twin: positive native path

The original parent scan is `f091ca51-9c7a-4534-977d-a4bb68980091`. Its Bounty
card carries the child canonical assessment
`e33b8c2b-44b3-492d-8251-97e64564b5c7`, preserving that distinct owner through
navigation. The parent itself has no direct canonical findings.

The native walkthrough performed these actual control actions:

1. Open Report Composer, select Bounty, and select **Revoked derived artifact
   remained accessible to an owned account**.
2. Select **Open in Verify**, opening the exact receipt-bound workbench.
3. Select **View Candidate Report** and inspect the complete Markdown sheet.
4. Select **Open in Report Composer**, returning to the Report tab with the
   candidate's canonical source and unchanged report.

The Verify sheet, Report Composer content, fresh candidate GET response, and
original saved report were byte-for-byte identical: **7,642 bytes**, SHA-256
`2e9ad2cc86499d8179fa89dba8eaf5a47e009a96f85ab16a186cb7293e47f704`.

The finding is
`find-8ca81ef9c0235384c07be75878a945d629baf67b26b04a2e99b34e8c7793ba6b`;
the candidate is
`submission_candidate:6a54f76400778d51675b2c7ed852d70fcd6e8f43448143cc0707bbdb35d252a3`.
Its reproduction kind remains `evidence_attestation`, non-replayable, with zero
request recipe entries. Verify retained **zero exchanges**. The first pass
created one local workbench; the corrected app reused it on the second pass.
Opening the report did not replay the underlying target action or promote a
new finding.

## Secure twin: negative native path

The secure original scan is `159d9bc0-7c33-45b7-9300-cfacad2381d6`. Its backend
returned zero canonical findings, zero Bounty reports, and zero Verify sessions.
The preserved no-finding summary remained 267 bytes, SHA-256
`9dc7c13f5dca861c4088bde5bbadfe6ff6ca8dc096cbe107cc9b03254c8a605e`.

In the real desktop:

- Bounty displayed **No reportable findings at this severity threshold** and
  offered no finding to open in Verify.
- Verify's candidate, Send, and Promote actions were disabled without a session.
- Report Composer showed its empty state, with no prior candidate Markdown or
  Copy Markdown action.

A direct authenticated local API attempt to combine the secure scan with the
vulnerable finding returned **HTTP 400**. Verify sessions remained empty after
the refusal. The secure twin therefore terminates the path correctly; it does
not fabricate a positive finding/report to make the sequence look complete.

## Layout repair discovered during acceptance

At the default 1000 by 700 window size, the non-scrolling navigation column
forced the whole content taller than its window. Top report controls and the
status footer were clipped. Increasing the diagnostic window height confirmed
the layout cause.

The follow-up changes are limited to two existing Swift views:

- `MainWindowView`: put the existing navigation buttons into a bounded scroll
  region, keeping the heading and backend/model status footer visible.
- `ReportView`: put mode/copy controls and scan/generate controls on separate
  rows; truncate the displayed target with a full-target tooltip and preserve
  the Generate button's label width.

Existing callbacks, bindings, action visibility conditions, generation
arguments, clipboard content, and authority checks are unchanged. Visual
inspection passed at the default **1000 by 700** and the smaller actual native
window size **800 by 532**. A requested height of 500 was clamped by AppKit;
the evidence records the actual size.

The corrected build manifest binds these source bytes:

| File | SHA-256 |
| --- | --- |
| `ui/Sources/Views/MainWindowView.swift` | `71732f0b691430166c297cba3dd8f3977443df30795ec7dd06142fdfac16d6d0` |
| `ui/Sources/Views/Reporting/ReportView.swift` | `3dca1ee7d35e6a0d3eca7297b01ead5e5eebbeb9141abacf26469e41afc8017e` |

Both the tested source hashes and the launched diagnostic executable hashes
still matched at final integrity review. The diagnostic copy used a distinct
bundle identifier and local ad-hoc signature; the manifest records both built
and launched executable hashes.

## Executed verification and cleanup

- Native `xcodebuild build-for-testing`: passed on the corrected source.
- Native `test-without-building`: **36 passed, zero failures**: 10
  `VerifyHandoffTests`, 18 `InvestigationStateTests`, five
  `ActionApprovalTests`, and three scan-start `CriticalPathTests`.
- Real desktop/backend walkthroughs: vulnerable positive flow and secure
  negative flow passed as described above.
- Final integrity review: all **59 vulnerable** and **55 secure** original
  data-root files retained their initial hashes; the independent lab ledger
  retained its hash, size, and modification time.
- Backend access logs contained no exchange, promotion, or scan-start calls.
  The only POSTs were the successful local vulnerable workbench creation and
  the refused secure cross-scan workbench request. No new target traffic was
  observed or requested in this slice.
- Both owned backend processes and all task-owned desktop instances stopped.
  The user's application remained foreground during the final close action.
- The repository security gate passed in the existing analysis environment:
  539 Python files compiled and no new findings beyond the baseline 24 Bandit
  and 262 Ruff findings. Final whitespace/diff review passed before commit;
  a shell-default invocation first failed because Bandit was absent from that
  environment. Its syntax/prohibited-call checks passed, but that invocation is
  not counted as a successful security gate.

The previous slice's 106 Python tests were not rerun here. No broad Python
regression suite, new account/signup run, fresh target proof, live HackerOne
target test, external report submission, or payout check is claimed.

## Durable local evidence

The archive is
`/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/finding-verify-report-20270102T005446Z/`.
It includes the positive/negative result records, report Markdown, native build
and test logs, source/binary manifests, backend logs, foreground/integrity
summary, cleanup result, and window captures. The archive excludes copied
vault/data roots and API token files. `artifact-manifest.json` hashes the
archived files.

Selected captures:

- `corrected-vulnerable-finding.png`
- `corrected-vulnerable-verify.png`
- `corrected-vulnerable-candidate.png`
- `corrected-vulnerable-composer.png`
- `corrected-vulnerable-composer-small.png`
- `secure-no-findings.png`
- `secure-empty-verify.png`
- `secure-empty-report-composer.png`

## Product meaning

Technically, the existing canonical owner/revision and receipt-bound candidate
contracts now have real desktop acceptance evidence across the positive and
negative VAL outcomes. The layout repair makes those existing controls usable
at the supported window sizes. Backend proof, provenance, scope, and report
eligibility rules remain authoritative.

In plain language, a user can open the lab's confirmed finding, inspect its
retained proof in Verify, and bring the exact matching report into Report
Composer. The secure lab produces no vulnerability report, and another scan's
finding cannot be substituted. This acceptance does not turn an evidence-only
report into a runnable replay or automatically submit it to HackerOne.

Offensive capability, target traffic, and execution authority are preserved.
The slice improves access to existing proof/report behavior and proves that
handoff with retained lab evidence; it adds no target execution authority.
