# H1 scan-bound native UI walkthrough, 2026-12-22 UTC

Status: **owned-VAL lab-attested through the actual native operator controls on
the frozen `8606367` subject.** The completed walkthrough carried a zero-lead
URL scan through guided discovery, verified initial retirement, exemplar and
fresh capture, explicit profile review, the bounded effect experiment, verified
cleanup, and one report draft under the original scan. The external-program
derived-artifact lifecycle remains open.

This closes the operator-control walkthrough boundary left by the
[initial retirement acceptance](H1_SCAN_BOUND_INITIAL_RETIREMENT_ACCEPTANCE_2026-12-22.md).
It does not replace that record's secure-twin control or full-suite evidence.

## Subject and execution boundary

- Frozen backend subject: `86063672db8a310eb7c89a6f8445734c0d1cbc51`, extracted
  into a private temporary directory before the walkthrough. Independent
  comparison checked 1,300 tracked files against that commit with zero
  mismatches. Two unused absolute model symlinks were deliberately omitted;
  the protected model assets were not modified. The H1 walkthrough did not
  depend on those omitted links.
- The 1,079 source files selected by the earlier retirement acceptance manifest
  match byte for byte. Its three lab fixture hashes and all three native app
  identity hashes also match. Concurrent Airtable admission and signup-entry
  work in the active worktree is outside this proof subject.
- Native app: `/tmp/sentinel-ui-retirement/Build/Products/Debug/SentinelForge.app`,
  bundle `com.sentinel.SentinelForge.VALH1Retirement`. Code-bearing debug dylib
  SHA-256: `f7964987cfcb6781035bb2a97b42b8ea72247439b18ab15f815eaf7ffad987a6`.
- Synthetic H1 program: `owned_val_s24_synthetic`, admitted only at the owned
  VAL origin `https://app.sentinel-lab.test:8443`. The lab stayed on the
  vulnerable S24 twin throughout the successful run; no twin transition
  supplied the positive result.
- Actual native controls were operated through macOS Accessibility while the
  app remained behind the operator's windows. The action log records preserved
  foreground state for all 190 logged actions across setup attempts, including
  132 actions during the final harness lifetime.

The private setup harness launched the isolated app/backend, signed the setup
envelopes, and prepared the two owned accounts through existing local APIs.
One later envelope was also signed through the API. Its bounded command queue
only navigated the owned account windows to known inert lab pages and read
session/phase status. It did not invoke scan, guided-observation, retirement,
profile-proposal, review-release, or effect endpoints. Those workflow steps
were initiated through the actual native controls. The final report response
was additionally read through the API for independent verification.

## Observed operator path

The retained Accessibility states and action log cover:

1. The **H1 leads** URL scan completing with zero page-load candidates.
2. Three initial guided observations retaining one separate scan-bound lead.
3. Three retirement observations: owner baseline, owner retirement, and an
   independent owner absence read. The sheet displayed **Retirement verified**
   and enabled continuation from the retained lead.
4. Three exemplar capture observations, followed by seven vulnerable-exemplar
   lifecycle observations including owner absence after retirement.
5. Three distinct fresh-capture observations and profile proposal.
6. Explicit review release, selection of the reviewed profile, and execution
   of the bounded experiment.
7. The native result displaying **Receipt state: completed**, **Owner cleanup
   verified: yes**, **Durable cleanup obligation closed with this receipt**,
   and **H1 report draft entries: 1**, followed by Done and Close.

Original scan: `9982fa14-6ed9-416a-bc5a-6f97f4183924`. Its stored result remains
`completed_no_finding` / `captured_no_proposal`, with candidate count zero.
The guided lead and subsequent effect did not rewrite that original history.
The report response links exactly one assessed child,
`00dd9c27-abd4-4692-a4d0-d4fe723cee53`, to that original scan.

## Independent verification and cleanup

The independent verifier read the archived report, four completed behavioral
receipts, content-free lineage/profile/effect/link records, and the SQLite
cleanup journal. Database integrity returned `ok`. All three obligations
(initial lead, vulnerable exemplar, and fresh experiment resource) are
`verified` with their appropriate receipt or exemplar proof bindings.

Initial retirement receipt
`behavioral-1274ffa3624ea6d4d09ed22c3fdb025f04959ba2e5c08f12eb8aedd42a33b977`
records ordered owner GET 200, retirement PATCH 200, and separate owner GET
404. Its three distinct phase references match the original scan's cleanup
proof.

Effect receipt
`behavioral-6f75593c7d9c44522040de85bd77b1be1a7929918953b33ddb1a9aa50b26631d`
records `vulnerable_stale_artifact_effect`, independent evidence, and verified
cleanup. The final thirteen ledger requests include the identity checks and
nine proof phases. The proof statuses are
`200, 200, 200, 200, 403, 200, 200, 404, 404`: the stale derived read retained
the controlled marker after revocation, the direct read was denied, and both
member and owner post-cleanup reads were denied.

The current-run ledger contains **115 events and 113 target requests**. Every
request host is `app.sentinel-lab.test:8443`, and every event remains on the
vulnerable twin. This total includes setup and the cancelled Standard scan
described below; it is not an experiment-only request count. Ledger SHA-256:
`e2309d24ec8313fd654bd97fd5250e41e46e05b3eb41624c482f1d3b4cb34c10`.

Independent lab-admin reads before shutdown found `terminal_state: clean`, no
outstanding owned objects, and no cleanup fault. After the operator closed the
native sheets, the harness received its STOP file. It confirmed clean state
before restoring the previous S25 secure configuration. A separate subsequent
admin read confirmed that restoration and clean state. Both owned processes
were absent and the isolated backend port was closed. No workspace or account
deletion was performed.

## Attempts excluded from the proof

This was not a clean first attempt. The archive distinguishes these events:

- The first harness backend disappeared after scan and guided-session setup,
  before any guided observation. Its manual recovery recorded clean owned
  state and restoration. It is not evidence of workflow completion.
- A second setup was deliberately stopped and restored before the final
  detached harness was launched. It is not a proof run.
- In the final harness, an Accessibility `AXConfirm` action inadvertently
  started a Standard scan. Scan `22bf287b-06c2-407a-97d2-18144fcbff4c` was
  cancelled; its stored status is `cancelled` and it has no behavioral proof
  summary. The successful H1-leads scan used the intended native controls.

## Durable evidence and claim limits

Private evidence is retained at:

`/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/h1-native-ui-walkthrough-20261222T234244Z/`

The archive includes relevant Accessibility states, the action log, report,
four receipts, content-free durable bindings, cleanup and session summaries,
current-run ledger, source/native/lab hashes, separate failed/setup-attempt
records, and before/after shutdown checks. API tokens, persona vault files,
raw captures, and reusable authorization-envelope files were not copied. Two
Accessibility values containing the exact private profile JSON were replaced
with their hashes; the redaction record retains original file and value
hashes. The retained report is the existing non-replayable draft.

Archive index SHA-256:
`64b9584e335620abb80eb4cc194fed6be344443db67cdee5ea932a2e4c7a6e2e`.

No tests or source code were changed for this walkthrough. The preceding
retirement acceptance supplies the identified source's suite and secure-twin
results; this record adds actual operator-control evidence on its vulnerable
twin. No external HackerOne target, submitted or accepted report, payout,
general website coverage, or competitive advantage is established here.

This slice changes no production offensive capability or execution authority.
Its additional target traffic was confined to the authorized owned VAL.
