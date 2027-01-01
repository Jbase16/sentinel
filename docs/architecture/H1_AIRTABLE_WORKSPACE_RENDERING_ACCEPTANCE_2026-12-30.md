# Airtable authenticated workspace rendering acceptance

Status: **live-observed on both owned accounts: independently verified login and
normal authenticated onboarding rendered with the reviewed 712-resource
profiles. Separate captured reloads for Alice and Bob confirm that the previously
fatal lazy module loaded successfully.**

This continues the
[larger-workspace collection acceptance](H1_AIRTABLE_LARGE_WORKSPACE_ACCEPTANCE_2026-12-30.md).
The user authorized a bounded slice from 04:17:18 UTC to 05:17:18 UTC on
December 30, 2026 to use the corrected retained-window diagnostics, resolve the
workspace rendering issue, and verify the result. The rendering claim below is
limited to the recorded owned-account page and capture window. It is not a claim
that every Airtable feature, paired proof, or report workflow is complete.

## Verified rendering result

Bob and Alice completed fresh login to their existing owned test accounts and
independent identity verification using reviewed 712-resource profiles. Both
profiles have three exact page contexts. Both retained screenshots show the normal
authenticated “What brings you to Airtable today?” onboarding page at the root,
without the previously observed fatal lazy-component modal. No replacement
account was created. This is successful authenticated onboarding startup, not
completion of onboarding or a verified workspace dashboard/lifecycle.

Bob's subsequent captured reload and native diagnostics establish:

| Observation | Retained result |
|---|---|
| Capture | 32 records; 1,073,496 bytes; clean stop; limit not reached |
| Truncation | Zero request truncations and zero response truncations |
| Capture SHA-256 | `42f195a3cb14b46a9a77683b669c37abbbdcaa9b16ae4805b8b06885610b8cbf` |
| Previously fatal lazy module | `ai-app-setup-omni-start-page` reported `did_error=false` |
| Captured failure telemetry | Zero fatal UI-crash logs, zero chunk-retry error logs, zero failed module-load metrics |
| Native document state | `complete`; zero retained uncaught runtime errors; diagnostic event limit not reached |
| Classic library globals | jQuery and regenerator runtime present |
| Page controls | 51 controls; 47 visible; 3 visible, enabled radio controls |

The source for these facts is the content-limited
`bob-rendering-verification-sanitized.json` retained in the current private pilot.
Capture records are stored observations, not a measurement of every browser
request. Zero retained runtime errors is also not a claim that every external
asset loaded: five separate resource-error events remain in the diagnostic.

### Remaining Orion limitation

Orion's module import progressed to client construction, which still reports
`Can't find variable: indexedDB`. Retained target source shows the provider
handling absent or rejected client construction by retaining its children and
default settings. The warning did not prevent this observed onboarding render
or the successful named module-load metric.

Orion initialization, identity/settings behavior, and persistent-cache-dependent
features are not verified. The cause of IndexedDB unavailability is not
established. This record does not label the warning harmless for every workflow
or claim complete Orion functionality. The target's unsupported-browser banner
also remains visible. The observed render does not establish full browser
support or successful execution of every downstream feature.

### Alice final follow-up

Alice's final login was independently verified at approximately 05:06 UTC. The
retained `alice-final-rendering.png` shows normal authenticated onboarding without
the fatal modal. Her separate reload capture stopped cleanly with **31 records,
1,073,159 bytes, zero request/response truncations, and no limit overflow**. Its
SHA-256 is `eb074461772da28c5e115cc8305399e4c3e00fd2dccb2946c353174cc3cb7203`.
The named startup module again reported `did_error=false`; there were no fatal
UI-crash, chunk-retry error, or failed module-load events. Native diagnostics
recorded a complete document and zero uncaught runtime errors, with 51 controls,
47 visible, and three enabled visible radio options. The content-limited
`alice-rendering-verification-sanitized.json` retains these results. The same
handled Orion construction warning remains.

Alice had already completed the earlier fresh verified login, corrected resource
handoff, and intermediate rendering checkpoint in this slice. Her first attempt
to repeat login with the completed 712-resource profile failed identity
verification. That failed attempt is
preserved under the private `alice-followup-failed-` prefix, and only its native
window was closed. The failure is not counted as a successful final follow-up.

The private operator helper now requires actual document readiness, absence of a
visible password field, and a second check before requesting identity
verification. Eight offline helper checks passed. The fresh signed retry then
passed three read commands confirming the actual root document was complete and
the password field was absent before identity verification succeeded. A
provisional-document read race is a suspected explanation for the earlier
failure, not an established cause. The offline checks and successful retry are
separate evidence.

## Exact permissions and the intermediate handoff

The corrected retained-persona diagnostic build first established that Alice's
workspace root and three declared classic libraries were blocked by the
then-installed resource policy. The existing production resource-review route
explicitly selected these declarations with the literal permission basis
`observed_page_dependency` and the exact workspace page context:

| Observed resource | Permission basis |
|---|---|
| `https://static.airtable.com/js/lib/regenerator-runtime.min.js` | `observed_page_dependency` |
| `https://static.airtable.com/js/lib/jquery/2.1.4/jquery-mod2.min.js` | `observed_page_dependency` |
| `https://static.airtable.com/js/lib/jquery/jquery-ui-1.11.4.custom.mod7.min.js` | `observed_page_dependency` |

Together with the original in-scope declarations, the starting selection was
five scripts and one stylesheet. Its bounded collection completed with 658
unique source GETs and 28,113,025 source bytes. The reviewed startup selection
contained 659 exact resources, including the three explicit external
permissions. Its graph SHA-256 is
`330f338f202c2c19e692e6ca0aceebcb02742964c4086e1811b3c41dd7fd1bff`.

The authenticated handoff performed one policy transition while preserving
Alice's verified session, with zero navigation and zero target requests during
installation. A separately selected production capture navigated the exact
workspace page and then stopped cleanly: 26 records, 89,245 bytes, limit not
reached. Application UI appeared, but a fatal `React.lazy` modal remained at
that intermediate checkpoint. This is historical evidence for the correction
sequence, not the final Bob rendering result above.

The permissions remain exact URL/type/page-context exceptions. They do not make
the static host an active navigation, replay, or action target. Existing current
H1 scope review, declaration provenance, account binding, selection digest, and
signed-workflow checks remain applicable. Incomplete collection progress cannot
be reviewed or installed as a completed graph.

## Lazy entrypoint and large-source correction

Captured fatal telemetry identified `ai-app-setup-omni-start-page`. An exact
reviewed source read retained `ai_app_setup_omni_start_page-M3SKH4MZ.js`:
469,516 bytes, SHA-256
`51fa685a0a7664ffcbf64ace9cae04f205fb76df0b140ba5767b0fc1418a07b8`.
Its 562 static imports included seven URLs absent from the prepared combined
login/root profile. Those dependencies were investigated under exact reviewed
source reads. Two optional icon imports remain unselected.

The missing `chunk-3VEIOGIK` source exceeded the former 2 MiB per-source limit.
The initial attempt stopped without accepting that partial source. Production
`MAX_MODULE_BYTES` was increased to 8 MiB while preserving the 64 MiB aggregate
graph limit, 2,048 total-source request limit, 128-request batch limit, and
180-second batch duration. A fresh authorized read using the updated reader
accepted 3,120,053 decoded bytes, SHA-256
`50ae58fdface2d76895f95dc01e527f311e6d9e68f3d8f723fc54406d367fa06`.
The compressed content length was 281,953 bytes; enforcement uses decoded bytes.
This does not claim that the already-running backend hot-reloaded the change.

The separate 971-byte Orion source had four direct dependencies already in the
prepared profile. Its caught initialization failure was therefore investigated
separately from the fatal module-loading failure. The completed 712-resource
profile incorporates the explicitly selected additional entrypoints and static
dependencies while retaining exact login/root contexts; discovery alone does
not select optional modules or grant new host authority.

The diagnostic source investigation made 21 GETs beyond the earlier collection:
11 matched previously retained graph-source hashes, nine successfully observed
new sources, and one stopped at the old 2 MiB bound. The 20 successful reads
retained 8,036,734 decoded bytes. The failed partial body was not accepted or
retained, and its exact byte count is not established. These counts exclude
unrelated browser traffic.

## Verification and private helper behavior

| Validation | Result and boundary |
|---|---|
| Corrected native diagnostic build | 39 selected tests passed; recorded source hashes matched the build |
| Authenticated-resource partition | 55 passed in 8.11 seconds; exact external permissions survive collection, review, and simulated native handoff |
| Module-engine file | 138 passed in 2.56 seconds; post-run summary transcribed from tool results, not a redirected raw log |
| Focused integration partition | 195 passed in 14.17 seconds; raw log retained |
| Module-cap change hygiene | Ruff and diff check passed |

The 195-test integration partition includes the earlier 55-test partition. The
current post-change Python validation therefore covers **333 distinct tests**,
not the sum of every intermediate run in the table.

The module tests cover legacy and batched collectors accepting a gzip-streamed
3 MiB source and rejecting decoded input over 8 MiB. They also verify credential
isolation, response closure, and refusal to promote rejected partial data into
graph metadata. The external-permission regression retains three exact external
classic roots while refusing an unapproved external child and an unselected
deferred import.

The private command helper also recovered from a partially written JSON result
by waiting for a valid completed result with a bounded timeout. It repeats file
reads, not native commands. Its writer now uses atomic replacement for future
launches; the already-loaded writer is not retroactively changed. Separate
checks covered partial output, malformed-result timeout, completed error output,
and atomic writing. These and the later readiness checks are operator-helper
validation, not production application acceptance.

This slice does not claim a new full Python suite or full security-check rerun.
The preceding acceptance's broader gates remain evidence for their own tested
source state. Native rendering evidence, focused Python tests, and source-read
results are separate claims.

## Evidence finalization and next boundary

Private pilot records remain under
`~/.sentinelforge/pilots/airtable-rendering-20261230/`. The sanitized
archive is
`~/Library/Application Support/SentinelForge/acceptance-evidence/h1-airtable-rendering-20261230/`.
Its archive helper checks known credentials and identity values, verifies a
SHA-256 index, and publishes atomically. The archive admits source, tests,
documentation, a final sanitized summary, and named validation artifacts. It excludes raw captures, target
JavaScript, full HTML, screenshots, credentials, private identities, and
`.playwright-cli` artifacts. Earlier pilot evidence is preserved separately.

Both successful observed onboarding renders close the previously blank/fatal
bootstrap boundary for these verified accounts and exact profiles. Both separate
captures are stopped, and the verified windows remain behind the user's other
applications. Next work is
completing onboarding and continuing through the existing paired scan and
owned-resource proof workflow, including the external derived-artifact lifecycle
and its evidence gates. This slice claims no vulnerability finding, proof effect,
report acceptance, or payout.

Capability/authority statement: this slice expands accepted per-source module
bytes from 2 MiB to 8 MiB within the existing aggregate/request budgets and adds
explicitly reviewed exact resource selections for the observed page contexts.
Those changes enabled the observed authenticated startup. They do not expand
active target scope, offensive proof capability, account-creation authority,
replay authority, proof-effect authority, or report-submission authority. Source
GETs and browser loading occurred through the existing reviewed workflows;
collection and diagnostic counts are not complete browser-network accounting.
