# Airtable larger workspace dependency collection

Status: **suite-proved collection implementation; live-observed complete static
graph, zero-fetch recovery and session-preserving 656-resource handoff.
Workspace rendering remains open after a blank-page capture.**

This continues the
[authenticated handoff acceptance](H1_AIRTABLE_AUTHENTICATED_HANDOFF_ACCEPTANCE_2026-12-29.md).
The user authorized continuation of that work. This slice began at 03:18:50 UTC
on December 30, with a hard stopping point of 04:18:50 UTC. The implementation
addresses the concrete workspace dependency boundary; it does not redefine the
project's overall completion criteria.

## Observed boundary

The preceding slice's cached `run_liveapp.js` entrypoint had 653 unique static
imports and nine deferred imports, no overlap, and no unresolved computed
imports. Its SHA-256 was
`766ed2d91c214a66631e9c66030cfd4e3b53e15a020460bbf06db17cd514f2bf`,
with 423,021 source bytes. These counts identify that observed deployment;
they are not an assumption about a subsequent deployment or its full closure.

The former collector used a 512-resource bound for both discovery and fetching,
selected native manifests also stopped at 512 resources, and one graph run was
limited to 600 seconds. The root plus its first-level static dependencies already
exceeded those request/time bounds before transitive imports. A single limit
increase would therefore have moved the failure to another component.

## Implemented collection contract

A new separately signed `h1_native_module_collection_v2` workflow binds the exact
source observation, selected manifest digest, and collection budgets. Its production
start and continuation routes use the existing scope, resource selection,
attribution, and native-account evidence mechanisms. It permits zero account
creation and no navigation or execution of downloaded JavaScript.

The new bounded collection distinguishes:

| Quantity | Bound |
|---|---:|
| Discovered resource catalog | 8,192 distinct candidates |
| Admitted source GETs across the collection | 2,048 |
| Source GETs in one batch | 128 |
| Time budget for one batch | 180 seconds |
| Collection lifetime | One hour |
| Decoded bytes per source | 2 MiB |
| Aggregate decoded source bytes | 64 MiB |
| Module-source metadata | 8 MiB |
| Full graph/checkpoint metadata | 10 MiB |

Static dependencies are eligible for traversal only through the existing scope
or exact approved-script rules. Deferred imports remain catalog candidates unless
explicitly selected as roots or also required statically. Computed imports remain
unresolved counts, not guessed URLs. HTTP requests carry research attribution,
inherit no client credentials, and do not follow redirects. The existing shared
one-second minimum pacing remains unchanged.

Each batch pauses at a completed source boundary, leaving a bounded request
window after pacing. The collector records an in-flight claim and increments its
cumulative request count before sending. A parsed source, its byte hash and import
metadata are checkpointed before advancing. Continuation reconstructs and validates
the frontier from the retained sources and exact original context. An uncertain
in-flight operation or failed collection is refused rather than automatically
repeating the GET or allocating a fresh budget.

Private durable collection records are size-bounded and written with exclusive
access and persistence checks. Repeating the original start request recovers that
same collection; it does not silently launch another batch. Continuation takes
only the retained collection reference. The backend checks the original envelope,
researcher, current H1 review, source binding, aggregate limits and, for an
authenticated source, the same account proof, native session, page and policy.
Scope and native account context are refreshed before and after a batch; signed
authorization is checked around pacing and before each actual source request.

Incomplete responses contain the collection reference and progress counters.
They contain no reviewable observation, resource candidates or graph provenance.
Only a complete, validated closure becomes a fresh resource observation that can
enter explicit selection and the existing separately signed native handoff.
Completed authenticated collections retain a durable link to the original account
evidence, so expiration of the original short observation window does not erase
that provenance while the bounded collection and current authority remain valid.

The existing single-pass `h1_native_module_observation_v1` workflow retains its
512-resource/request and 600-second behavior. Larger collection is an explicit
new workflow, not an implicit expansion of a previously signed graph request.

## Native installation and verified-session continuity

Python and Swift native manifests now agree on at most **2,048 selected resources
and 1 MiB of canonical encoded manifest bytes**. Discovery candidates do not
automatically become installed resources. Exact URL, resource type, page context,
permission basis, origin and digest checks are preserved. The native WebSocket
receive bound is 2 MiB to accommodate the larger command, and the private handoff
receipt bound is 3 MiB to accommodate its request/review representations. Oversize
receipts are rejected before dispatch; existing receipts and smaller manifests
remain readable.

The existing native handoff still compiles replacement rules while the old rules
remain installed, rechecks the retained session and idle state, and installs the
reviewed policy without replacing the browser or navigating. Resource URLs do not
become navigation, replay or action origins. A separately chosen normal capture
may subsequently navigate the exact reviewed workspace page; this is distinct
from the zero-navigation policy handoff itself.

The 15-minute login deadline continues to bound pending identity verification and
pending window rekey. A fully verified context may remain usable while its original
signed envelope is unchanged and approved. Resource callers continue to verify
capsule integrity, scope, session and policy. Expired, removed, modified or separately
replaced authority does not extend that context. Closing a verified native window
permits a newly reviewed login instead of leaving its old in-memory record as a
permanent duplicate. A live window or disconnected native driver does not cause
the record to be discarded. This lifetime change does not restore native cookies
or reconstruct a provisioned-login context after process exit.

Foundry's resource panel exposes start/recover/continue collection controls and
progress counts. While a collection is incomplete, the panel preserves the signed
source binding and does not offer partial results for resource selection. The
typed client validates progress bounds and rejects mixed partial/complete payloads.
An already reviewed handoff cannot be applied between incomplete batches: both
the button and its action guard preserve the collection's original policy binding.

## Live acceptance

At the start of this slice, the previous app/backend processes and their temporary
build/helper paths were no longer available. The durable vault and owned account
records remained intact. No replacement account was created.

The native build and production backend were launched in the background.
Alice completed a fresh existing-account login and independent identity
verification. Her authenticated workspace observation returned nine resource
declarations, of which three direct in-scope resources were selected as collection
roots. The production collection completed with **655 unique source GETs in six
batches: 128, 128, 128, 128, 128 and 15**. It retained 27,892,903 decoded source
bytes, 715 candidates including 53 deferred candidates, and zero unresolved
computed imports. The selected startup manifest contains **656 resources** and
111,877 canonical bytes. These request counts cover the module collection only,
not login, H1 policy reads, native page loads or all browser traffic.

The graph SHA-256 is
`33b00e4c1ff4827d6e8e42ee4a8278ee87a36d3b2ae46c2632de8dbe9f726945`.
Repeating the exact original start request recovered the completed collection
with zero additional source GETs and the unchanged cumulative count of 655.
This is a complete observed static closure; individually fetched source hashes
do not establish an atomic target deployment snapshot or execution of every
optional deferred feature.

The authenticated handoff returned `applied`, one resource-policy change,
`session_preserved: true`, zero navigation and zero handoff-initiated target
requests. The verified login was already 1,027 seconds old, beyond the previous
15-minute pending deadline. Explicit reconciliation subsequently returned
`reconciled` without reinstalling the policy, 1,019 seconds after the original
authenticated DOM observation. This exercises the durable completed-collection
provenance after that original observation's 15-minute deadline.

A separate normal capture navigated the exact staging root. It stopped cleanly
with two records totaling 2,533 bytes and no capture limit reached: the root GET
returned 200, and the page's own statistics POST returned 204. These are browser
observations, not a paired experiment or vulnerability proof. The actual retained
window remained visually blank at two checks. The DOM control snapshot contained
five controls, only one marked visible; it does not establish a usable workspace.

The existing rendering-diagnostic command failed before inspecting Alice because
its dispatcher selected the default window rather than the retained persona.
The retained-window diagnostic correction is separately validated below. The
capture implementation preserves the installed manifest and diagnostic observer;
the remaining blank-page cause has not been established. In particular, this
record does not classify it as a resource denial, runtime failure or CSP error
without runtime evidence. The fixed diagnostic build has not replaced the active
live app during this bounded slice.

The earlier cached entrypoint cannot diagnose this live result: its source hash
differs from the current collection's `run_liveapp.js`, which is
`b6c6a276c316fdb5b83a38b4ac485a95974cb6c86352efafdb7c49bc37c5b861`.
Both have 423,021 bytes, but no current source matches the cached hash. No new
resource was granted on the strength of that older cache.

The app stayed behind the user's active applications. No new account or workspace
resource was created by this slice. Private accounts, session identifiers,
envelopes, credentials, raw target content and screenshots remain outside the
sanitized record.

## Validation

- Final full Python regression: **7,263 passed, 25 skipped**, two existing
  ldap3/pyasn1 deprecation warnings, exit zero, 561.04 seconds. The command was
  `/Users/jason/Developer/sentinelforge/.analysis-venv/bin/python -m pytest tests -q`
  with that venv on PATH and an isolated temporary `SENTINEL_DATA_DIR`.
- Final native build passed. **39 selected native/client XCTest cases passed**
  with zero failures in the isolated background test host. This includes larger
  manifest count/byte boundaries, preservation of exact resource/request/navigation
  rules, real WebKit policy compilation, and collection response/client behavior.
  The test setup records exact source hashes. Code signing was disabled and Metal
  sources excluded; neither Metal nor model surfaces changed.
  The initial live build and the two-line UI sequencing correction each passed
  the preceding 38-test partition. The final diagnostic build adds a retained-
  persona regression covering success, redaction, wrong/empty persona or session,
  changed page and isolation from a simultaneously open default window. The running
  live app was preserved throughout collection. Its runtime-source differences
  from the final build are the UI sequencing guard and diagnostic routing fix;
  the backend, handoff implementation, manifest validator and API client used by
  the live calls are unchanged. Build manifests and exact source deltas are
  retained in the evidence archive. The final Swift-only corrections did not
  change the source covered by the completed Python regression.
- The focused handoff-receipt partition passed **54 tests**, including large
  receipt retention and pre-dispatch size refusal. The verified-login lifetime
  partition passed **49 tests**, including current/changed authority and actual
  native-window availability cases. These are focused checks, not additional
  external target proofs.
- `scripts/local-security-check.sh` passed: **532 Python files compiled**, no new
  forbidden calls, potential hardcoded secrets, Bandit or Ruff findings. Existing
  baselines remain 24 Bandit and 262 Ruff findings.

The durable sanitized archive is
`~/Library/Application Support/SentinelForge/acceptance-evidence/h1-airtable-large-workspace-20261230/`.
It contains 29 changed source/test/document files, validation logs and build
source manifests, sanitized live counters and proof-binding checks, and a verified
SHA-256 index. The archive passed a scan against the known pilot passwords, owned
emails and local API token. Private envelopes, identity capsules, raw HTML, target
source and screenshots are excluded. Final diff review and `git diff --check`
passed. The completed module job has no pending sources, capture is stopped and
the private native command queue is empty.

The previous authenticated handoff and current larger-graph work remain
uncommitted on `codex/authority-conservation`, based on `d00567a`; no commit or
push was performed in this slice. Historical `.playwright-cli/` captures remain
unrelated and are excluded from the archive. The verified native window/backend
were preserved at the checkpoint; that is not durable login recovery after a
later process exit. The final diagnostic build is separate from that running app.

## Completion boundary and capability effect

The implementation expands explicitly authorized resource discovery and exact
resource installation capacity while preserving active target, navigation,
replay, account-creation, effect and report authority. The new collection can
send more admitted source GETs over multiple explicitly continued batches; the
older signed workflow's limits remain unchanged.

In ordinary use, a workspace with hundreds of necessary modules can be collected
in bounded steps without losing completed work or granting a partial resource
graph. The existing verified account can remain available during that process
under current authority. The actual Airtable page remains blank in this run;
the next live check is its retained-window diagnostic under the corrected build,
followed by the specific observed rendering dependency or runtime fix.

The existing paired capture and owned-resource lifecycle remain the path toward
external proof and a report. This work does not itself establish an Airtable
vulnerability, completed bounty report, submission, acceptance or payout, and it
does not reassess the maturity of unrelated completed Sentinel capabilities.
