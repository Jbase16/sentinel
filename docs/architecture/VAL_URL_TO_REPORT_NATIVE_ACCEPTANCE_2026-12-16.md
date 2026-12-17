# Owned VAL URL-to-report native acceptance, 2026-12-16

Status: **lab-attested for committed Sentinel implementation source `44ed188`**,
with the earlier committed and intermediate runs retained below as separate
results. Each exercised the ordinary entered-URL Scan path against owned
S05/S06 twins and the seven-case native account and derived-artifact partition.
None establishes an external HackerOne finding, accepted report, or payout.

## Build and environment

- Sentinel source: `codex/authority-conservation` at
  `aa50196c24b007b9673ccee29249a146dcf180bb`; the tracked worktree was
  clean. The `.playwright-cli/` browser captures were excluded.
- Owned VAL: the separate dirty checkout was rebuilt and published only on
  loopback. `make lab-up` passed its service-health, publication, and egress
  guards. The lab's mutable source is identified by a private 260-file
  manifest; Sentinel by 1,009 tracked source and test files.
- Native Debug app: unique bundle ID
  `com.sentinel.SentinelForge.VAL20261216`; `xcodebuild build-for-testing`
  exited 0. The code-bearing dylib SHA-256 was
  `2fec11c860bff997f109c2ef09707cc7248d15c66096630ae5976602cc81e94a`.
  It ran with background automation while another application remained
  frontmost.
- Isolated Sentinel backend: this worktree on `127.0.0.1:8768`, with
  `SENTINELFORGE_BEHAVIOR_PRIMARY=1` and data root
  `/private/tmp/sentinel-val-current-20261216`. Authenticated health returned
  HTTP 200 `ready`. The only target was
  `https://app.sentinel-lab.test:8443`.

## Results

With `SENTINEL_RUN_NATIVE_VAL_REPORT=1`, the opt-in
[`test_val_native_scan_report.py`](../../tests/acceptance/test_val_native_scan_report.py)
exited 0: **one test passed in 8.75 seconds**. It entered the VAL URL through
the ordinary Scan API, signed a two-account envelope for each twin, and
required clean owned state after each run. Independent reads of the isolated
database and authenticated report endpoints found one completed S05
`confirmed_finding` session with one canonical finding and one redacted
report, and one completed secure S06 `completed_no_finding` session with zero
findings and zero reports. Both report endpoints returned HTTP 200 with zero
triage holds.

The six-file native partition from the
[`2026-12-05 acceptance record`](VAL_CURRENT_SOURCE_BACKGROUND_NATIVE_ACCEPTANCE_2026-12-05.md)
then exited 0: **seven tests passed in 73.00 seconds**. It covered zero-account
entry, two-account Foundry signup, S03 email-code handling, S24 exemplar and
derived-artifact controls, and the S25 one-use experiment. The test process
used the same isolated backend, native app, and data root; each case reset its
owned lab scenario.

After the partition, `make lab-health` exited 0. The independent VAL cleanup
read returned `terminal_state=clean` with no outstanding items. A cleanup read
made *during* the running partition showed two temporary outstanding items;
it is retained as an in-progress observation, not a terminal result. The
alternate native app and isolated backend were stopped after evidence capture.

Private `0600` evidence is under
`/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/val-aa50196-2026-12-16/`.
The source manifest's SHA-256 is
`4e96effdc30391587db01479ddc7eee945239664c5d82b5a878de9d68b00b32b`;
the acceptance summary's SHA-256 is
`7327b3e4df2943197ca1bc18fee616992cab1729652212c2112cd041cadbd5a0`.
The manifest was captured after the S05/S06 test and during the seven-case
partition, not before the first target request. A post-run rehash found zero
changed or missing files in both selected sets. The pytest counts above are
observed terminal summaries, not separately retained raw pytest logs.

This result proves the listed paths on the identified local build and lab
source. A later Sentinel source change needs its own current-build check.

## Post-fix current-source rerun

After the initial run, the Doppler owned-session recovery router and its unit
test changed to return and verify the saved post-password `state_ref`. A
**pre-run** private source manifest captured 1,009 selected Sentinel files and
260 selected VAL files before the first target request. Relative to the
initial manifest, only
`core/server/routers/h1_doppler_owned_session_recovery.py` and
`tests/unit/test_h1_doppler_owned_session_recovery.py` changed. A post-run
rehash found zero changed or missing files in either selected set. The
manifest SHA-256 is
`d33777880916ba614e9beb62f3d5b50e1e742ff73af1712ec137c9254e95ff35`.

The rerun used an isolated backend on `127.0.0.1:8769` with data root
`/private/tmp/sentinel-val-postfix-20261216` and the same background native
app bundle. The selected Swift source was unchanged, so the prior native
binary was reused; its code-bearing dylib SHA-256 remained
`2fec11c860bff997f109c2ef09707cc7248d15c66096630ae5976602cc81e94a`.
No new Xcode build was run for this Python-only change. Authenticated backend
health returned HTTP 200 `ready` before the tests.

The opt-in ordinary Scan test exited **0: one passed in 8.23 seconds**. The
owned vulnerable S05 twin completed with one confirmed finding and one report;
the secure S06 twin completed with no finding or report. Both asserted clean
owned cleanup. The six-file native partition then exited **0: seven passed in
69.54 seconds**, with no failures or skips. Thirty-two frontmost samples
during the partition saw Messages or Safari; SentinelForge never became
frontmost.

After both tests, `make lab-health` exited 0 with healthy target, control, and
mail services and passing loopback, publication, and egress guards. An
independent VAL cleanup read returned `terminal_state=clean` with zero
outstanding items. Private `0600` logs, the pre-run source manifest, frontmost
samples, and the acceptance summary are under
`/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/val-current-postfix-2026-12-16/`.
The summary SHA-256 is
`c839ab9bedb7daf9570aa54cdca0ba00affee1a5430460fcc4ab2cb4a2de5573`.
This is an owned-lab result for the identified intermediate Python source and
the unchanged native binary. The later MFA-review handoff change is covered by
the final run below. It is not an external-target observation.

## d42f8e6 committed-source rerun

The Doppler MFA form review now also returns the saved `password_stage_ref`
needed to bind its one-use envelope. Sentinel commit
`d42f8e6c723f9d06e43cb332bb6af296f848adc2` includes this change and the
earlier post-password `state_ref` handoff. Before the first final-run target
request, a private source manifest captured 1,009 selected Sentinel files and
260 selected VAL files. Relative to the intermediate run, only the recovery
router and its unit test changed. A post-run rehash found zero changed or
missing files in either selected set. The final manifest SHA-256 is
`6c1b39dee6d82ca5356a23b8c9871cc75f01bc195a71405320e99fc6b2dbb0cc`.

The final run used a fresh isolated backend on `127.0.0.1:8769` with data root
`/private/tmp/sentinel-val-final-20261216`. Authenticated health returned
HTTP 200 `ready`. The selected Swift source was unchanged, so the background
native app reused the earlier build, code-bearing dylib SHA-256
`2fec11c860bff997f109c2ef09707cc7248d15c66096630ae5976602cc81e94a`.
No new Xcode build was run for this Python-only change.

The ordinary Scan URL-to-report test exited **0: one passed in 8.18 seconds**.
The owned S05 vulnerable twin produced one confirmed finding and one report;
the S06 secure twin produced no finding or report. Both asserted clean owned
cleanup. The six-file native partition then exited **0: seven passed in 69.22
seconds**, with no failures or skips. Thirty-two frontmost samples during the
partition saw ChatGPT Classic; SentinelForge never became frontmost.

Post-run `make lab-health` exited 0 with healthy target, control, and mail
services and passing loopback, publication, and egress guards. An independent
VAL cleanup read returned `terminal_state=clean` with zero outstanding items.
Private `0600` logs, the pre-run manifest, samples, and summary are under
`/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/val-current-final-2026-12-16/`.
The final summary SHA-256 is
`4b06905a8bbdf641d994790225eea2fbcb1878240562a6b0d64d4fb470809fb4`.
This is owned-lab acceptance for the identified committed Python source and
unchanged native binary, not an external-target observation.

## 6336c30 current-source rerun

The current Doppler pilot implementation source is
`6336c30a9a364cda2b729f71d5d189200b2654bd`, which adds the recovered
account source and exact owned-page navigation. A pre-run private source
manifest captured **1,010 selected Sentinel files** and **260 VAL files**.
The selected Sentinel set includes the newly added recovered-account test;
the generated `ui/Tests/.build/.lock` is excluded. Relative to the preceding
run, only the five expected implementation and unit-test files changed. The
post-run rehash found zero changed or missing files in both selected sets.
Manifest SHA-256:
`a4338eab93fa91c0b7e9b884610e277e2fd14640daea8de3bc21cbfe9b4ec9c8`.
A documentation-only commit, `7aff24e`, changed repository HEAD during this
run without changing selected implementation source.

The rerun used a fresh isolated backend on `127.0.0.1:8769`, data root
`/private/tmp/sentinel-val-6336c30-20261216`, and authenticated health HTTP
200 `ready`. Selected Swift files had not changed, so the background native
app reused the same code-bearing dylib SHA-256
`2fec11c860bff997f109c2ef09707cc7248d15c66096630ae5976602cc81e94a`.
No new Xcode build was run.

The ordinary entered-URL Scan test exited **0: one passed in 8.22 seconds**.
Owned S05 completed with one confirmed finding and one report; secure S06
completed with zero findings and reports. Both asserted clean owned cleanup.
The six-file native partition exited **0: seven passed in 70.09 seconds**,
with no failures or skips. Thirty-two frontmost samples during the partition
observed Finder, Antigravity, Google Chrome, and Settings windows; SentinelForge
never became frontmost.

Post-run `make lab-health` exited 0 with healthy target, control, and mail
services and passing loopback, publication, and egress guards. An independent
VAL cleanup read returned `terminal_state=clean` with zero outstanding items.
Private `0600` logs, the pre-run manifest, frontmost samples, and summary are
under
`/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/val-6336c30-2026-12-16/`.
The summary SHA-256 is
`e0dd91972b7e1367fa60598950c8806a7cf877e7ad082b5bf57f310ce887a95e`.
This proves the listed owned-lab paths on the identified implementation
source. It does not establish an external-target finding or report acceptance.

## 75a220b two-session-source renewal

After the separate Doppler Share two-session implementation, the ordinary
entered-URL Scan and seven-case native partition were rerun on frozen Sentinel
commit `75a220b9dc7c38c283a7041dfde1d8a9c399f0d7` with a fresh isolated
backend and the unchanged background native app. A pre-run manifest selected
1,014 Sentinel files and 260 VAL files; the post-run rehash found zero changed
or missing. Manifest SHA-256:
`e4aea0708a7aa704b9327fca30f54c8f73c7e477899350ed959693f5f658d633`.

The URL-to-report test exited 0, **one passed in 8.12 seconds**. Owned S05
produced one `confirmed_finding` and one redacted report; secure S06 produced
`completed_no_finding` with zero findings and reports. An independent read of
the isolated database confirmed the two session states and finding counts.
The six-file native partition exited 0, **seven passed in 69.77 seconds**;
the two runs had zero failures, skips, deselections, or warnings. Pre-run and
post-run `make lab-health` passed. Independent cleanup returned `clean` with
zero outstanding items.

The code-bearing native dylib remained SHA-256
`2fec11c860bff997f109c2ef09707cc7248d15c66096630ae5976602cc81e94a`.
All 172 frontmost-window samples observed Safari, with zero sample errors.
The isolated app and backend were stopped after the run. Private `0700`
evidence with `0600` files is under
`/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/val-75a220b-20261217T014615Z/`.
The summary SHA-256 is
`9776087594ba6dd518004ae81c7764c7c90ad275511cb0bbfdca4a45c49d449b`;
the evidence-index SHA-256 is
`27ebf62eaa139dffd266a4f055282f4024998cd35356f5f878085eb399f13415`.
This renews owned-lab acceptance for the named build, not an external Share
effect or bounty outcome.

## 60eaafd first-view-contract renewal

A later Share effect contract requires the first owned response to report its
single view exhausted before any replay. That source change was committed as
`60eaafd045bee7f95c051ea176db108440e13fc5` and again source-locked before
owned VAL traffic. The pre-run manifest covered 1,014 Sentinel and 260 VAL
files, SHA-256
`f4c8ca9714f9795452ea93943f5f7ea37228690841e8943c7c1ae5dd6971ae6b`;
post-run rehash found zero changed or missing files and HEAD remained the
same. The retained background native app had unchanged code dylib SHA-256
`2fec11c860bff997f109c2ef09707cc7248d15c66096630ae5976602cc81e94a`.

The ordinary S05/S06 URL-to-report test exited 0, **one passed in 8.42
seconds**: vulnerable S05 produced one confirmed finding and report, secure
S06 none. The six-file native partition exited 0, **seven passed in 69.57
seconds**; neither run had failures, skips, deselections, or warnings.
Independent database reads confirmed the two Scan outcomes. Pre-run and
post-run VAL health checks passed, and independent cleanup was `clean` with
zero outstanding items. All 127 frontmost samples showed Safari, with no
sample errors. Only the isolated VAL app/backend were stopped afterward.

Private `0700` evidence with `0600` files is under
`/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/val-60eaafd-20261217T020423Z/`.
The summary SHA-256 is
`0510718d0523df7a4352038f299ac4cc24181b87fb84be7155828688c57496d4`;
the index SHA-256 is
`f6069f246503f9f9682089aa1332828c31cdabd52399866fd036c5f39305a6b5`.
This is lab-attested current-source behavior; the external Share two-session
effect remains unobserved.

## 44ed188 Share readiness renewal

The signed Share homepage preflight, outgoing POST Cookie-header checks,
cross-stage pacing, and offline effect verifier were committed at
`44ed1887cc01a0223bbd36d7026f7a58eeaa1747`. The unchanged native code
binary was reused, with code-bearing dylib SHA-256
`2fec11c860bff997f109c2ef09707cc7248d15c66096630ae5976602cc81e94a`.
Before owned traffic, a private manifest selected **1,046 tracked Sentinel
files** and **260 VAL files**, SHA-256
`6a1fafd57440448692a895c65371449f3b5f16b7411f5e0c55b40193dd6cafe2`.
The post-run rehash found zero changed or missing files in either set; HEAD
remained `44ed188` and the tracked worktree stayed clean.

On a fresh isolated backend at `127.0.0.1:8769`, the ordinary entered-URL
Scan test exited 0: **one passed in 8.28 seconds**. Independent database and
authenticated report reads found one completed S05 `confirmed_finding`
session with one finding and one redacted report, and one completed secure S06
`completed_no_finding` session with zero findings and reports. Both report
requests returned HTTP 200 with zero triage holds. The six-file native
partition exited 0: **seven passed in 70.62 seconds**, with zero failures,
skips, deselections, or warnings.

Pre-run and post-run `make lab-health` passed. Independent VAL cleanup was
`clean` with zero outstanding items. All 165 frontmost-window samples showed
ChatGPT, with zero sample errors. The isolated VAL app and backend were
stopped; the separate H1 native app was preserved. Private `0700` evidence
with `0600` files is under
`/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/val-44ed188-20261217T0541Z/`.
The acceptance summary SHA-256 is
`e2812645a6abb71ae2473867a719834381bbdc64ee851e0a424e52ead6c3f69d`;
the evidence-index SHA-256 is
`71bfb91d39630f6cea502354c775bc8e410257f2dd5f2f53874e8bb4e28b09cb`.
This renews owned-lab URL-to-report acceptance for the named source. The
external Share two-session effect remains unobserved.

## e92902c revised Share usage-control renewal

The v3 Share trial removed its Sentinel-imposed elapsed wait for a separate
synthetic share while retaining the completed prior receipt, one-shot stages,
and five-slot response preflight. The response-only diagnostic bound became
16. Source `e92902c` was locked before owned VAL traffic: the private manifest
selected **1,046 Sentinel files** and **260 VAL files**, SHA-256
`1baa3be1b60aa8230b6f811edb06480c82ed38065541c2f4a3f092cae019e9b9`.
Post-run rehash found zero changed or missing files and HEAD remained
`e92902c`.

On the isolated native backend at `127.0.0.1:8769`, the ordinary entered-URL
S05/S06 Scan test exited 0: **one passed in 8.19 seconds**. Independent
database and authenticated report reads found one finding and one redacted
report for vulnerable S05, and zero findings or reports for secure S06; both
report checks had zero holds. The six-file native partition exited 0:
**seven passed in 71.06 seconds**, with no failures, skips, or warnings.
Pre-run and post-run VAL health passed. Independent cleanup was `clean` with
zero outstanding state. All 140 frontmost-window samples showed Safari with
no sample errors; the isolated app/backend stopped and the separate H1 app
remained running.

Private `0700` evidence with `0600` files is under
`/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/val-e92902c-20261217T0701Z/`.
The summary SHA-256 is
`a18df2df606b460833156e00f2b8fdae20072946c1279100a1ef51e0a27896fd`;
the index SHA-256 is
`c7eb72d9fc59f916998c40d0be7ec4aca618e07e91722bd2a7bdb35fb9573578`.
This establishes the owned VAL URL-to-report path on `e92902c`. The later
live Doppler Share run on that source observed a denied second-session read,
not a bounty finding. The logging-only follow-on source at `1ec3e6d` was
verified with focused tests and backend smoke, not a renewed native VAL run.
