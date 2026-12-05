# Owned VAL S25 observed exemplar to one-use profile, 2026-12-04

This record covers an owned local VAL run. Sentinel observed a secure one-use
export lifecycle in retained Alice and Bob native windows, inferred an inert
profile for a different fresh owned export, and ran the existing one-use
experiment only after a separate exact signed profile review. A vulnerable
exemplar was refused. This is lab-attested behavior, not a live HackerOne
finding or an accepted bounty report.

## Build and execution boundary

- Sentinel worktree: `codex/authority-conservation`, based on
  `97775c5c5684860e49a1ca89e790e0dd21f97065`, with uncommitted changes.
  The base SHA alone does not identify this run.
- Native-test compiler SHA256:
  `5fa297c34aead93afa9ac394409ac9e36be5c728c5b89507424233dd36316463`.
  Route SHA256:
  `df8622efa7972a4e39d3adc455de2313c12db077da457593817a454d7b96f9d8`.
  Acceptance test SHA256:
  `2417da1426b7d10b562cd0624c6a2b879446a322a2b6d6d1e05676714ac116a4`.
- Owned VAL target image:
  `sha256:d8f9f5366df8d1599882626a444f7579265a4aadb926d4533c3ba9155cc5a133`.
  The rebuilt Debug native app code-bearing dylib SHA256:
  `44b0a17e822869b2b69f8581769b9af2ec0341cd08b4a23ab8a3ce6c5c70f131`.
- Isolated Sentinel backend and app used port 8768 and a new isolated
  `SENTINEL_DATA_DIR`. The standing port 8765 instance was untouched. The
  target was only `https://app.sentinel-lab.test:8443`. No HackerOne target
  traffic was sent.
- `SENTINEL_RUN_NATIVE_VAL_S25_EXEMPLAR=1` acceptance passed: **1 test in
  50.12 seconds** on the current compiler and app. The native app and isolated
  backend were stopped after the run.

## Observed path

The secure run `val-s25-exemplar-secure-dda04254589e` recorded 102 target
requests in the independent VAL ledger. Its ordinary exemplar pages created A
and B, issued one export, and let Bob read it once. Ten ordered phase pages
observed owner denial, wrong-artifact denial, replay denial, both owner reads,
both retirements, both owner 404 reads, and post-cleanup export denial. Two
owner reads verified the exemplar documents absent. A fresh capture then
created different A and B resources and a different handle. The proposal
contained no execution, finding, or promotion authority and exposed no raw
marker, handle, resource ID, or account email in its public summary.

The acceptance test took the profile and capture reference returned by that
local private proposal endpoint, signed a second envelope for their exact
profile reference, and called the existing reviewed one-use runner. It did not
read lab administration or construct a hand-written profile to obtain A/B IDs,
marker, phase URLs, or assertions. The runner returned
`secure_one_use_honored`, a completed receipt, replay denied, verified cleanup,
and no canonical promotion. The same acceptance then created a second fresh
proposal, called the explicit discard route, observed verified owned-state
cleanup, and saw a repeated discard refused with HTTP 409. Independent VAL
cleanup after this sequence was `clean` with zero outstanding owned documents.

The vulnerable run `val-s25-exemplar-vulnerable-daf0891571c6` recorded 42
target requests. Its replay phase returned HTTP 200. The proposal refused
after exemplar cleanup and before a fresh pair was created. It returned no
profile; independent cleanup was `clean` with zero outstanding owned documents.

## Contracts and limits

The compiler takes server-retained native records and an exact session-bound
fresh capture. It infers 18 one-use locators and the denial/cleanup pointers
from unique cross-phase value relationships. It rejects absent or ambiguous
source records, duplicate B creation, actor/session changes, vulnerable replay,
unconfirmed controls, and stale exemplar values in the fresh profile. Its
source-ref selection and the ordinary capture page sequence are still supplied
by this fixed owned-VAL adapter. The proposal requires a separate signed
review before the existing runner can send controlled experiment requests.

The proposal retains fresh owned documents while review is pending.
`review_expires_at` is the 14-minute private handoff deadline; **expiry or a
backend restart does not retire those documents**. The operator must run the
reviewed experiment or call `val-s25-one-use-exemplar-discard` while the
capture, sessions, and envelope are live. The current native test exercises
prompt reviewed execution and explicit discard, but not an abandoned or
expired proposal. If the handoff is lost, owned VAL reset or owner cleanup is
still required.

The generic H1 route now retains ten operator-guided, session-attested native
phase observations under current H1 admission and binds them to a separate
fresh Foundry capture. Its source selection and profile compiler have focused
tests; no external H1 one-use experiment was run. The
[H1 observation contract](H1_ONE_USE_EXEMPLAR_OBSERVATION_CONTRACT_2026-12-04.md)
states the manual-action, rate, path-fence, and owned-state limits. This VAL
native result does not establish arbitrary URL-to-report automation.

The compiler in this native run includes the refusal for denial assertions
that embed an old exemplar marker or handle. Its current hermetic partition
passed **9 tests**, including two embedded-private-value negative controls.
The broader focused H1/native-contract partition passed **129 tests**; Ruff,
the local security gate, and `git diff --check` passed on the shared current
tree. This is lab-attested S25 behavior on the hashes above, not an external
program result.
