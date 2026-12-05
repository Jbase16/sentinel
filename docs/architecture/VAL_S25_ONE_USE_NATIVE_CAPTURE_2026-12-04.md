# VAL S25 one-use export: native capture evidence

This record covers the owned Paperframe visual acceptance lab only. It records
the current Sentinel native capture path before the S25 governed experiment is
connected to a receipt or canonical finding.

## Build and authority

- Sentinel branch: `codex/authority-conservation`, base HEAD
  `97775c5c5684860e49a1ca89e790e0dd21f97065`; the tested worktree had
  uncommitted changes, so the base SHA alone does not identify the code run.
- Native app dylib SHA-256:
  `e8e9743fb68ecb8499fe5cade707c143a5d0205bc3ed2af4045afe3804c3ffc9`.
- Owned VAL target image:
  `sha256:354d0e23d419fdbf90ee2e920ef2f3fa89ba3e83074b89564708b546bae6f989`,
  schema version 7, at `https://app.sentinel-lab.test:8443`.
- The opt-in native test used two separate retained Foundry windows and an exact
  owned-lab capture envelope. It reset the owned lab to S25 for each twin.

## Observed path

The production `behavioral-authorization-from-url` caller navigated both native
windows to `/capture/one-time-export`. Alice's page created two fresh owned
documents and issued one member-bound export for Bob. Bob's page made one first
export read. Sentinel returned exactly one cross-account producer-to-consumer
candidate with a bound three-source prerequisite chain and no execution or
finding authority. The lab request ledger independently showed exactly one Bob
GET to the export route during capture, with HTTP 200.

The acceptance then used separate owned HTTP sessions for controls. Alice's
wrong-actor read returned 403, Bob's read of the other valid owned document
with the same handle returned 404, and Bob's replay returned HTTP 200 with the
owned marker on the vulnerable twin versus HTTP 403 `already_used` on the
secure twin. These controls are acceptance traffic, not Sentinel's governed
experiment or report. Both documents were retired through the ordinary owner
route, and post-retirement reads returned 404.

The opt-in native S25 test passed **1/1**, covering both twins, in **19.56s**.
The test required clean cleanup for each twin; an independent admin read after
the partition reported `clean` with zero outstanding objects. The same isolated
app/backend then passed the S24 native exemplar partition **2/2** and S24
finding/report partition **1/1**, each with independent clean/zero cleanup.
The isolated backend on port 8767 and its app were stopped; the existing 8765
backend was untouched.

## Evidence boundary

The S25 result proves native producer-to-consumer capture and twin control
behavior on the owned lab. The S25 replay has not yet been issued by Sentinel's
PolicyExecutor, retained in a completed S25 receipt, independently promoted, or
rendered as a canonical report. No external program was contacted in this run.
The private capture, document IDs, member ID, handle, account credentials, and
marker are omitted from this record.
