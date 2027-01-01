import Foundation

// Compile with PressureGraphModels.swift; no backend, renderer, or target traffic.
func snapshot(_ session: String, hash: String = "graph-a", revision: String = "revision-a") throws
    -> PressureGraphDTO
{
    let payload: [String: Any] = [
        "session_id": session, "graph_hash": hash, "evidence_revision": revision,
        "nodes": [], "edges": [], "count": ["nodes": 0, "edges": 0],
    ]
    return try JSONDecoder().decode(
        PressureGraphDTO.self, from: JSONSerialization.data(withJSONObject: payload)
    )
}

var state = GraphSnapshotFreshness()
let first = try snapshot("scan-a")
let older = try snapshot("scan-a", hash: "older")
let otherSession = try snapshot("scan-b")
let newRevision = try snapshot("scan-a", revision: "revision-b")
let newHash = try snapshot("scan-a", hash: "graph-b", revision: "revision-b")
let olderRequest = state.beginRefresh(sessionID: "scan-a", contextGeneration: 1)
let newerRequest = state.beginRefresh(sessionID: "scan-a", contextGeneration: 1)
precondition(state.accept(first, for: newerRequest, sessionID: "scan-a", contextGeneration: 1))
let firstBinding = state.binding!
precondition(state.isCurrent(firstBinding, sessionID: "scan-a"))

// Results can advance independently while a same-session graph request is in
// flight. Neither an older nor a different revision can be displayed beside them.
precondition(!state.accept(
    first, for: newerRequest, sessionID: "scan-a", contextGeneration: 1,
    expectedEvidenceRevision: "revision-b"
))
precondition(!state.accept(
    newRevision, for: newerRequest, sessionID: "scan-a", contextGeneration: 1,
    expectedEvidenceRevision: "revision-a"
))
precondition(state.accept(
    first, for: newerRequest, sessionID: "scan-a", contextGeneration: 1,
    expectedEvidenceRevision: "revision-a"
))

// Reordered responses cannot revert a successfully adopted snapshot.
precondition(!state.accept(
    older, for: olderRequest,
    sessionID: "scan-a", contextGeneration: 1
))
precondition(state.isCurrent(firstBinding, sessionID: "scan-a"))

// The current-session endpoint must not substitute another session's graph.
precondition(!state.accept(
    otherSession, for: newerRequest, sessionID: "scan-a", contextGeneration: 1
))
precondition(!state.accept(first, for: newerRequest, sessionID: "scan-b", contextGeneration: 1))
precondition(!state.accept(first, for: newerRequest, sessionID: "scan-a", contextGeneration: 2))
precondition(!state.isCurrent(firstBinding, sessionID: "scan-b"))

// Unchanged evidence retains valid analysis; either identity change expires it.
let sameRequest = state.beginRefresh(sessionID: "scan-a", contextGeneration: 1)
precondition(state.accept(first, for: sameRequest, sessionID: "scan-a", contextGeneration: 1))
precondition(state.isCurrent(firstBinding, sessionID: "scan-a"))
let revisionRequest = state.beginRefresh(sessionID: "scan-a", contextGeneration: 1)
precondition(state.accept(
    newRevision, for: revisionRequest,
    sessionID: "scan-a", contextGeneration: 1
))
precondition(!state.isCurrent(firstBinding, sessionID: "scan-a"))
let revisionBinding = state.binding!
let hashRequest = state.beginRefresh(sessionID: "scan-a", contextGeneration: 1)
precondition(state.accept(
    newHash, for: hashRequest,
    sessionID: "scan-a", contextGeneration: 1
))
precondition(!state.isCurrent(revisionBinding, sessionID: "scan-a"))

// A 204, failure, or session transition invalidates outstanding work. Even if
// the identical snapshot returns later, an old analysis cannot become current again.
let beforeInvalidation = state.binding!
state.invalidate()
precondition(!state.isCurrent(beforeInvalidation, sessionID: "scan-a"))
precondition(!state.accepts(hashRequest, sessionID: "scan-a", contextGeneration: 1))
let restoredRequest = state.beginRefresh(sessionID: "scan-a", contextGeneration: 1)
precondition(state.accept(
    newHash, for: restoredRequest,
    sessionID: "scan-a", contextGeneration: 1
))
precondition(!state.isCurrent(beforeInvalidation, sessionID: "scan-a"))
precondition(state.isCurrent(state.binding, sessionID: "scan-a"))
print("Graph snapshot freshness: request ordering, session, revision, hash, and invalidation passed")
