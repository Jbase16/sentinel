import Foundation

// Compile with FindingModels.swift to test the source-of-truth results shape
// without starting the backend or scanning a target.
if CommandLine.arguments.contains("--stdin") {
    do {
        let data = FileHandle.standardInput.readDataToEndOfFile()
        let results = try JSONDecoder().decode(SentinelResults.self, from: data)
        print("Decoded results: \(results.findings?.count ?? 0) findings, \(results.evidence?.count ?? 0) evidence")
    } catch {
        fatalError("Live results contract decode failed: \(error)")
    }
    exit(0)
}

let payload = """
{
  "scan": {"target": "https://example.invalid", "status": "completed", "session_id": "session-1"},
  "summary": {"counts": {"findings": 1, "issues": 0, "killchain_edges": 0, "logs": 0, "phase_results": {}}},
  "findings": [{
    "id": "find-1", "title": "Confirmed issue", "type": "test_issue",
    "severity": "LOW", "description": "Evidence-backed finding",
    "target": "https://example.invalid"
  }],
  "issues": [],
  "evidence": [{
    "id": "obs-1", "evidence_id": "obs-1", "type": "canonical_observation",
    "session_id": "session-1", "target": "https://example.invalid",
    "tool": "test_tool", "tool_args": [], "exit_code": 0,
    "blob_hash": "sha256:sample", "commitment": "evidence:sample",
    "identity_digest": "sha256:identity", "operation_family_id": "family-1",
    "operation_instance_id": "instance-1", "operation_outcome": "success"
  }],
  "killchain": {"edges": [], "graph_attack_paths": [], "attack_paths": []},
  "phase_results": {}, "logs": []
}
"""

do {
    let results = try JSONDecoder().decode(SentinelResults.self, from: Data(payload.utf8))
    precondition(results.findings?.first?.id == "find-1")
    precondition(results.findings?.first?.created_at == nil)
    precondition(results.evidence?.first?.id == "obs-1")
    precondition(results.evidence?.first?.target == "https://example.invalid")
    precondition(results.evidence?.first?.exitCode == 0)

    let invalid = payload.replacingOccurrences(of: "\"id\": \"obs-1\"", with: "\"id\": 1")
    do {
        _ = try JSONDecoder().decode(SentinelResults.self, from: Data(invalid.utf8))
        fatalError("Numeric canonical observation id was accepted")
    } catch DecodingError.typeMismatch {
        // Canonical observation IDs are strings.
    }
} catch {
    fatalError("Results contract decode failed: \(error)")
}
