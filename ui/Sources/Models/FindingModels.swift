import Foundation

// MARK: - Core Entities

public struct FindingDTO: Identifiable, Codable, Equatable {
    public let id: String
    public let title: String?
    public let message: String?
    public let tool: String?
    public let type: String
    public let severity: String
    public let description: String?
    // Canonical /v1/scans/results finding views do not include a timestamp.
    public let created_at: Double?
    // Populated by bounty-report endpoint; nil during live scan stream
    public let target: String?
    public let asset: String?
    public let duplicateInfo: DuplicateInfo?

    enum CodingKeys: String, CodingKey {
        case id, title, message, tool, type, severity, description, created_at, target, asset
        case duplicateInfo = "duplicate_info"
    }
}

// MARK: - Dedup / Bounty Report Models

/// Duplicate-detection annotation attached to a finding by the bounty-report endpoint.
public struct DuplicateInfo: Codable, Equatable {
    public let isDuplicate: Bool
    public let firstSeenAt: String?
    public let firstSession: String?
    public let seenCount: Int
    public let annotation: String?   // e.g. "NEW" or "DUPLICATE (first seen …, 3x)"

    enum CodingKeys: String, CodingKey {
        case isDuplicate  = "is_duplicate"
        case firstSeenAt  = "first_seen_at"
        case firstSession = "first_session"
        case seenCount    = "seen_count"
        case annotation
    }
}

/// One entry in the `reports` array returned by GET /v1/scans/bounty-report.
public struct BountyFindingReport: Decodable, Identifiable {
    public var id: String { findingId }
    public let findingId: String
    public let title: String
    public let severity: String
    public let cvssScore: Double?
    public let cvssVector: String?
    public let cvssLabel: String?
    public let asset: String?
    public let summary: String?
    public let stepsToReproduce: [String]?
    public let impact: String?
    public let remediation: String?
    public let markdown: String
    public let duplicateInfo: DuplicateInfo?

    enum CodingKeys: String, CodingKey {
        case title, severity, asset, summary, impact, remediation, markdown
        case findingId      = "finding_id"
        case cvssScore      = "cvss_score"
        case cvssVector     = "cvss_vector"
        case cvssLabel      = "cvss_label"
        case stepsToReproduce = "steps_to_reproduce"
        case duplicateInfo  = "duplicate_info"
    }
}

/// Top-level response from GET /v1/scans/bounty-report.
public struct BountyReportResponse: Decodable {
    public let sessionId: String?
    public let target: String?
    public let count: Int
    public let markdown: String       // Full combined Markdown document
    public let reports: [BountyFindingReport]

    enum CodingKeys: String, CodingKey {
        case count, markdown, reports, target
        case sessionId = "session_id"
    }

    // Explicit init so we can construct empty responses (e.g. HTTP 204)
    public init(sessionId: String?, target: String?, count: Int, markdown: String, reports: [BountyFindingReport]) {
        self.sessionId = sessionId
        self.target = target
        self.count = count
        self.markdown = markdown
        self.reports = reports
    }
}

// MARK: - Sentinel Results

public struct SentinelResults: Decodable {
    public let scan: ScanSummary?
    public let summary: ResultsSummary?
    public let findings: [FindingDTO]?
    public let issues: [JSONDict]?
    public let killchain: Killchain?
    public let phaseResults: [String: [JSONDict]]?
    public let evidence: [EvidenceSummary]?
    public let behavioralOneClick: BehavioralOneClickPhaseSummary?
    public let logs: [String]?

    enum CodingKeys: String, CodingKey {
        case scan, summary, findings, issues, killchain, logs, evidence
        case phaseResults = "phase_results"
        case behavioralOneClick = "behavioral_one_click"
    }
}

public struct BehavioralOneClickPhaseSummary: Decodable, Equatable {
    public let status: String
    public let resultStatus: String?
    public let findingId: String?
    public let findingType: String?
    public let receiptId: String?
    public let receiptState: String?
    public let receiptReused: Bool?
    public let cleanupStatus: String?
    public let cleanupStepsCompleted: Int?
    public let profileMode: String?
    public let observationClassification: String?
    public let observationCount: Int?
    public let adaptiveExecutionStatus: String?
    public let independentProofStatus: String?
    public let reason: String?

    enum CodingKeys: String, CodingKey {
        case status, reason
        case resultStatus = "result_status"
        case findingId = "finding_id"
        case findingType = "finding_type"
        case receiptId = "receipt_id"
        case receiptState = "receipt_state"
        case receiptReused = "receipt_reused"
        case cleanupStatus = "cleanup_status"
        case cleanupStepsCompleted = "cleanup_steps_completed"
        case profileMode = "profile_mode"
        case observationClassification = "observation_classification"
        case observationCount = "observation_count"
        case adaptiveExecutionStatus = "adaptive_execution_status"
        case independentProofStatus = "independent_proof_status"
    }
}

public struct ScanSummary: Decodable {
    public let target: String?
    public let modules: [String]?
    public let status: String?
    public let startedAt: String?
    public let finishedAt: String?
    public let durationMs: Int?
    public let error: String?
    public let sessionId: String?

    enum CodingKeys: String, CodingKey {
        case target, modules, status, error
        case startedAt = "started_at"
        case finishedAt = "finished_at"
        case durationMs = "duration_ms"
        case sessionId = "session_id"
    }
}

public struct ResultsSummary: Decodable {
    public let counts: ResultCounts?
    public let ai: AIStatus?
}

public struct ResultCounts: Decodable {
    public let findings: Int
    public let issues: Int
    public let killchainEdges: Int
    public let logs: Int
    public let phaseResults: [String: Int]

    enum CodingKeys: String, CodingKey {
        case findings, issues, logs
        case killchainEdges = "killchain_edges"
        case phaseResults = "phase_results"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        findings = try container.decodeIfPresent(Int.self, forKey: .findings) ?? 0
        issues = try container.decodeIfPresent(Int.self, forKey: .issues) ?? 0
        killchainEdges = try container.decodeIfPresent(Int.self, forKey: .killchainEdges) ?? 0
        logs = try container.decodeIfPresent(Int.self, forKey: .logs) ?? 0
        phaseResults =
            try container.decodeIfPresent([String: Int].self, forKey: .phaseResults) ?? [:]
    }
}

public struct Killchain: Decodable {
    public let edges: [JSONDict]?
    public let attackPaths: [[String]]?
    public let graphAttackPaths: [[String]]?
    public let degradedPaths: [[String]]?
    public let recommendedPhases: [String]?

    enum CodingKeys: String, CodingKey {
        case edges
        case attackPaths = "attack_paths"
        case graphAttackPaths = "graph_attack_paths"
        case degradedPaths = "degraded_paths"
        case recommendedPhases = "recommended_phases"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        edges = try container.decodeIfPresent([JSONDict].self, forKey: .edges)

        let canonical = try container.decodeIfPresent([[String]].self, forKey: .graphAttackPaths)
        let legacy = try container.decodeIfPresent([[String]].self, forKey: .attackPaths)
        graphAttackPaths = canonical ?? legacy
        attackPaths = legacy ?? canonical

        degradedPaths = try container.decodeIfPresent([[String]].self, forKey: .degradedPaths)
        recommendedPhases = try container.decodeIfPresent([String].self, forKey: .recommendedPhases)
    }
}

public struct EvidenceSummary: Decodable {
    public let id: String
    public let tool: String?
    public let target: String?
    public let exitCode: Int?
    public let summary: String?
    public let metadata: JSONDict?
    public let rawPreview: String?
    public let rawBytes: Int?
    public let findingCount: Int?

    enum CodingKeys: String, CodingKey {
        case id, tool, target, summary, metadata
        case exitCode = "exit_code"
        case rawPreview = "raw_preview"
        case rawBytes = "raw_bytes"
        case findingCount = "finding_count"
    }
}

// MARK: - JSON Types

public enum JSONValue: Decodable {
    case string(String)
    case number(Double)
    case bool(Bool)
    case object([String: JSONValue])
    case array([JSONValue])
    case null

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let b = try? container.decode(Bool.self) {
            self = .bool(b)
        } else if let n = try? container.decode(Double.self) {
            self = .number(n)
        } else if let s = try? container.decode(String.self) {
            self = .string(s)
        } else if let arr = try? container.decode([JSONValue].self) {
            self = .array(arr)
        } else if let obj = try? container.decode([String: JSONValue].self) {
            self = .object(obj)
        } else {
            self = .null
        }
    }
}

public typealias JSONDict = [String: JSONValue]

extension JSONValue {
    public var stringValue: String? {
        switch self {
        case .string(let s): return s
        case .number(let n): return String(n)
        case .bool(let b): return String(b)
        default: return nil
        }
    }
}

// MARK: - Shared DTOs

public struct InstallResult: Decodable, Identifiable {
    public var id: String { tool }
    public let tool: String
    public let status: String
    public let message: String?
}

public struct SSEEvent {
    public let type: String
    public let data: String
}

public struct LogBatch: Decodable {
    public let lines: [String]
}

public struct EngineStatus: Decodable {
    public let status: String
    public let scanRunning: Bool
    public let latestTarget: String?
    public let ai: AIStatus?
    public let tools: ToolStatus?
    public let scanState: ScanStateDTO?
    public let cancelRequested: Bool?

    enum CodingKeys: String, CodingKey {
        case status, ai, tools
        case scanRunning = "scan_running"
        case latestTarget = "latest_target"
        case scanState = "scan_state"
        case cancelRequested = "cancel_requested"
    }
}

public struct ToolStatus: Decodable {
    public let installed: [String]
    public let missing: [String]
    public let countInstalled: Int
    public let countTotal: Int

    enum CodingKeys: String, CodingKey {
        case installed, missing
        case countInstalled = "count_installed"
        case countTotal = "count_total"
    }
}

public struct ScanStateDTO: Decodable {
    public let target: String?
    public let modules: [String]?
    public let status: String?
    public let startedAt: String?
    public let finishedAt: String?
    public let durationMs: Int?
    public let error: String?
    public let sessionId: String?
    public let behavioralOneClick: BehavioralOneClickPhaseSummary?

    enum CodingKeys: String, CodingKey {
        case target, modules, status, error
        case startedAt = "started_at"
        case finishedAt = "finished_at"
        case durationMs = "duration_ms"
        case sessionId = "session_id"
        case behavioralOneClick = "behavioral_one_click"
    }
}

public struct AIStatus: Decodable {
    public let provider: String?
    public let model: String?
    public let connected: Bool
    public let fallbackEnabled: Bool
    public let availableModels: [String]?
    public let circuitBreaker: CircuitBreakerState?

    enum CodingKeys: String, CodingKey {
        case provider, model, connected
        case fallbackEnabled = "fallback_enabled"
        case availableModels = "available_models"
        case circuitBreaker = "circuit_breaker"
    }
}

public struct CircuitBreakerState: Decodable {
    public let failureCount: Int
    public let threshold: Int
    public let isOpen: Bool
    public let openUntil: Double?
    public let timeRemaining: Double

    enum CodingKeys: String, CodingKey {
        case threshold
        case failureCount = "failure_count"
        case isOpen = "is_open"
        case openUntil = "open_until"
        case timeRemaining = "time_remaining"
    }
}

public struct AIStatusResponse: Decodable {
    public let provider: String
    public let model: String
    public let connected: Bool
    public let circuitBreaker: CircuitBreakerState

    enum CodingKeys: String, CodingKey {
        case provider, model, connected
        case circuitBreaker = "circuit_breaker"
    }
}

// MARK: - Errors

public enum APIError: Error, Equatable {
    case badStatus
    case unauthorized
    case tokenNotFound
    case toolFailed(tool: String, exitCode: Int, stderr: String)
    case scanTimeout(duration: TimeInterval)
    case connectionRefused
    case serverError(code: String, message: String)

    var userMessage: String {
        switch self {
        case .badStatus:
            return "API Error: unexpected server response."
        case .unauthorized:
            return "Unauthorized. Please restart Sentinel to refresh credentials."
        case .tokenNotFound:
            return "Authentication token missing. Restart the backend to regenerate."
        case .toolFailed(let tool, let exitCode, _):
            return
                "Tool '\(tool)' failed (exit code \(exitCode)). Check installation and permissions."
        case .scanTimeout(let duration):
            return "Scan exceeded timeout of \(Int(duration))s. Target may be slow or unreachable."
        case .connectionRefused:
            return "Cannot connect to backend. Make sure Sentinel is running."
        case .serverError(_, let message):
            return message
        }
    }
}

extension APIError: LocalizedError {
    public var errorDescription: String? { userMessage }
}
