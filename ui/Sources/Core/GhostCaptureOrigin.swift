import CryptoKit
import Foundation

/// Exact static subresources reviewed by the backend. This value never enters
/// the navigation, replay, or action-origin predicates.
struct GhostNativeResourceManifest {
    // Keep the selected installation bounds aligned with h1_native_resources.py.
    // Discovery candidates and collection batches have separate limits.
    static let maximumResources = 2048
    static let maximumEncodedBytes = 1024 * 1024
    let value: [String: Any]
    let digest: String
    let targetOrigin: String
    let sourceURL: String
    let pageURLs: [String]
    let resources: [[String: String]]

    init(_ value: [String: Any], digest: String, origins: [String]) throws {
        let keys: Set<String> = [
            "schema_version", "target_origin", "h1_review_marker", "source_url",
            "document_sha256", "h1_program_handle", "resources",
        ]
        guard let version = value["schema_version"] as? NSNumber,
              CFGetTypeID(version) != CFBooleanGetTypeID(),
              String(cString: version.objCType) != "d",
              String(cString: version.objCType) != "f", [1, 2, 3].contains(version.intValue),
              Set(value.keys) == (version.intValue == 3 ? keys.union(["page_contexts"]) : keys),
              let target = value["target_origin"] as? String,
              origins == [target],
              let source = value["source_url"] as? String,
              let handle = value["h1_program_handle"] as? String,
              (1...128).contains(handle.count),
              handle.range(of: "^[a-z0-9][a-z0-9_-]*\\z", options: .regularExpression) != nil,
              let marker = value["h1_review_marker"] as? String,
              marker.range(of: "^h1_active_review_sha256:[0-9a-f]{64}\\z", options: .regularExpression) != nil,
              let document = value["document_sha256"] as? String,
              document.range(of: "^[0-9a-f]{64}\\z", options: .regularExpression) != nil,
              let resources = value["resources"] as? [[String: String]],
              (1...Self.maximumResources).contains(resources.count),
              let sourceOrigin = version.intValue == 3
                ? Self.canonicalPageURLOrigin(source) : Self.canonicalURLOrigin(source),
              sourceOrigin == target else { throw Self.invalid() }
        let pageURLs: [String]
        if version.intValue == 3 {
            guard let contexts = value["page_contexts"] as? [[String: String]],
                  (2...8).contains(contexts.count),
                  contexts.first == ["source_url": source, "document_sha256": document] else {
                throw Self.invalid()
            }
            var seenPages = Set<String>()
            for context in contexts {
                guard Set(context.keys) == ["source_url", "document_sha256"],
                      let page = context["source_url"], Self.canonicalPageURLOrigin(page) == target,
                      let hash = context["document_sha256"],
                      hash.range(of: "^[0-9a-f]{64}\\z", options: .regularExpression) != nil,
                      seenPages.insert(page).inserted else { throw Self.invalid() }
            }
            pageURLs = contexts.map { $0["source_url"]! }
        } else { pageURLs = [source] }
        var seen = Set<String>()
        let resourceKeys: Set<String> = version.intValue == 1
            ? ["url", "resource_type", "top_page_url"]
            : ["url", "resource_type", "top_page_url", "permission_basis"]
        for resource in resources {
            guard Set(resource.keys) == resourceKeys,
                  let url = resource["url"],
                  let origin = Self.canonicalURLOrigin(url), origin != target,
                  let type = resource["resource_type"],
                  ["script", "style-sheet", "image", "font"].contains(type),
                  resource["top_page_url"] == source,
                  version.intValue == 1 || ["h1_scope", "observed_page_dependency"]
                    .contains(resource["permission_basis"] ?? ""),
                  resource["permission_basis"] != "observed_page_dependency"
                    || Self.isPublicPageDependency(url),
                  seen.insert(url + "\n" + type + "\n" + source).inserted else {
                throw Self.invalid()
            }
        }
        guard version.intValue != 2 || resources.contains(where: {
            $0["permission_basis"] == "observed_page_dependency"
        }) else { throw Self.invalid() }
        let encoded = try JSONSerialization.data(
            withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes]
        )
        guard encoded.count <= Self.maximumEncodedBytes,
              digest == "h1_native_resource_sha256:" + SHA256.hash(data: encoded)
                .map({ String(format: "%02x", $0) }).joined() else {
            throw Self.invalid()
        }
        self.value = value
        self.digest = digest
        self.targetOrigin = target
        self.sourceURL = source
        self.pageURLs = pageURLs
        self.resources = resources
    }

    static func canonicalURLOrigin(_ raw: String) -> String? {
        guard (1...2048).contains(raw.utf8.count),
              raw.range(of: "^[A-Za-z0-9:/?@!$&'()*+,=._~\\[\\]-]+\\z", options: .regularExpression) != nil,
              !raw.hasSuffix("?"),
              let components = URLComponents(string: raw),
              components.scheme == "https", let host = components.host,
              host == host.lowercased(), !host.hasSuffix("."),
              !host.contains("*"), !host.contains(".."),
              components.user == nil, components.password == nil,
              components.fragment == nil, components.port != 443,
              components.port == nil || (1...65535).contains(components.port!),
              components.path.hasPrefix("/"), !components.path.contains("//"),
              !components.path.split(separator: "/").contains(where: { $0 == "." || $0 == ".." }),
              components.url?.absoluteString == raw else { return nil }
        let port = components.port.map { ":\($0)" } ?? ""
        return "https://\(host)\(port)"
    }

    static func canonicalPageURLOrigin(_ raw: String) -> String? {
        guard (1...2048).contains(raw.utf8.count) else { return nil }
        let parts = raw.split(separator: "#", omittingEmptySubsequences: false)
        guard parts.count <= 2, let base = parts.first else { return nil }
        let queryParts = base.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        guard let origin = canonicalURLOrigin(String(queryParts[0])),
              parts.count == 1 || parts[1].range(
                of: "^[A-Za-z0-9:/?@!$&'()*+,=._~\\[\\]-]+\\z", options: .regularExpression
              ) != nil,
              URLComponents(string: raw)?.url?.absoluteString == raw else { return nil }
        if queryParts.count == 2 {
            let query = queryParts[1]
            guard query.range(
                of: "^[A-Za-z0-9:/?@!$&'()*+,=._~%\\[\\]-]+\\z", options: .regularExpression
            ) != nil else { return nil }
            let bytes = Array(query.utf8)
            func hex(_ byte: UInt8) -> UInt8? {
                if (48...57).contains(byte) { return byte - 48 }
                if (65...70).contains(byte) { return byte - 55 }
                return nil
            }
            var index = 0
            while index < bytes.count {
                if bytes[index] == 37 {
                    guard index + 2 < bytes.count,
                          let high = hex(bytes[index + 1]), let low = hex(bytes[index + 2]) else { return nil }
                    let decoded = high * 16 + low
                    guard decoded >= 32, decoded != 127, decoded != 37 else { return nil }
                    index += 3
                } else { index += 1 }
            }
        }
        return origin
    }

    private static func isPublicPageDependency(_ raw: String) -> Bool {
        guard let url = URLComponents(string: raw), url.port == nil,
              let host = url.host, host.count <= 253 else { return false }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard labels.count >= 2, let suffix = labels.last,
              !["localhost", "local", "localdomain", "internal", "test", "invalid",
                "example", "onion", "home", "lan"].contains(suffix),
              suffix.range(of: "^[a-z]{2,63}\\z", options: .regularExpression) != nil else { return false }
        return labels.allSatisfy {
            $0.range(of: "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\z", options: .regularExpression) != nil
        }
    }

    private static func invalid() -> NSError {
        NSError(domain: "SND", code: 400, userInfo: [
            NSLocalizedDescriptionKey: "Invalid native resource manifest binding"
        ])
    }
}

/// Bounded rendering diagnostics are observations, never resource permission.
/// Error messages, DOM text, input values, and URL queries are not retained.
enum GhostNativeRenderDiagnostic {
    static let maximumResourceEvents = 64
    static let maximumRuntimeErrors = 16
    static let maximumEvents = maximumResourceEvents + maximumRuntimeErrors
    static let observerJavascript = """
    (() => {
        const bridge = window.webkit?.messageHandlers?.sndNativeRenderDiagnostic;
        if (!bridge) return;
        let resourceCount = 0;
        let runtimeCount = 0;
        const post = value => {
            if (value.kind === 'resource' && resourceCount++ >= 64) return;
            if (value.kind === 'runtime' && runtimeCount++ >= 16) return;
            bridge.postMessage({...value, source_url: document.URL});
        };
        const dependency = message => {
            if (/jQuery|\\$ is not defined|variable: \\$/.test(message)) return 'jquery';
            if (/regeneratorRuntime/.test(message)) return 'regenerator_runtime';
            if (/ReactDOM/.test(message)) return 'react_dom';
            if (/React/.test(message)) return 'react';
            if (/Promise/.test(message)) return 'promise';
            return 'unknown';
        };
        const resource = event => {
            const element = event.target;
            let type;
            if (element instanceof HTMLScriptElement) type = 'script';
            else if (element instanceof HTMLImageElement) type = 'image';
            else if (element instanceof HTMLLinkElement && (element.relList.contains('modulepreload') ||
                (element.relList.contains('preload') && element.as === 'script'))) type = 'script';
            else if (element instanceof HTMLLinkElement && element.relList.contains('stylesheet'))
                type = 'style-sheet';
            else if (element instanceof HTMLLinkElement && element.as === 'font') type = 'font';
            else return false;
            const rawURL = element.src || element.href;
            if (typeof rawURL !== 'string' || rawURL.length === 0) return true;
            try {
                const url = new URL(rawURL, document.baseURI);
                if (url.protocol !== 'https:' || url.username || url.password) return true;
                post({kind: 'resource', event: event.type, resource_type: type,
                      url: url.origin + url.pathname});
            } catch (_) {}
            return true;
        };
        document.addEventListener('load', resource, true);
        window.addEventListener('error', event => {
            if (resource(event)) return;
            const message = typeof event.message === 'string' ? event.message.slice(0, 512) : '';
            const name = event.error?.name;
            const categories = {ReferenceError: 'reference_error', TypeError: 'type_error',
                SyntaxError: 'syntax_error', SecurityError: 'security_error'};
            post({kind: 'runtime', category: categories[name] || 'runtime_error',
                  dependency: dependency(message)});
        }, true);
        window.addEventListener('unhandledrejection', event => {
            const message = typeof event.reason?.message === 'string'
                ? event.reason.message.slice(0, 512) : '';
            post({kind: 'runtime', category: 'promise_rejection', dependency: dependency(message)});
        });
        window.addEventListener('securitypolicyviolation', () => {
            post({kind: 'runtime', category: 'content_security_policy', dependency: 'unknown'});
        });
    })();
    """

    static let snapshotJavascript = """
    (() => ({source_url: document.URL, ready_state: document.readyState,
        form_count: Math.min(document.forms.length, 64),
        input_count: Math.min(document.querySelectorAll('input').length, 64),
        globals: {jquery: typeof window.jQuery === 'function',
            regenerator_runtime: typeof window.regeneratorRuntime === 'object',
            react: typeof window.React === 'object', react_dom: typeof window.ReactDOM === 'object'}
    }))();
    """

    static func sanitizedEvent(_ raw: Any, expectedPageURL: String) -> [String: String]? {
        guard let value = raw as? [String: String],
              value["source_url"] == expectedPageURL,
              GhostNativeResourceManifest.canonicalPageURLOrigin(expectedPageURL) != nil else { return nil }
        if value["kind"] == "resource" {
            guard Set(value.keys) == ["source_url", "kind", "event", "url", "resource_type"],
                  ["load", "error"].contains(value["event"] ?? ""),
                  ["script", "style-sheet", "image", "font"].contains(value["resource_type"] ?? ""),
                  let rawURL = value["url"],
                  GhostNativeResourceManifest.canonicalURLOrigin(rawURL) != nil,
                  var url = URLComponents(string: rawURL) else { return nil }
            url.query = nil
            guard let sanitizedURL = url.string else { return nil }
            var result = value
            result["url"] = sanitizedURL
            return result
        }
        guard Set(value.keys) == ["source_url", "kind", "category", "dependency"],
              value["kind"] == "runtime",
              ["reference_error", "type_error", "syntax_error", "security_error", "runtime_error",
               "promise_rejection", "content_security_policy"].contains(value["category"] ?? ""),
              ["jquery", "regenerator_runtime", "react", "react_dom", "promise", "unknown"]
                .contains(value["dependency"] ?? "") else { return nil }
        return value
    }

    static func snapshot(
        _ raw: Any?, expectedPageURL: String, events: [[String: String]], eventLimitReached: Bool
    ) throws -> [String: Any] {
        guard GhostNativeResourceManifest.canonicalPageURLOrigin(expectedPageURL) != nil,
              let value = raw as? [String: Any],
              Set(value.keys) == ["source_url", "ready_state", "form_count", "input_count", "globals"],
              value["source_url"] as? String == expectedPageURL,
              let readyState = value["ready_state"] as? String,
              ["loading", "interactive", "complete"].contains(readyState),
              let forms = value["form_count"] as? Int, (0...64).contains(forms),
              let inputs = value["input_count"] as? Int, (0...64).contains(inputs),
              let globals = value["globals"] as? [String: Bool],
              Set(globals.keys) == ["jquery", "regenerator_runtime", "react", "react_dom"],
              events.count <= maximumEvents else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Native rendering diagnostic changed or exceeded its limit"
            ])
        }
        let retained = events.compactMap { sanitizedEvent($0, expectedPageURL: expectedPageURL) }
        let resourceEvents = retained.filter { $0["kind"] == "resource" }
        let runtimeErrors = retained.filter { $0["kind"] == "runtime" }
        guard resourceEvents.count <= maximumResourceEvents,
              runtimeErrors.count <= maximumRuntimeErrors else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Native rendering diagnostic exceeded its event budget"
            ])
        }
        func payload(_ event: [String: String]) -> [String: String] {
            event.filter { $0.key != "source_url" && $0.key != "kind" }
        }
        return [
            "source_url": expectedPageURL, "ready_state": readyState,
            "form_count": forms, "input_count": inputs, "globals": globals,
            "resource_events": resourceEvents.map(payload),
            "runtime_errors": runtimeErrors.map(payload),
            "event_limit_reached": eventLimitReached,
        ]
    }
}

enum GhostNativeResourceObservation {
    static let javascript = """
    (() => {
        const html = document.documentElement?.outerHTML || '';
        if (new TextEncoder().encode(html).byteLength > 2097152) {
            return {error: 'document_too_large'};
        }
        const resources = [];
        const seen = new Set();
        for (const element of document.querySelectorAll('script[src],link[href],img[src]')) {
            let type;
            if (element.tagName === 'SCRIPT') type = 'script';
            else if (element.tagName === 'IMG') type = 'image';
            else if (element.relList.contains('modulepreload') ||
                (element.relList.contains('preload') && element.as === 'script')) type = 'script';
            else if (element.relList.contains('stylesheet')) type = 'style-sheet';
            else if (element.relList.contains('preload') && element.as === 'font') type = 'font';
            else continue;
            const value = element.getAttribute(element.tagName === 'LINK' ? 'href' : 'src');
            try {
                const resource = new URL(value, document.baseURI);
                if (resource.protocol !== 'https:' || resource.origin === location.origin ||
                    resource.username || resource.password || resource.hash ||
                    resource.href.length > 2048) continue;
                const key = type + '\\n' + resource.href;
                if (seen.has(key)) continue;
                seen.add(key);
                resources.push({url: resource.href, resource_type: type, top_page_url: document.URL});
                if (resources.length === 512) break;
            } catch (_) {}
        }
        const importMapPresent = Array.from(document.querySelectorAll('script[type]'))
            .some(element => element.type.trim().toLowerCase() === 'importmap');
        return {source_url: document.URL, document: html, resources,
                module_import_map_present: importMapPresent};
    })();
    """

    static func snapshot(
        _ raw: Any?, expectedPageURL: String, origins: [String]
    ) throws -> [String: Any] {
        guard let expectedOrigin = GhostNativeResourceManifest.canonicalPageURLOrigin(expectedPageURL),
              origins == [expectedOrigin],
              let value = raw as? [String: Any],
              Set(value.keys) == ["source_url", "document", "resources", "module_import_map_present"],
              value["source_url"] as? String == expectedPageURL,
              let html = value["document"] as? String,
              html.utf8.count <= 2 * 1024 * 1024,
              let importMapPresent = value["module_import_map_present"] as? NSNumber,
              CFGetTypeID(importMapPresent) == CFBooleanGetTypeID(),
              let declared = value["resources"] as? [[String: String]],
              declared.count <= 512 else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Native resource observation changed or exceeded its limit"
            ])
        }
        var resources: [[String: String]] = []
        var seen = Set<String>()
        for item in declared {
            guard Set(item.keys) == ["url", "resource_type", "top_page_url"],
                  let url = item["url"],
                  let origin = GhostNativeResourceManifest.canonicalURLOrigin(url),
                  origin != expectedOrigin,
                  let type = item["resource_type"],
                  ["script", "style-sheet", "image", "font"].contains(type),
                  item["top_page_url"] == expectedPageURL,
                  seen.insert(type + "\n" + url).inserted else { continue }
            resources.append(item)
        }
        let data = Data(html.utf8)
        return [
            "source_url": expectedPageURL,
            "document_sha256": SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined(),
            "document_bytes": data.count,
            "resource_candidates": resources,
            "module_import_map_present": importMapPresent.boolValue,
        ]
    }
}

struct GhostCaptureOrigin: Equatable {
    let scheme: String
    let host: String
    let port: Int

    init?(url: URL) {
        guard let scheme = url.scheme,
              let host = url.host else { return nil }
        let normalizedScheme = scheme.lowercased()
        let defaultPort = normalizedScheme == "https" ? 443 : 80
        self.init(scheme: scheme, host: host, port: url.port ?? defaultPort)
    }

    init?(scheme: String, host: String, port: Int) {
        let normalizedScheme = scheme.lowercased()
        guard ["http", "https"].contains(normalizedScheme) else { return nil }
        var normalizedHost = host.lowercased()
        while normalizedHost.hasSuffix(".") {
            normalizedHost.removeLast()
        }
        guard !normalizedHost.isEmpty else { return nil }
        self.scheme = normalizedScheme
        self.host = normalizedHost
        self.port = port
    }

    static func admitsBridgeFrame(
        pageURL: URL?,
        frameScheme: String,
        frameHost: String,
        framePort: Int
    ) -> Bool {
        guard let pageURL,
              let expected = GhostCaptureOrigin(url: pageURL) else { return false }
        let effectivePort = framePort == 0
            ? (frameScheme.lowercased() == "https" ? 443 : 80)
            : framePort
        guard let frame = GhostCaptureOrigin(
            scheme: frameScheme, host: frameHost, port: effectivePort
        ) else { return false }
        return frame == expected
    }
}

enum GhostResearchHeaderPolicy {
    static func admits(
        username: String, url: URL, authorizedOrigins: [String],
        lockdown: Bool
    ) -> Bool {
        guard lockdown,
              (authorizedOrigins.count == 1 || authorizedOrigins == [
                  "https://stage.app.krisp.ai", "https://stage.api.krisp.ai"
              ]),
              (1...64).contains(username.count),
              username.utf8.allSatisfy({ byte in
                (65...90).contains(byte) || (97...122).contains(byte)
                    || (48...57).contains(byte) || byte == 45 || byte == 95
              }),
              let requested = GhostCaptureOrigin(url: url) else { return false }
        return authorizedOrigins.contains { rawOrigin in
            guard let source = URLComponents(string: rawOrigin),
                  let sourceURL = source.url,
                  source.user == nil, source.password == nil,
                  source.query == nil, source.fragment == nil,
                  source.path.isEmpty || source.path == "/",
                  let allowed = GhostCaptureOrigin(url: sourceURL),
                  !allowed.host.contains("*") else { return false }
            return allowed == requested
        }
    }
}

enum MenderStageOwnUserJWTPolicy {
    static let origin = "https://staging.hosted.mender.io"
    static let ownUserURL = origin + "/api/management/v1/useradm/users/me"
    static let authMode = "mender_stage_own_user_jwt"

    static func hasNoRequestBody(_ body: Any?) -> Bool {
        body == nil || body is NSNull
    }

    static func admitsWindow(
        authorizedOrigins: [String], lockdown: Bool, pageURL: URL?,
        captureInstalled: Bool, challengeResourceProfile: String?
    ) -> Bool {
        guard authorizedOrigins == [origin], lockdown, !captureInstalled,
              challengeResourceProfile == nil,
              let pageURL, pageURL.user == nil, pageURL.password == nil,
              let expectedURL = URL(string: origin) else { return false }
        return GhostCaptureOrigin(url: pageURL)
            == GhostCaptureOrigin(url: expectedURL)
    }

    static func admitsRequest(
        method: String, url: String, headers: [String: String],
        pendingWindowId: String, requiredSessionId: String?,
        windowSessionId: String, pendingWindowRegistered: Bool,
        windowAdmitted: Bool
    ) -> Bool {
        guard method == "GET", url == ownUserURL,
              !pendingWindowId.isEmpty,
              let requiredSessionId, !requiredSessionId.isEmpty,
              requiredSessionId == windowSessionId,
              pendingWindowRegistered, windowAdmitted else { return false }
        return !headers.keys.contains {
            $0.trimmingCharacters(in: .whitespacesAndNewlines)
                .caseInsensitiveCompare("Authorization") == .orderedSame
        }
    }
}

enum KrispStageUserProfileBearerPolicy {
    static let appOrigin = "https://stage.app.krisp.ai"
    static let apiOrigin = "https://stage.api.krisp.ai"
    static let identityURL = apiOrigin + "/v2/user/profile/2"
    static let authMode = "krisp_stage_user_profile_bearer"

    static func admitsWindow(
        authorizedOrigins: [String], lockdown: Bool, pageURL: URL?,
        captureInstalled: Bool, challengeResourceProfile: String?
    ) -> Bool {
        guard authorizedOrigins == [appOrigin, apiOrigin], lockdown,
              !captureInstalled,
              challengeResourceProfile == GhostContentRulePolicy.krispStageRecaptchaProfile,
              let pageURL, pageURL.user == nil, pageURL.password == nil,
              let expectedURL = URL(string: appOrigin) else { return false }
        return GhostCaptureOrigin(url: pageURL)
            == GhostCaptureOrigin(url: expectedURL)
    }

    static func admitsRequest(
        method: String, url: String, headers: [String: String],
        pendingWindowId: String, requiredSessionId: String?,
        windowSessionId: String, pendingWindowRegistered: Bool,
        windowAdmitted: Bool
    ) -> Bool {
        guard method == "GET", url == identityURL,
              !pendingWindowId.isEmpty,
              let requiredSessionId, !requiredSessionId.isEmpty,
              requiredSessionId == windowSessionId,
              pendingWindowRegistered, windowAdmitted else { return false }
        return !headers.keys.contains {
            ["authorization", "cookie"].contains(
                $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            )
        }
    }
}

enum KrispStageSignupWirePolicy {
    static let appOrigin = "https://stage.app.krisp.ai"
    static let apiOrigin = "https://stage.api.krisp.ai"
    static let signupURLs: Set<String> = [
        apiOrigin + "/v2/auth/email/web-sign-up",
        apiOrigin + "/v2/auth/web-sign-up/enterprise/",
    ]

    static func admitsInstallation(
        authorizedOrigins: [String], lockdown: Bool,
        challengeResourceProfile: String?, captureInstalled: Bool
    ) -> Bool {
        authorizedOrigins == [appOrigin, apiOrigin]
            && lockdown
            && challengeResourceProfile == GhostContentRulePolicy.krispStageRecaptchaProfile
            && !captureInstalled
    }

    static func sanitizedEvent(
        method: String, url: String, source: String,
        transportState: String, status: Int
    ) -> [String: Any]? {
        guard method == "POST", signupURLs.contains(url),
              ["fetch", "xhr"].contains(source),
              ["started", "response", "opaque_response", "transport_error", "aborted"]
                .contains(transportState),
              0...599 ~= status,
              (transportState == "response" && status >= 100)
                || (transportState != "response" && status == 0) else {
            return nil
        }
        return [
            "method": "POST", "url": url, "source": source,
            "transport_state": transportState, "status": status,
        ]
    }
}

enum GhostContentRulePolicy {
    static let krispStageRecaptchaProfile = "krisp_stage_recaptcha"
    static let recaptchaV3SignupProfile = "recaptcha_v3_signup"

    static func encodedRules(
        for origins: [String], allowWebSockets: Bool = true,
        challengeResourceProfile: String? = nil,
        challengePageURL: String? = nil,
        nativeResourceManifest: GhostNativeResourceManifest? = nil
    ) throws -> String {
        guard !origins.isEmpty else { throw invalidOrigin() }
        guard nativeResourceManifest == nil
            || origins == [nativeResourceManifest!.targetOrigin] else {
            throw invalidOrigin()
        }
        let v3TopPattern: String?
        if challengeResourceProfile == recaptchaV3SignupProfile {
            v3TopPattern = try recaptchaV3TopPattern(
                for: challengePageURL, origins: origins
            )
        } else {
            guard challengePageURL == nil,
                  challengeResourceProfile == nil || (
                    challengeResourceProfile == krispStageRecaptchaProfile
                    && origins == [
                        "https://stage.app.krisp.ai", "https://stage.api.krisp.ai"
                    ]
                  ) else { throw invalidOrigin() }
            v3TopPattern = nil
        }
        var rules: [[String: Any]] = [
            ["trigger": ["url-filter": ".*"], "action": ["type": "block"]]
        ]
        for origin in origins {
            for filter in try filters(for: origin, allowWebSockets: allowWebSockets) {
                rules.append([
                    "trigger": ["url-filter": filter],
                    "action": ["type": "ignore-previous-rules"],
                ])
            }
        }
        if challengeResourceProfile == krispStageRecaptchaProfile {
            // The reviewed stage signup dynamically inserts Google's enterprise
            // script; that script inserts a versioned gstatic release script.
            // Keep both exceptions to script subresources on the signup page.
            let topURL = ["^https://stage\\.app\\.krisp\\.ai/sign-up([?#].*)?$"]
            for filter in [
                "^https://www\\.google\\.com/recaptcha/enterprise\\.js([?].*)?$",
                "^https://www\\.gstatic\\.com/recaptcha/releases/[a-zA-Z0-9_-]+/recaptcha__[a-zA-Z0-9_-]+\\.js([?].*)?$",
            ] {
                rules.append([
                    "trigger": [
                        "url-filter": filter,
                        "resource-type": ["script"],
                        "load-type": ["third-party"],
                        "if-top-url": topURL,
                    ],
                    "action": ["type": "ignore-previous-rules"],
                ])
            }
            // The no-submit staging probe observed this exact iframe during
            // Enterprise execute. It was blocked by the script-only profile.
            rules.append([
                "trigger": [
                    "url-filter": "^https://www\\.google\\.com/recaptcha/enterprise/anchor([?].*)?$",
                    "resource-type": ["child-document"],
                    "if-top-url": topURL,
                ],
                "action": ["type": "ignore-previous-rules"],
            ])
        }
        if let topPattern = v3TopPattern {
            // These third-party resources make the reviewed signup form work.
            // They are never admitted as main-frame target navigation.
            let resourceRules: [(String, String)] = [
                (
                    "^https://www\\.google\\.com/recaptcha/api\\.js\\?render=[A-Za-z0-9_-]+$",
                    "script"
                ),
                (
                    "^https://www\\.gstatic\\.com/recaptcha/releases/[A-Za-z0-9_-]+/recaptcha__[A-Za-z0-9_-]+\\.js([?].*)?$",
                    "script"
                ),
                (
                    "^https://www\\.gstatic\\.com/recaptcha/releases/[A-Za-z0-9_-]+/styles__[A-Za-z0-9_-]+\\.css([?].*)?$",
                    "style-sheet"
                ),
                (
                    "^https://www\\.google\\.com/recaptcha/api2/anchor([?].*)?$",
                    "child-document"
                ),
                (
                    "^https://www\\.google\\.com/recaptcha/api2/bframe([?].*)?$",
                    "child-document"
                ),
                (
                    "^https://www\\.google\\.com/recaptcha/api2/reload([?].*)?$",
                    "raw"
                ),
                (
                    "^https://www\\.google\\.com/recaptcha/api2/userverify([?].*)?$",
                    "raw"
                ),
            ]
            for (filter, type) in resourceRules {
                rules.append([
                    "trigger": [
                        "url-filter": filter,
                        "resource-type": [type],
                        "if-top-url": [topPattern],
                    ],
                    "action": ["type": "ignore-previous-rules"],
                ])
            }
        }
        if let manifest = nativeResourceManifest {
            for resource in manifest.resources {
                rules.append([
                    "trigger": [
                        "url-filter": "^" + NSRegularExpression.escapedPattern(for: resource["url"]!) + "$",
                        "url-filter-is-case-sensitive": true,
                        "resource-type": [resource["resource_type"]!],
                        "if-top-url": manifest.pageURLs.map {
                            "^" + NSRegularExpression.escapedPattern(for: $0) + "$"
                        },
                        "top-url-filter-is-case-sensitive": true,
                    ],
                    "action": ["type": "ignore-previous-rules"],
                ])
            }
        }
        let data = try JSONSerialization.data(withJSONObject: rules)
        guard let encoded = String(data: data, encoding: .utf8) else {
            throw invalidOrigin()
        }
        return encoded
    }

    private static func recaptchaV3TopPattern(
        for page: String?, origins: [String]
    ) throws -> String {
        guard origins.count == 1,
              let page, (1...2048).contains(page.count),
              !page.contains("%"), !page.contains(";"),
              !page.contains("\\"),
              !page.unicodeScalars.contains(where: {
                  CharacterSet.whitespacesAndNewlines.contains($0)
                      || $0.value < 32
              }),
              let pageComponents = URLComponents(string: page),
              let pageURL = pageComponents.url,
              pageComponents.scheme?.lowercased() == "https",
              pageComponents.user == nil, pageComponents.password == nil,
              pageComponents.query == nil, pageComponents.fragment == nil,
              pageComponents.path.hasPrefix("/"),
              !pageComponents.path.contains("//"),
              !pageComponents.path.split(separator: "/").contains(where: {
                  $0 == "." || $0 == ".."
              }),
              let originComponents = URLComponents(string: origins[0]),
              let originURL = originComponents.url,
              originComponents.scheme?.lowercased() == "https",
              originComponents.user == nil, originComponents.password == nil,
              originComponents.query == nil, originComponents.fragment == nil,
              originComponents.path.isEmpty || originComponents.path == "/",
              let pageOrigin = GhostCaptureOrigin(url: pageURL),
              let allowedOrigin = GhostCaptureOrigin(url: originURL),
              !allowedOrigin.host.contains("*"),
              pageOrigin == allowedOrigin else { throw invalidOrigin() }
        return "^" + NSRegularExpression.escapedPattern(for: page)
            + "([?#].*)?$"
    }

    static func exactOrigin(of targetURL: String) throws -> GhostCaptureOrigin {
        guard let url = URL(string: targetURL),
              url.user == nil, url.password == nil,
              let origin = GhostCaptureOrigin(url: url) else {
            throw invalidOrigin()
        }
        return origin
    }

    static func encodedRules(
        for origin: GhostCaptureOrigin, allowWebSockets: Bool = true
    ) throws -> String {
        let host = origin.host.contains(":") ? "[\(origin.host)]" : origin.host
        return try encodedRules(
            for: ["\(origin.scheme)://\(host):\(origin.port)"],
            allowWebSockets: allowWebSockets
        )
    }

    private static func filters(
        for raw: String, allowWebSockets: Bool
    ) throws -> [String] {
        guard let url = URL(string: raw),
              let components = URLComponents(string: raw),
              let origin = GhostCaptureOrigin(url: url),
              components.user == nil, components.password == nil,
              components.query == nil, components.fragment == nil,
              components.path.isEmpty || components.path == "/",
              (1...65535).contains(origin.port) else {
            throw invalidOrigin()
        }
        let wildcard = origin.host.hasPrefix("*.")
        let host: String
        if wildcard {
            let suffix = String(origin.host.dropFirst(2))
            guard !suffix.isEmpty,
                  suffix.range(of: "^[a-z0-9._-]+$", options: .regularExpression) != nil,
                  !suffix.contains("..") else { throw invalidOrigin() }
            host = "[a-z0-9._-]+\\." + NSRegularExpression.escapedPattern(for: suffix)
        } else {
            guard !origin.host.contains("*") else { throw invalidOrigin() }
            let literal = origin.host.contains(":")
                ? "[\(origin.host)]" : origin.host
            host = NSRegularExpression.escapedPattern(for: literal)
        }
        let defaultPort = origin.scheme == "https" ? 443 : 80
        let ports = origin.port == defaultPort
            ? ["", ":\(defaultPort)"] : [":\(origin.port)"]
        let schemes = origin.scheme == "https"
            ? (allowWebSockets ? ["https", "wss"] : ["https"])
            : (allowWebSockets ? ["http", "ws"] : ["http"])
        return schemes.flatMap { scheme in
            ports.map { "^\(scheme)://\(host)\($0)/" }
        }
    }

    private static func invalidOrigin() -> NSError {
        NSError(
            domain: "SND", code: 400,
            userInfo: [NSLocalizedDescriptionKey: "Invalid authorized HTTP(S) origin"]
        )
    }
}

enum GhostChallengeResourceDiagnostic {
    static func sanitizedRecaptchaProbeResource(
        kind: String, resourceURL: String
    ) -> [String: String]? {
        guard ["iframe", "performance", "script"].contains(kind),
              let resource = URL(string: resourceURL),
              resource.scheme?.lowercased() == "https",
              resource.user == nil, resource.password == nil,
              let host = resource.host?.lowercased(),
              ["www.google.com", "recaptcha.google.com", "www.gstatic.com"]
                .contains(host),
              resource.path.hasPrefix("/recaptcha/"),
              host != "www.gstatic.com"
                || resource.path.hasPrefix("/recaptcha/releases/"),
              resource.path.count <= 200 else { return nil }
        var components = URLComponents(url: resource, resolvingAgainstBaseURL: false)
        components?.query = nil
        components?.fragment = nil
        guard let pathURL = components?.string else { return nil }
        return ["kind": kind, "url": pathURL]
    }

    static func admitsPageProbe(
        pageURL: URL?, profile: String?, authorizedOrigins: [String],
        lockdown: Bool
    ) -> Bool {
        guard profile == GhostContentRulePolicy.krispStageRecaptchaProfile,
              authorizedOrigins == [
                  "https://stage.app.krisp.ai", "https://stage.api.krisp.ai"
              ],
              lockdown,
              let pageURL,
              pageURL.path == "/sign-up",
              let origin = GhostCaptureOrigin(url: pageURL) else { return false }
        return origin.scheme == "https"
            && origin.host == "stage.app.krisp.ai"
            && origin.port == 443
    }

    static func sanitizedScriptEventURL(
        pageURL: URL?, frameScheme: String, frameHost: String,
        framePort: Int, isMainFrame: Bool, profile: String?,
        event: String, resourceURL: String
    ) -> String? {
        guard profile == GhostContentRulePolicy.krispStageRecaptchaProfile,
              isMainFrame,
              event == "error" || event == "load",
              let pageURL,
              pageURL.path == "/sign-up",
              let pageOrigin = GhostCaptureOrigin(url: pageURL),
              pageOrigin.scheme == "https",
              pageOrigin.host == "stage.app.krisp.ai",
              pageOrigin.port == 443,
              GhostCaptureOrigin.admitsBridgeFrame(
                pageURL: pageURL, frameScheme: frameScheme,
                frameHost: frameHost, framePort: framePort
              ),
              let resource = URL(string: resourceURL),
              resource.scheme?.lowercased() == "https",
              resource.user == nil, resource.password == nil,
              let host = resource.host?.lowercased(), !host.isEmpty else {
            return nil
        }
        if event == "load" && ![
            "www.google.com", "www.gstatic.com", "www.recaptcha.net"
        ].contains(host) {
            return nil
        }
        var components = URLComponents(url: resource, resolvingAgainstBaseURL: false)
        components?.user = nil
        components?.password = nil
        components?.query = nil
        components?.fragment = nil
        return components?.string
    }
}
