import AppKit
import CryptoKit
import Foundation
import Network
import WebKit
import XCTest
@testable import SentinelForge

@MainActor
final class CriticalPathTests: XCTestCase {
    func testProvisionedLoginClientBindsAirtableModeAndPreservesLegacyRequest() async throws {
        H1SignupEntryCaptureProtocol.reset()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1SignupEntryCaptureProtocol.self]
        let client = FoundryAPIClient(baseURL: URL(string: "http://localhost:8765")!, session: URLSession(configuration: configuration))
        let review = try await client.reviewH1ProvisionedLogin(
            programHandle: "airtable", personaId: "owned-persona",
            loginURL: "https://staging.airtable.com/login", identityURL: "https://staging.airtable.com/",
            emailPointer: "/resolveLiveappDataPromise/rawUsers/{sessionUserId}/email", authMode: "airtable_hydration_cookie"
        )
        XCTAssertEqual(review.authMode, "airtable_hydration_cookie")
        _ = try await client.startH1ProvisionedLogin(
            review: review, envelopeId: "owned-envelope", loginURL: "https://staging.airtable.com/login",
            identityURL: "https://staging.airtable.com/", emailPointer: "/resolveLiveappDataPromise/rawUsers/{sessionUserId}/email",
            authMode: "airtable_hydration_cookie"
        )
        let count = H1SignupEntryCaptureProtocol.capturedJSON().count
        do {
            _ = try await client.startH1ProvisionedLogin(
                review: review, envelopeId: "owned-envelope", loginURL: "https://staging.airtable.com/login",
                identityURL: "https://staging.airtable.com/", emailPointer: "/email"
            )
            XCTFail("Changed identity mode was dispatched")
        } catch { }
        XCTAssertEqual(H1SignupEntryCaptureProtocol.capturedJSON().count, count)
        let legacy = try await client.reviewH1ProvisionedLogin(
            programHandle: "airtable", personaId: "legacy-persona", loginURL: "https://staging.airtable.com/login",
            identityURL: "https://staging.airtable.com/", emailPointer: "/email"
        )
        XCTAssertNil(legacy.authMode)
        let bodies = H1SignupEntryCaptureProtocol.capturedJSON()
        XCTAssertEqual(bodies[0]["auth_mode"] as? String, "airtable_hydration_cookie")
        XCTAssertEqual(bodies[1]["auth_mode"] as? String, "airtable_hydration_cookie")
        XCTAssertNil(bodies[2]["auth_mode"])
        do {
            _ = try await client.reviewH1ProvisionedLogin(
                programHandle: "airtable", personaId: "changed-mode", loginURL: "https://staging.airtable.com/login",
                identityURL: "https://staging.airtable.com/", emailPointer: "/email", authMode: "airtable_hydration_cookie"
            )
            XCTFail("Changed server identity mode was accepted")
        } catch { }
    }

    func testAuthenticatedResourceClientBindsReviewAndZeroTrafficObservation() async throws {
        H1SignupEntryCaptureProtocol.reset()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1SignupEntryCaptureProtocol.self]
        let client = FoundryAPIClient(baseURL: URL(string: "http://localhost:8765")!, session: URLSession(configuration: configuration))
        let review = try await client.reviewH1AuthenticatedResources(sessionRef: "owned-login-session")
        XCTAssertFalse(review.pageReview.permitsRecipeAuthoring)
        let observation = try await client.observeH1AuthenticatedResources(review: review, envelopeId: "owned-envelope")
        XCTAssertEqual(observation.sourceAuthentication, "verified_native_session")
        XCTAssertEqual(observation.targetRequestsSent, 0)
        XCTAssertEqual(observation.navigationCount, 0)
        XCTAssertEqual(observation.accountCreationAuthority, false)
        XCTAssertTrue(observation.eligibleSignupURLs.isEmpty)
        let bodies = H1SignupEntryCaptureProtocol.capturedJSON()
        XCTAssertEqual(Set(bodies[0].keys), ["session_ref"])
        XCTAssertEqual(bodies[0]["session_ref"] as? String, "owned-login-session")
        XCTAssertEqual(Set(bodies[1].keys), ["session_ref", "review_ref", "envelope_id"])
        XCTAssertEqual(bodies[1]["session_ref"] as? String, review.loginSessionRef)
        XCTAssertEqual(bodies[1]["review_ref"] as? String, review.reviewRef)
    }

    func testAuthenticatedResourceClientRejectsChangedSessionPageAndAuthority() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1SignupEntryCaptureProtocol.self]
        let client = FoundryAPIClient(baseURL: URL(string: "http://localhost:8765")!, session: URLSession(configuration: configuration))
        for changed in ["wrong-session", "cross-origin", "wrong-workflow"] {
            do {
                _ = try await client.reviewH1AuthenticatedResources(sessionRef: changed)
                XCTFail("Changed authenticated page review was accepted")
            } catch { }
        }
        let review = try await client.reviewH1AuthenticatedResources(sessionRef: "owned-login-session")
        for changed in ["changed-review", "changed-page", "authority", "extra-requests", "navigation", "signup", "unauthenticated"] {
            do {
                _ = try await client.observeH1AuthenticatedResources(review: review, envelopeId: changed)
                XCTFail("Changed authenticated observation was accepted")
            } catch { }
        }
    }

    private func authenticatedResourceWindow(
        pending: Bool = false, withManifest: Bool = false
    ) async throws -> (DriverBridgeClient, GhostBrowserWindow, String, String, String) {
        let bridge = DriverBridgeClient.shared
        let persona = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let session = UUID().uuidString
        let page = "https://target.example.test/workspace"
        _ = try await bridge.launchBrowser(args: ["session_id": session])
        let window = try bridge.getBrowser()
        if withManifest {
            let (manifest, digest) = try nativeResourceFixture()
            try await window.restrictToOrigins(
                ["https://target.example.test"], lockdownMode: true,
                nativeResourceManifest: manifest, nativeResourceManifestDigest: digest
            )
        } else {
            try await window.restrictToOrigins(["https://target.example.test"], lockdownMode: true)
        }
        let view = try XCTUnwrap(window.contentView as? WKWebView)
        view.loadHTMLString("<html><body><form><input value='private-owned-value'></form><script src='https://static.example.test/app.js'></script></body></html>", baseURL: URL(string: page))
        for _ in 0..<500 {
            if !view.isLoading, view.url?.absoluteString == page { break }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(view.url?.absoluteString, page)
        XCTAssertFalse(view.isLoading)
        _ = try bridge.retainBrowser(for: persona, pendingVerification: pending)
        return (bridge, window, persona, session, page)
    }

    func testAuthenticatedResourceObservationRetainsExactBoundContentFreeSnapshot() async throws {
        let (bridge, window, persona, session, page) = try await authenticatedResourceWindow(withManifest: true)
        defer { window.close() }
        let digest = try XCTUnwrap(window.nativeResourceManifestBinding["native_resource_manifest_digest"] as? String)
        let result = try await bridge.authenticatedPageResourceSnapshot(
            personaId: persona, expectedSessionId: session,
            expectedManifestDigest: digest, pageURL: page
        )
        XCTAssertEqual(Set(result.keys), ["persona_id", "session_id", "native_resource_manifest_digest", "snapshot"])
        XCTAssertEqual(result["persona_id"] as? String, persona)
        XCTAssertEqual(result["session_id"] as? String, session)
        XCTAssertEqual(result["native_resource_manifest_digest"] as? String, digest)
        let snapshot = try XCTUnwrap(result["snapshot"] as? [String: Any])
        XCTAssertEqual(snapshot["source_url"] as? String, page)
        XCTAssertEqual((snapshot["resource_candidates"] as? [[String: String]])?.first?["url"], "https://static.example.test/app.js")
        XCTAssertNotNil(snapshot["document_sha256"] as? String)
        XCTAssertNil(snapshot["document"])
        let encoded = try JSONSerialization.data(withJSONObject: result)
        XCTAssertFalse(String(decoding: encoded, as: UTF8.self).contains("private-owned-value"))
        XCTAssertFalse(window.isAuthorizedRequestURL("https://static.example.test/app.js"))
    }

    func testRetainedRenderDiagnosticsRequireExactPersonaSessionAndPreserveDefault() async throws {
        let (bridge, retained, persona, session, page) = try await authenticatedResourceWindow()
        defer { retained.close() }
        let result = try await bridge.pageRenderDiagnostics(
            personaId: persona, expectedSessionId: session, pageURL: page
        )
        XCTAssertEqual(result["source_url"] as? String, page)
        XCTAssertEqual(result["input_count"] as? Int, 1)
        XCTAssertFalse(String(decoding: try JSONSerialization.data(withJSONObject: result), as: UTF8.self)
            .contains("private-owned-value"))
        for (changedPersona, changedSession, changedPage) in [
            (persona, "wrong-session", page), (persona, "", page),
            ("unknown-persona", session, page), ("", session, page),
            (persona, session, page + "/different"),
        ] {
            do {
                _ = try await bridge.pageRenderDiagnostics(
                    personaId: changedPersona, expectedSessionId: changedSession, pageURL: changedPage
                )
                XCTFail("Changed retained diagnostic binding was accepted")
            } catch { }
        }
        _ = try await bridge.launchBrowser(args: ["session_id": "default-diagnostic-session"])
        let current = try bridge.getBrowser()
        defer { current.close() }
        try await current.restrictToOrigins(["https://target.example.test"], lockdownMode: true)
        let view = try XCTUnwrap(current.contentView as? WKWebView)
        view.loadHTMLString("<html><body><form><input><input></form></body></html>", baseURL: URL(string: page))
        for _ in 0..<500 {
            if !view.isLoading, view.url?.absoluteString == page { break }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        let defaultResult = try await bridge.pageRenderDiagnostics(
            expectedSessionId: "default-diagnostic-session", pageURL: page
        )
        XCTAssertEqual(defaultResult["input_count"] as? Int, 2)
        let stillRetained = try await bridge.pageRenderDiagnostics(
            personaId: persona, expectedSessionId: session, pageURL: page
        )
        XCTAssertEqual(stillRetained["input_count"] as? Int, 1)
        do {
            _ = try await bridge.pageRenderDiagnostics(expectedSessionId: session, pageURL: page)
            XCTFail("Retained session was substituted for the default window")
        } catch { }
        do {
            _ = try await bridge.pageRenderDiagnostics(
                personaId: persona, expectedSessionId: "default-diagnostic-session", pageURL: page
            )
            XCTFail("Default session was substituted for the retained persona")
        } catch { }
    }

    func testAuthenticatedResourceObservationRejectsPendingOrChangedBinding() async throws {
        let (bridge, window, persona, session, page) = try await authenticatedResourceWindow()
        defer { window.close() }
        for (wrongPersona, wrongSession, wrongDigest, wrongPage) in [
            (String(repeating: "f", count: 32), session, nil as String?, page),
            (persona, "replaced-session", nil, page),
            (persona, session, "h1_native_resource_sha256:" + String(repeating: "0", count: 64), page),
            (persona, session, nil, page + "/other"),
        ] {
            do {
                _ = try await bridge.authenticatedPageResourceSnapshot(
                    personaId: wrongPersona, expectedSessionId: wrongSession,
                    expectedManifestDigest: wrongDigest, pageURL: wrongPage
                )
                XCTFail("Changed authenticated observation binding was accepted")
            } catch { XCTAssertEqual((error as NSError).code, 409) }
        }
        let (pendingBridge, pendingWindow, pending, pendingSession, pendingPage) = try await authenticatedResourceWindow(pending: true)
        defer { pendingWindow.close() }
        do {
            _ = try await pendingBridge.authenticatedPageResourceSnapshot(
                personaId: pending, expectedSessionId: pendingSession,
                expectedManifestDigest: nil, pageURL: pendingPage
            )
            XCTFail("Pending account was accepted as an authenticated observation source")
        } catch { XCTAssertEqual((error as NSError).code, 409) }
    }

    func testAuthenticatedResourceObservationRejectsCaptureAndInflightNativeRequest() async throws {
        let (bridge, window, persona, session, page) = try await authenticatedResourceWindow()
        defer { window.close() }
        try await window.startNetworkCapture(personaId: persona, captureSessionId: "synthetic-capture", targetURL: page)
        do {
            _ = try await bridge.authenticatedPageResourceSnapshot(
                personaId: persona, expectedSessionId: session,
                expectedManifestDigest: nil, pageURL: page
            )
            XCTFail("Active capture was accepted during resource observation")
        } catch { XCTAssertEqual((error as NSError).code, 409) }
        try await window.stopNetworkCapture()
        let started = expectation(description: "Native operation entered its asynchronous body")
        let inFlight = Task { @MainActor in
            started.fulfill()
            return try await window.callAsyncJavaScript(
                "await new Promise(resolve => setTimeout(resolve, 200)); return true;",
                arguments: [:], in: .defaultClient
            )
        }
        await fulfillment(of: [started], timeout: 1)
        do {
            _ = try await bridge.authenticatedPageResourceSnapshot(
                personaId: persona, expectedSessionId: session,
                expectedManifestDigest: nil, pageURL: page
            )
            XCTFail("An in-flight native operation was accepted during observation")
        } catch { XCTAssertEqual((error as NSError).code, 409) }
        _ = try await inFlight.value
        _ = try await bridge.authenticatedPageResourceSnapshot(
            personaId: persona, expectedSessionId: session,
            expectedManifestDigest: nil, pageURL: page
        )
    }

    private func workspaceHandoffManifest(page: String) throws -> ([String: Any], String) {
        var (manifest, _) = try nativeResourceFixture()
        manifest["schema_version"] = 3
        manifest["page_contexts"] = [
            ["source_url": manifest["source_url"] as! String, "document_sha256": manifest["document_sha256"] as! String],
            ["source_url": page, "document_sha256": String(repeating: "c", count: 64)],
        ]
        var resources = manifest["resources"] as! [[String: String]]
        resources[0]["permission_basis"] = "h1_scope"
        manifest["resources"] = resources
        let data = try JSONSerialization.data(withJSONObject: manifest, options: [.sortedKeys, .withoutEscapingSlashes])
        return (manifest, "h1_native_resource_sha256:" + SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined())
    }

    func testAuthenticatedResourceHandoffPreservesSessionAndExactOrigin() async throws {
        let (bridge, window, persona, session, page) = try await authenticatedResourceWindow(withManifest: true)
        defer { window.close() }
        let view = try XCTUnwrap(window.contentView as? WKWebView)
        let store = view.configuration.websiteDataStore
        let oldDigest = try XCTUnwrap(window.nativeResourceManifestBinding["native_resource_manifest_digest"] as? String)
        let cookie = try XCTUnwrap(HTTPCookie(properties: [.domain: "target.example.test", .path: "/", .name: "owned_session", .value: "synthetic-local-only", .secure: "TRUE"]))
        await store.httpCookieStore.setCookie(cookie)
        let (manifest, digest) = try workspaceHandoffManifest(page: page)
        let result = try await bridge.authenticatedResourceHandoff(
            personaId: persona, expectedSessionId: session, expectedManifestDigest: oldDigest,
            pageURL: page, manifest: manifest, manifestDigest: digest
        )
        XCTAssertEqual(Set(result.keys), ["persona_id", "session_id", "previous_native_resource_manifest_digest", "native_resource_manifest_digest", "page_url"])
        XCTAssertEqual(result["previous_native_resource_manifest_digest"] as? String, oldDigest)
        XCTAssertEqual(result["native_resource_manifest_digest"] as? String, digest)
        XCTAssertEqual(window.eventSessionId, session)
        XCTAssertTrue(view === window.contentView as? WKWebView)
        XCTAssertTrue(store === view.configuration.websiteDataStore)
        XCTAssertEqual(view.url?.absoluteString, page)
        let cookies = await store.httpCookieStore.allCookies()
        XCTAssertTrue(cookies.contains { $0.name == cookie.name && $0.value == cookie.value })
        XCTAssertFalse(window.isAuthorizedRequestURL("https://static.example.test/app.js"))
        _ = try await bridge.authenticatedPageResourceSnapshot(personaId: persona, expectedSessionId: session, expectedManifestDigest: digest, pageURL: page)
        do {
            try await window.restrictToOrigins(["https://target.example.test"], lockdownMode: true)
            XCTFail("Implicit policy replacement became available")
        } catch { XCTAssertEqual((error as NSError).code, 409) }
    }

    func testAuthenticatedResourceHandoffRejectsBindingPageAndCaptureDrift() async throws {
        let (bridge, window, persona, session, page) = try await authenticatedResourceWindow()
        defer { window.close() }
        let (manifest, digest) = try workspaceHandoffManifest(page: page)
        for (p, se, old, url) in [
            (String(repeating: "f", count: 32), session, nil as String?, page),
            (persona, "wrong-session", nil, page), (persona, session, "wrong-digest", page),
            (persona, session, nil, page + "/other"),
        ] {
            do {
                _ = try await bridge.authenticatedResourceHandoff(personaId: p, expectedSessionId: se, expectedManifestDigest: old, pageURL: url, manifest: manifest, manifestDigest: digest)
                XCTFail("Changed resource handoff binding was accepted")
            } catch { XCTAssertEqual((error as NSError).code, 409) }
        }
        let (wrongPageManifest, wrongPageDigest) = try workspaceHandoffManifest(page: page + "/other")
        do {
            _ = try await bridge.authenticatedResourceHandoff(personaId: persona, expectedSessionId: session, expectedManifestDigest: nil, pageURL: page, manifest: wrongPageManifest, manifestDigest: wrongPageDigest)
            XCTFail("Manifest omitted the current page")
        } catch { XCTAssertEqual((error as NSError).code, 409) }
        let (wrongOrigin, wrongOriginDigest) = try workspaceHandoffManifest(page: "https://other.example.test/workspace")
        do {
            _ = try await bridge.authenticatedResourceHandoff(personaId: persona, expectedSessionId: session, expectedManifestDigest: nil, pageURL: page, manifest: wrongOrigin, manifestDigest: wrongOriginDigest)
            XCTFail("Cross-origin context was accepted")
        } catch { }
        try await window.startNetworkCapture(personaId: persona, captureSessionId: "owned-capture", targetURL: page)
        do {
            _ = try await bridge.authenticatedResourceHandoff(personaId: persona, expectedSessionId: session, expectedManifestDigest: nil, pageURL: page, manifest: manifest, manifestDigest: digest)
            XCTFail("Active capture permitted a handoff")
        } catch { XCTAssertEqual((error as NSError).code, 409) }
        try await window.stopNetworkCapture()
        XCTAssertNil(window.nativeResourceManifestBinding["native_resource_manifest_digest"])
        let (pendingBridge, pendingWindow, pending, pendingSession, pendingPage) = try await authenticatedResourceWindow(pending: true)
        defer { pendingWindow.close() }
        do {
            _ = try await pendingBridge.authenticatedResourceHandoff(personaId: pending, expectedSessionId: pendingSession, expectedManifestDigest: nil, pageURL: pendingPage, manifest: manifest, manifestDigest: digest)
            XCTFail("Pending verification window permitted a handoff")
        } catch { XCTAssertEqual((error as NSError).code, 409) }
    }

    func testAuthenticatedResourceHandoffCompilesBeforeSwapAndExcludesConcurrentOperations() async throws {
        let (_, window, _, session, page) = try await authenticatedResourceWindow(withManifest: true)
        defer { window.close() }
        let oldDigest = try XCTUnwrap(window.nativeResourceManifestBinding["native_resource_manifest_digest"] as? String)
        let (manifest, digest) = try workspaceHandoffManifest(page: page)
        var validationCount = 0
        do {
            try await window.h1AuthenticatedResourceHandoff(
                expectedPageURL: page, expectedSessionId: session, expectedManifestDigest: oldDigest,
                manifestValue: manifest, manifestDigest: digest,
                validateRetainedBinding: {
                    validationCount += 1
                    if validationCount == 2 {
                        // The transition lock is held after compilation and before installation.
                        throw NSError(domain: "test-stale-registry", code: 409)
                    }
                }
            )
            XCTFail("A changed retained binding was installed")
        } catch { XCTAssertEqual((error as NSError).domain, "test-stale-registry") }
        XCTAssertEqual(validationCount, 2)
        XCTAssertEqual(window.nativeResourceManifestBinding["native_resource_manifest_digest"] as? String, oldDigest)
        var blocked: Task<Void, Never>?
        validationCount = 0
        try await window.h1AuthenticatedResourceHandoff(
            expectedPageURL: page, expectedSessionId: session, expectedManifestDigest: oldDigest,
            manifestValue: manifest, manifestDigest: digest,
            validateRetainedBinding: {
                validationCount += 1
                if validationCount == 1 {
                    blocked = Task { @MainActor in
                        for operation in 0..<4 {
                            do {
                                if operation == 0 { _ = try await window.callAsyncJavaScript("return true;", arguments: [:], in: .defaultClient) }
                                if operation == 1 { try await window.startNetworkCapture(captureSessionId: "blocked", targetURL: page, expectedNativeResourceManifestDigest: oldDigest, expectedSessionId: session) }
                                if operation == 2 { try await window.startRecording() }
                                if operation == 3 { try await window.navigate(url: page) }
                                XCTFail("Operation overlapped resource-rule compilation")
                            } catch { XCTAssertEqual((error as NSError).code, 409) }
                        }
                    }
                }
            }
        )
        await blocked?.value
        XCTAssertEqual(window.nativeResourceManifestBinding["native_resource_manifest_digest"] as? String, digest)
    }

    func testAuthenticatedResourceHandoffClientBindsExactReviewReceiptAndReconciliation() async throws {
        H1SignupEntryCaptureProtocol.reset()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1SignupEntryCaptureProtocol.self]
        let client = FoundryAPIClient(baseURL: URL(string: "http://localhost:8765")!, session: URLSession(configuration: configuration))
        let resourceReview = try await client.reviewH1PageResources(
            programHandle: "owned_program", observationRef: "owned-authenticated-observation",
            resources: [FoundryH1ResourceCandidate(url: "https://static.example.test/app.js", resourceType: "script", topPageURL: "https://research.example.test/signup", scopeEligible: true)]
        )
        let review = try await client.reviewH1AuthenticatedResourceHandoff(sessionRef: "owned-session", resourceReview: resourceReview)
        let applied = try await client.applyH1AuthenticatedResourceHandoff(review: review, resourceReview: resourceReview, envelopeId: "owned-envelope")
        XCTAssertEqual(applied.state, "applied")
        XCTAssertEqual(applied.resourcePolicyChanges, 1)
        let reconciled = try await client.reconcileH1AuthenticatedResourceHandoff(review: review, resourceReview: resourceReview, envelopeId: "owned-envelope")
        XCTAssertEqual(reconciled.state, "reconciled")
        let request = H1SignupEntryCaptureProtocol.capturedJSON()[2]
        XCTAssertEqual(Set(request.keys), ["session_ref", "source_observation_ref", "resources", "additional_context_observation_refs", "review_ref", "envelope_id"])
        for changed in ["wrong-session", "wrong-page", "wrong-digest"] {
            do {
                _ = try await client.reviewH1AuthenticatedResourceHandoff(sessionRef: changed, resourceReview: resourceReview)
                XCTFail("Changed handoff review accepted")
            } catch { }
        }
        for changed in ["session", "page", "old-digest", "new-digest", "requests", "navigation", "changes", "preserved", "receipt"] {
            do {
                _ = try await client.applyH1AuthenticatedResourceHandoff(review: review, resourceReview: resourceReview, envelopeId: changed)
                XCTFail("Changed handoff receipt accepted")
            } catch { }
        }
    }

    func testH1EmailConfirmationClientBindsReviewAndSeparateAttempt() async throws {
        H1SignupEntryCaptureProtocol.reset()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1SignupEntryCaptureProtocol.self]
        let client = FoundryAPIClient(
            baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
            session: URLSession(configuration: configuration)
        )
        let link = "https://staging.airtable.com/auth/verifyEmail/usrOwned/synthetic-confirmation-token"
        let review = try await client.reviewH1SignupEmailConfirmation(jobId: "owned-job", confirmationURL: link)
        XCTAssertEqual(review.personaId, "owned-persona")
        XCTAssertEqual(review.confirmationEndpoint, "https://staging.airtable.com/auth/verifyEmail")
        let renderedReview = String(decoding: try JSONEncoder().encode(review), as: UTF8.self)
        XCTAssertFalse(renderedReview.contains(link))
        XCTAssertFalse(renderedReview.contains("synthetic-confirmation-token"))
        for jobID in ["owned-job", "already-confirmed"] {
            let result = try await client.confirmH1SignupEmail(
                jobId: jobID, confirmationURL: link,
                profileRef: review.profileRef, envelopeId: String(repeating: "e", count: 32)
            )
            XCTAssertEqual(result.jobId, jobID)
            XCTAssertEqual(result.outcome, jobID == "owned-job" ? "submitted" : "already_confirmed")
            XCTAssertFalse(result.accountVerified)
        }
        let bodies = H1SignupEntryCaptureProtocol.capturedJSON()
        XCTAssertEqual(bodies.count, 3)
        XCTAssertEqual(Set(bodies[0].keys), ["confirmation_url"])
        XCTAssertEqual(bodies[0]["confirmation_url"] as? String, link)
        for body in bodies.dropFirst() {
            XCTAssertEqual(Set(body.keys), ["confirmation_url", "profile_ref", "envelope_id"])
            XCTAssertEqual(body["confirmation_url"] as? String, link)
            XCTAssertEqual(body["profile_ref"] as? String, review.profileRef)
            XCTAssertEqual(body["envelope_id"] as? String, String(repeating: "e", count: 32))
        }
    }

    func testH1EmailConfirmationClientRejectsChangedReviewAndIdentityPromotion() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1SignupEntryCaptureProtocol.self]
        let client = FoundryAPIClient(
            baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
            session: URLSession(configuration: configuration)
        )
        for jobID in ["wrong-target", "wrong-origin", "wrong-endpoint"] {
            do {
                _ = try await client.reviewH1SignupEmailConfirmation(jobId: jobID, confirmationURL: "synthetic-private-link")
                XCTFail("Changed confirmation review was accepted")
            } catch { }
        }
        for jobID in ["promoted", "wrong-job", "wrong-outcome", "wrong-receipt"] {
            do {
                _ = try await client.confirmH1SignupEmail(
                    jobId: jobID, confirmationURL: "synthetic-private-link",
                    profileRef: "owned-profile", envelopeId: "owned-envelope"
                )
                XCTFail("Changed confirmation result was accepted")
            } catch { }
        }
    }

    func testH1EmailConfirmationClientRedactsSecretValidationErrors() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1SignupEntryCaptureProtocol.self]
        let client = FoundryAPIClient(
            baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
            session: URLSession(configuration: configuration)
        )
        let link = "synthetic-private-confirmation-link"
        do {
            _ = try await client.reviewH1SignupEmailConfirmation(jobId: "refused", confirmationURL: link)
            XCTFail("Refused confirmation review succeeded")
        } catch FoundryAPIError.httpError(let code, let message) {
            XCTAssertEqual(code, 422)
            XCTAssertEqual(message, "Email confirmation review was refused.")
            XCTAssertFalse(message.contains(link))
        }
        do {
            _ = try await client.confirmH1SignupEmail(
                jobId: "refused", confirmationURL: link,
                profileRef: "owned-profile", envelopeId: "owned-envelope"
            )
            XCTFail("Refused confirmation succeeded")
        } catch FoundryAPIError.httpError(let code, let message) {
            XCTAssertEqual(code, 422)
            XCTAssertEqual(message, "Email confirmation was refused.")
            XCTAssertFalse(message.contains(link))
        }
    }

    func testSignupJobOffersAirtableVerificationDefaultsOnlyForKnownService() throws {
        func decode(service: String) throws -> FoundrySignupJob {
            try JSONDecoder().decode(FoundrySignupJob.self, from: JSONSerialization.data(
                withJSONObject: [
                    "job_id": "owned-job", "recipe_id": "owned-recipe", "persona_id": "owned-persona",
                    "service_handle": service, "state": "unverified",
                ]
            ))
        }
        let job = try decode(service: "airtable-staging-signup")
        let defaults = try XCTUnwrap(job.airtableVerificationDefaults)
        XCTAssertEqual(defaults.url, "https://staging.airtable.com/")
        XCTAssertEqual(defaults.emailPointer, "/resolveLiveappDataPromise/rawUsers/{sessionUserId}/email")
        XCTAssertEqual(defaults.authMode, "airtable_hydration_cookie")
        for service in ["", "airtable_staging_signup", "airtable-staging-signup-other",
                        "mender_staging_signup", "krisp_staging_signup"] {
            XCTAssertNil(try decode(service: service).airtableVerificationDefaults)
        }
        let encoded = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(job)) as? [String: Any])
        XCTAssertEqual(Set(encoded.keys), ["job_id", "recipe_id", "persona_id", "service_handle", "state"])
    }

    func testNativeNavigationIgnoresCancelledEarlierLoad() async throws {
        let server = try NativeNavigationLoopbackServer()
        let origin = try await server.start()
        let window = GhostBrowserWindow(contentRect: .zero, styleMask: [.titled], backing: .buffered, defer: true)
        let webView = try XCTUnwrap(window.contentView as? WKWebView)
        defer { webView.stopLoading(); window.close(); server.stop() }
        try await window.restrictToOrigins([origin])
        // This unawaited load models a click/form navigation already in flight.
        webView.load(URLRequest(url: URL(string: origin + "/slow")!))
        try await server.waitForRequest("/slow")
        let completed = expectation(description: "Replacement navigation completes")
        Task { @MainActor in
            do { try await window.navigate(url: origin + "/ready") }
            catch { XCTFail("An earlier cancellation failed the replacement: \(error)") }
            completed.fulfill()
        }
        await fulfillment(of: [completed], timeout: 10)
        let current = try await window.currentUrl()
        XCTAssertEqual(current, origin + "/ready")
        XCTAssertTrue(server.requestedPaths.contains("/ready"))
        XCTAssertFalse(window.isVisible)
    }

    func testNativeNavigationPropagatesMatchingLoadFailure() async throws {
        let server = try NativeNavigationLoopbackServer()
        let origin = try await server.start()
        let window = GhostBrowserWindow(contentRect: .zero, styleMask: [.titled], backing: .buffered, defer: true)
        let webView = try XCTUnwrap(window.contentView as? WKWebView)
        defer { webView.stopLoading(); window.close(); server.stop() }
        try await window.restrictToOrigins([origin])
        let completed = expectation(description: "Current navigation failure is propagated")
        Task { @MainActor in
            do {
                try await window.navigate(url: origin + "/drop")
                XCTFail("A connection closed before its response unexpectedly completed")
            } catch {
                XCTAssertEqual((error as NSError).domain, NSURLErrorDomain)
            }
            do { try await window.navigate(url: origin + "/ready") }
            catch { XCTFail("Failed navigation retained its pending state: \(error)") }
            completed.fulfill()
        }
        await fulfillment(of: [completed], timeout: 10)
        XCTAssertTrue(server.requestedPaths.contains("/drop"))
        let current = try await window.currentUrl()
        XCTAssertEqual(current, origin + "/ready")
    }

    func testNativeNavigationRejectsConcurrentAwaitWithoutReplacingFirst() async throws {
        let server = try NativeNavigationLoopbackServer()
        let origin = try await server.start()
        let window = GhostBrowserWindow(contentRect: .zero, styleMask: [.titled], backing: .buffered, defer: true)
        let webView = try XCTUnwrap(window.contentView as? WKWebView)
        defer { webView.stopLoading(); window.close(); server.stop() }
        try await window.restrictToOrigins([origin])
        let completed = expectation(description: "Original awaited navigation completes")
        Task { @MainActor in
            do { try await window.navigate(url: origin + "/slow") }
            catch { XCTFail("A concurrent request displaced the first waiter: \(error)") }
            completed.fulfill()
        }
        try await server.waitForRequest("/slow")
        do {
            try await window.navigate(url: origin + "/ready")
            XCTFail("Concurrent awaited navigation was accepted")
        } catch {
            XCTAssertEqual((error as NSError).domain, "SND")
            XCTAssertEqual((error as NSError).code, 409)
        }
        XCTAssertFalse(server.requestedPaths.contains("/ready"))
        server.completeSlowRequests()
        await fulfillment(of: [completed], timeout: 10)
        let current = try await window.currentUrl()
        XCTAssertEqual(current, origin + "/slow")
    }

    func testNativeNavigationPolicyRefusalClearsPendingIdentity() async throws {
        let server = try NativeNavigationLoopbackServer()
        let origin = try await server.start()
        let window = GhostBrowserWindow(contentRect: .zero, styleMask: [.titled], backing: .buffered, defer: true)
        let webView = try XCTUnwrap(window.contentView as? WKWebView)
        defer { webView.stopLoading(); window.close(); server.stop() }
        try await window.restrictToOrigins([origin])
        let completed = expectation(description: "Policy refusal clears the paired waiter")
        Task { @MainActor in
            do {
                try await window.navigate(url: origin + "/redirect-outside")
                XCTFail("Cross-origin redirect was accepted")
            } catch {
                XCTAssertEqual((error as NSError).domain, "SND")
                XCTAssertEqual((error as NSError).code, 403)
            }
            do { try await window.navigate(url: origin + "/ready") }
            catch { XCTFail("Policy refusal retained its pending state: \(error)") }
            completed.fulfill()
        }
        await fulfillment(of: [completed], timeout: 10)
        XCTAssertFalse(server.requestedPaths.contains("/forbidden"))
        let current = try await window.currentUrl()
        XCTAssertEqual(current, origin + "/ready")
    }

    func testH1NativeRenderDiagnosticsRedactAndBoundEvents() throws {
        let page = "https://target.example.test/signup"
        let event = ["source_url": page, "kind": "resource", "event": "error",
                     "url": "https://static.example.com/app.js?token=private", "resource_type": "script"]
        let sanitized = try XCTUnwrap(GhostNativeRenderDiagnostic.sanitizedEvent(event, expectedPageURL: page))
        XCTAssertEqual(sanitized["url"], "https://static.example.com/app.js")
        let runtime = ["source_url": page, "kind": "runtime", "category": "reference_error", "dependency": "jquery"]
        let raw: [String: Any] = [
            "source_url": page, "ready_state": "complete", "form_count": 0, "input_count": 0,
            "globals": ["jquery": false, "regenerator_runtime": false, "react": false, "react_dom": false],
        ]
        let result = try GhostNativeRenderDiagnostic.snapshot(
            raw, expectedPageURL: page, events: [event, runtime], eventLimitReached: false
        )
        XCTAssertEqual(Set(result.keys), ["source_url", "ready_state", "form_count", "input_count",
                                          "globals", "resource_events", "runtime_errors", "event_limit_reached"])
        XCTAssertEqual((result["resource_events"] as? [[String: String]])?.first?["url"], sanitized["url"])
        XCTAssertEqual(result["runtime_errors"] as? [[String: String]], [["category": "reference_error", "dependency": "jquery"]])
        var leaking = runtime
        leaking["message"] = "private user value"
        XCTAssertNil(GhostNativeRenderDiagnostic.sanitizedEvent(leaking, expectedPageURL: page))
        leaking = runtime
        leaking["dependency"] = "private user value"
        XCTAssertNil(GhostNativeRenderDiagnostic.sanitizedEvent(leaking, expectedPageURL: page))
        XCTAssertNil(GhostNativeRenderDiagnostic.sanitizedEvent(event, expectedPageURL: "https://target.example.test/other"))
        for invalidURL in ["https://user:pass@static.example.com/a.js", "data:text/javascript,secret", "https://static.example.com/a.js#secret"] {
            var invalid = event
            invalid["url"] = invalidURL
            XCTAssertNil(GhostNativeRenderDiagnostic.sanitizedEvent(invalid, expectedPageURL: page))
        }
        XCTAssertThrowsError(try GhostNativeRenderDiagnostic.snapshot(
            raw, expectedPageURL: page, events: Array(repeating: event, count: 65), eventLimitReached: true
        ))
        let saturated = try GhostNativeRenderDiagnostic.snapshot(
            raw, expectedPageURL: page,
            events: Array(repeating: event, count: 64) + Array(repeating: runtime, count: 16), eventLimitReached: true
        )
        XCTAssertEqual((saturated["runtime_errors"] as? [[String: String]])?.count, 16)
        XCTAssertEqual((saturated["resource_events"] as? [[String: String]])?.count, 64)
        XCTAssertThrowsError(try GhostNativeRenderDiagnostic.snapshot(
            raw, expectedPageURL: page, events: Array(repeating: runtime, count: 17), eventLimitReached: true
        ))
        XCTAssertThrowsError(try GhostNativeRenderDiagnostic.snapshot(
            raw, expectedPageURL: "https://target.example.test/other", events: [], eventLimitReached: false
        ))
    }

    func testH1NativeRenderDiagnosticsRefuseUnlockedOrDifferentPage() async throws {
        let window = GhostBrowserWindow(contentRect: .zero, styleMask: [.titled], backing: .buffered, defer: true)
        defer { window.close() }
        let page = "https://target.example.test/signup"
        do {
            _ = try await window.h1PageRenderDiagnostics(expectedPageURL: page)
            XCTFail("Diagnostic accepted an unlocked window")
        } catch { }
        try await window.restrictToOrigins(["https://target.example.test"], lockdownMode: true)
        do {
            _ = try await window.h1PageRenderDiagnostics(expectedPageURL: page)
            XCTFail("Diagnostic accepted a different page")
        } catch { }
    }

    func testH1NativeResourceSnapshotIsBoundedAndContentFree() throws {
        let page = "https://target.example.test/signup"
        let resource = ["url": "https://static.example.test/native-app.js", "resource_type": "script", "top_page_url": page]
        var invalidType = resource
        invalidType["resource_type"] = "child-document"
        var invalidURL = resource
        invalidURL["url"] = "https://static.example.test/%61pp.js"
        let raw: [String: Any] = [
            "source_url": page, "document": "<html><body>owned</body></html>",
            "resources": [resource, invalidType, invalidURL, resource],
            "module_import_map_present": false,
        ]
        let result = try GhostNativeResourceObservation.snapshot(
            raw, expectedPageURL: page, origins: ["https://target.example.test"]
        )
        XCTAssertEqual(Set(result.keys), ["source_url", "document_sha256", "document_bytes", "resource_candidates", "module_import_map_present"])
        XCTAssertEqual(result["document_sha256"] as? String, "7ab7be97a6840c15ff37ef068dbed242b86903b3885bea03d6eb37fbeaf0ec68")
        XCTAssertEqual(result["document_bytes"] as? Int, 31)
        XCTAssertEqual(result["resource_candidates"] as? [[String: String]], [resource])
        XCTAssertEqual(result["module_import_map_present"] as? Bool, false)
        var mapped = raw
        mapped["module_import_map_present"] = true
        XCTAssertEqual(try GhostNativeResourceObservation.snapshot(
            mapped, expectedPageURL: page, origins: ["https://target.example.test"]
        )["module_import_map_present"] as? Bool, true)
    }

    func testH1NativeResourceSnapshotRefusesPageDriftAndOversize() async throws {
        let page = "https://target.example.test/signup"
        let raw: [String: Any] = ["source_url": page, "document": "<html></html>", "resources": [], "module_import_map_present": false]
        for (key, value) in [
            ("source_url", "https://target.example.test/other" as Any),
            ("document", String(repeating: "a", count: 2 * 1024 * 1024 + 1) as Any),
            ("resources", Array(repeating: ["url": "https://static.example.test/a.js", "resource_type": "script", "top_page_url": page], count: 513) as Any),
            ("module_import_map_present", 0 as Any),
        ] {
            var invalid = raw
            invalid[key] = value
            XCTAssertThrowsError(try GhostNativeResourceObservation.snapshot(
                invalid, expectedPageURL: page, origins: ["https://target.example.test"]
            ))
        }
        XCTAssertThrowsError(try GhostNativeResourceObservation.snapshot(
            raw, expectedPageURL: page, origins: ["https://other.example.test"]
        ))
        var unknownImportMap = raw
        unknownImportMap.removeValue(forKey: "module_import_map_present")
        XCTAssertThrowsError(try GhostNativeResourceObservation.snapshot(
            unknownImportMap, expectedPageURL: page, origins: ["https://target.example.test"]
        ))
        let window = GhostBrowserWindow(contentRect: .zero, styleMask: [.titled], backing: .buffered, defer: true)
        defer { window.close() }
        do {
            _ = try await window.h1PageResourceSnapshot(expectedPageURL: page)
            XCTFail("Snapshot accepted an unlocked/unloaded window")
        } catch { }
        try await window.restrictToOrigins(["https://target.example.test"], lockdownMode: true)
        do {
            _ = try await window.h1PageResourceSnapshot(expectedPageURL: page)
            XCTFail("Snapshot accepted a different current page")
        } catch { }
    }

    func testNativeCloseRefusesReplacedSessionAndClosesMatchingWindow() async throws {
        let bridge = DriverBridgeClient.shared
        _ = try await bridge.launchBrowser(args: ["session_id": "current-close-session"])
        let window = try bridge.getBrowser()
        defer { window.close() }
        do {
            _ = try await bridge.closeBrowser(expectedSessionId: "earlier-close-session")
            XCTFail("An earlier session closed the replacement window")
        } catch { }
        XCTAssertTrue(try bridge.getBrowser() === window)
        _ = try await bridge.closeBrowser(expectedSessionId: "current-close-session")
        XCTAssertThrowsError(try bridge.getBrowser())
        _ = try await bridge.closeBrowser(expectedSessionId: "current-close-session")
        do {
            _ = try await bridge.closeBrowser(expectedSessionId: "")
            XCTFail("An empty supplied session became a legacy close")
        } catch { }
    }

    private func nativeResourceFixture() throws -> ([String: Any], String) {
        let manifest: [String: Any] = [
            "schema_version": 1, "target_origin": "https://target.example.test",
            "h1_program_handle": "example",
            "h1_review_marker": "h1_active_review_sha256:" + String(repeating: "a", count: 64),
            "source_url": "https://target.example.test/signup",
            "document_sha256": String(repeating: "b", count: 64),
            "resources": [[
                "url": "https://static.example.test/app.js?v=1&lang=en",
                "resource_type": "script",
                "top_page_url": "https://target.example.test/signup",
            ]],
        ]
        let data = try JSONSerialization.data(
            withJSONObject: manifest, options: [.sortedKeys, .withoutEscapingSlashes]
        )
        let digest = "h1_native_resource_sha256:" + SHA256.hash(data: data)
            .map { String(format: "%02x", $0) }.joined()
        return (manifest, digest)
    }

    func testLargeNativeResourceManifestEnforcesCountBytesAndLastResourceBinding() throws {
        var (value, _) = try nativeResourceFixture()
        let source = "https://target.example.test/signup"
        var resources = (0..<2048).map { index in
            ["url": "https://static.example.test/chunk-\(index).js",
             "resource_type": "script", "top_page_url": source]
        }
        value["resources"] = resources
        func data(_ object: [String: Any]) throws -> Data {
            try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
        }
        func decode(_ object: [String: Any], digest: String? = nil) throws -> GhostNativeResourceManifest {
            let hash = try digest ?? "h1_native_resource_sha256:" + SHA256.hash(data: data(object))
                .map { String(format: "%02x", $0) }.joined()
            return try GhostNativeResourceManifest(object, digest: hash, origins: ["https://target.example.test"])
        }
        XCTAssertEqual(try decode(value).resources.count, 2048)
        var excessive = value
        excessive["resources"] = resources + [["url": "https://static.example.test/extra.js",
            "resource_type": "script", "top_page_url": source]]
        XCTAssertThrowsError(try decode(excessive))
        var remaining = 1024 * 1024 - (try data(value)).count
        for index in resources.indices {
            let padding = min(remaining, 1024)
            resources[index]["url"]! += String(repeating: "a", count: padding)
            remaining -= padding
        }
        value["resources"] = resources
        XCTAssertEqual(remaining, 0)
        XCTAssertEqual(try data(value).count, 1024 * 1024)
        let accepted = try decode(value)
        XCTAssertEqual(accepted.resources.count, 2048)
        let socket = DriverBridgeClient.makeWebSocketTask(
            with: URLRequest(url: URL(string: "ws://127.0.0.1:9/v1/driver/bridge")!),
            session: .shared
        )
        XCTAssertEqual(socket.maximumMessageSize, 2 * 1024 * 1024)
        let command: [String: Any] = [
            "request_id": UUID().uuidString, "command": "h1_authenticated_resource_handoff",
            "args": ["persona": String(repeating: "a", count: 32),
                     "expected_session_id": String(repeating: "b", count: 512),
                     "expected_native_resource_manifest_digest": NSNull(), "page_url": source,
                     "native_resource_manifest": value, "native_resource_manifest_digest": accepted.digest],
        ]
        let framedBytes = try JSONSerialization.data(
            withJSONObject: command, options: [.prettyPrinted, .withoutEscapingSlashes]
        ).count
        XCTAssertGreaterThan(framedBytes, 1024 * 1024)
        XCTAssertLessThan(framedBytes, socket.maximumMessageSize)
        var changed = value
        var changedResources = resources
        changedResources[2047]["url"] = changedResources[2047]["url"]!.replacingOccurrences(of: ".js", with: ".ts")
        changed["resources"] = changedResources
        XCTAssertThrowsError(try decode(changed, digest: accepted.digest))
        resources[0]["url"]! += "a"
        value["resources"] = resources
        XCTAssertEqual(try data(value).count, 1024 * 1024 + 1)
        XCTAssertThrowsError(try decode(value))
    }

    func testLargeNativeResourcePolicyCompilesWithoutExpandingRequestOrNavigationOrigins() async throws {
        var (value, _) = try nativeResourceFixture()
        let origin = "https://target.example.test"
        let page = origin + "/signup"
        value["resources"] = (0..<2048).map { index in
            ["url": "https://static.example.test/chunk-\(index).js",
             "resource_type": "script", "top_page_url": page]
        }
        let data = try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes])
        let digest = "h1_native_resource_sha256:" + SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let manifest = try GhostNativeResourceManifest(value, digest: digest, origins: [origin])
        let rules = try GhostContentRulePolicy.encodedRules(for: [origin], nativeResourceManifest: manifest)
        let parsed = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(rules.utf8)) as? [[String: Any]])
        let resourceRules = parsed.suffix(2048)
        for (index, rule) in resourceRules.enumerated() {
            let trigger = try XCTUnwrap(rule["trigger"] as? [String: Any])
            XCTAssertEqual(trigger["resource-type"] as? [String], ["script"])
            let pattern = try NSRegularExpression(pattern: XCTUnwrap(trigger["url-filter"] as? String))
            let expected = "https://static.example.test/chunk-\(index).js"
            XCTAssertNotNil(pattern.firstMatch(in: expected, range: NSRange(expected.startIndex..., in: expected)))
            for unselected in [expected + "?unreviewed=1", "https://static.example.test/unlisted.js"] {
                XCTAssertNil(pattern.firstMatch(in: unselected, range: NSRange(unselected.startIndex..., in: unselected)))
            }
            XCTAssertEqual(trigger["if-top-url"] as? [String], ["^" + NSRegularExpression.escapedPattern(for: page) + "$"])
        }
        let window = GhostBrowserWindow(contentRect: .zero, styleMask: [.titled], backing: .buffered, defer: true)
        defer { window.close() }
        window.eventSessionId = "large-resource-session"
        // This exercises actual WKContentRuleList compilation and installation.
        try await window.restrictToOrigins([origin], lockdownMode: true,
            nativeResourceManifest: value, nativeResourceManifestDigest: digest)
        XCTAssertEqual(window.nativeResourceManifestBinding["native_resource_manifest_digest"] as? String, digest)
        for url in ["https://static.example.test/chunk-2047.js", "https://static.example.test/unlisted.js"] {
            XCTAssertFalse(window.isAuthorizedRequestURL(url))
            do {
                try await window.navigate(url: url)
                XCTFail("Resource installation expanded active navigation")
            } catch { XCTAssertEqual((error as NSError).code, 403) }
        }
        XCTAssertTrue(window.isAuthorizedRequestURL(page))
        XCTAssertFalse(window.isVisible)
    }

    func testNativeResourceDependencyManifestRequiresExplicitPublicBasis() throws {
        var (value, _) = try nativeResourceFixture()
        value["schema_version"] = 2
        let resource = ["url": "https://static.example.com/app.js?v=1&lang=en",
                        "resource_type": "script", "top_page_url": "https://target.example.test/signup",
                        "permission_basis": "observed_page_dependency"]
        value["resources"] = [resource]
        func manifest(_ object: [String: Any]) throws -> GhostNativeResourceManifest {
            let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
            let digest = "h1_native_resource_sha256:" + SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
            return try GhostNativeResourceManifest(object, digest: digest, origins: ["https://target.example.test"])
        }
        let accepted = try manifest(value)
        XCTAssertEqual(accepted.resources.first?["permission_basis"], "observed_page_dependency")
        let rules = try GhostContentRulePolicy.encodedRules(for: [accepted.targetOrigin], nativeResourceManifest: accepted)
        let parsed = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(rules.utf8)) as? [[String: Any]])
        let trigger = try XCTUnwrap(parsed.last?["trigger"] as? [String: Any])
        XCTAssertEqual(trigger["resource-type"] as? [String], ["script"])
        for invalidURL in ["https://127.0.0.1/a.js", "https://[::1]/a.js", "https://static.local/a.js",
                           "https://static.example.test/a.js", "https://static.example.com:8443/a.js",
                           "https://static.-example.com/a.js", "https://static.example.123/a.js"] {
            var invalid = value
            var changed = resource
            changed["url"] = invalidURL
            invalid["resources"] = [changed]
            XCTAssertThrowsError(try manifest(invalid), invalidURL)
        }
        for basis in ["h1_scope", "unreviewed", ""] {
            var invalid = value
            var changed = resource
            changed["permission_basis"] = basis
            invalid["resources"] = [changed]
            XCTAssertThrowsError(try manifest(invalid), basis)
        }
        var invalid = value
        invalid["schema_version"] = 1
        XCTAssertThrowsError(try manifest(invalid))
    }

    func testNativeResourceManifestBindsExactAdditionalPageContexts() throws {
        var (value, _) = try nativeResourceFixture()
        let primary = "https://target.example.test/signup"
        let continuation = primary + "?email=owned%2Bone@example.test#name_and_password"
        value["schema_version"] = 3
        let contexts = [
            ["source_url": primary, "document_sha256": String(repeating: "b", count: 64)],
            ["source_url": continuation, "document_sha256": String(repeating: "c", count: 64)],
        ]
        value["page_contexts"] = contexts
        value["resources"] = (value["resources"] as! [[String: String]]).map { $0.merging(["permission_basis": "h1_scope"]) { _, new in new } }
        func manifest(_ object: [String: Any]) throws -> GhostNativeResourceManifest {
            let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
            let digest = "h1_native_resource_sha256:" + SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
            return try GhostNativeResourceManifest(object, digest: digest, origins: ["https://target.example.test"])
        }
        let reviewed = try manifest(value)
        XCTAssertEqual(reviewed.pageURLs, [primary, continuation])
        let rules = try GhostContentRulePolicy.encodedRules(for: [reviewed.targetOrigin], nativeResourceManifest: reviewed)
        let parsed = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(rules.utf8)) as? [[String: Any]])
        let trigger = try XCTUnwrap(parsed.last?["trigger"] as? [String: Any])
        let patterns = try XCTUnwrap(trigger["if-top-url"] as? [String]).map { try NSRegularExpression(pattern: $0) }
        for (url, allowed) in [
            (primary, true), (continuation, true),
            (primary + "#name_and_password", false),
            (primary + "?email=owned+one@example.test#name_and_password", false),
            (primary + "?email=owned+two@example.test#name_and_password", false),
            (primary + "?email=owned%2Bone@example.test#other", false),
            ("https://other.example.test/signup", false),
        ] {
            XCTAssertEqual(patterns.contains { $0.firstMatch(in: url, range: NSRange(url.startIndex..., in: url)) != nil }, allowed, url)
        }
        for invalidContexts in [
            [contexts[0]], [contexts[1], contexts[0]], [contexts[0], contexts[0]],
            contexts + Array(repeating: contexts[1], count: 7),
            [contexts[0], ["source_url": "https://other.example.test/signup", "document_sha256": String(repeating: "c", count: 64)]],
            [contexts[0], ["source_url": continuation, "document_sha256": "invalid"]],
            [["source_url": primary, "document_sha256": String(repeating: "d", count: 64)], contexts[1]],
        ] {
            var invalid = value
            invalid["page_contexts"] = invalidContexts
            XCTAssertThrowsError(try manifest(invalid))
        }
        for version in [1, 2] {
            var invalid = value
            invalid["schema_version"] = version
            XCTAssertThrowsError(try manifest(invalid))
        }
    }

    func testNativePageObservationsSupportExactCanonicalContinuationOnly() throws {
        let page = "https://target.example.test/signup?email=owned%2Bone@example.test#name_and_password"
        XCTAssertEqual(GhostNativeResourceManifest.canonicalPageURLOrigin(page), "https://target.example.test")
        XCTAssertNil(GhostNativeResourceManifest.canonicalURLOrigin(page))
        XCTAssertNil(GhostNativeResourceManifest.canonicalURLOrigin("https://static.example.test/app.js?value=%41"))
        for query in ["name=Owned%20Example", "email=owned%2Bone%40example.test", "name=%C3%A9", "value=%FF", "value=%2F"] {
            XCTAssertEqual(GhostNativeResourceManifest.canonicalPageURLOrigin("https://target.example.test/signup?" + query), "https://target.example.test")
        }
        for invalid in [page + "#other", "https://target.example.test/signup#", "https://target.example.test/signup?x=%2b#step",
                        "https://target.example.test/signup?x=%252B", "https://target.example.test/signup?x=%00",
                        "https://target.example.test/signup?x=%1F", "https://target.example.test/signup?x=%7F",
                        "https://target.example.test/signup?x=%", "https://target.example.test/signup?x=%2",
                        "https://target.example.test/signup?x=%GG", "https://target.example.test/sign%2Bup?x=value",
                        "https://tar%67et.example.test/signup?x=value",
                        "https://target.example.test/signup#name%2Bstep", "https://target.example.test/signup?#step",
                        "https://target.example.test/signup#two steps"] {
            XCTAssertNil(GhostNativeResourceManifest.canonicalPageURLOrigin(invalid), invalid)
        }
        let result = try GhostNativeResourceObservation.snapshot([
            "source_url": page, "document": "<html></html>", "resources": [], "module_import_map_present": false,
        ], expectedPageURL: page, origins: ["https://target.example.test"])
        XCTAssertEqual(result["source_url"] as? String, page)
        let event = ["source_url": page, "kind": "runtime", "category": "reference_error", "dependency": "jquery"]
        XCTAssertNotNil(GhostNativeRenderDiagnostic.sanitizedEvent(event, expectedPageURL: page))
        XCTAssertNil(GhostNativeRenderDiagnostic.sanitizedEvent(event, expectedPageURL: page.replacingOccurrences(of: "owned%2Bone", with: "owned+one")))
    }

    func testNativeResourceManifestSurvivesCaptureRestartWithoutTargetExpansion() async throws {
        let (manifest, digest) = try nativeResourceFixture()
        let window = GhostBrowserWindow(
            contentRect: .zero, styleMask: [.titled], backing: .buffered, defer: true
        )
        defer { window.close() }
        window.eventSessionId = "manifest-session"
        try await window.restrictToOrigins(
            ["https://target.example.test"], lockdownMode: true,
            nativeResourceManifest: manifest, nativeResourceManifestDigest: digest
        )
        XCTAssertEqual(window.nativeResourceManifestBinding["native_resource_manifest_digest"] as? String, digest)
        XCTAssertFalse(window.isAuthorizedRequestURL("https://static.example.test/app.js?v=1&lang=en"))
        XCTAssertTrue(window.isAuthorizedRequestURL("https://target.example.test/signup"))
        for index in 0..<2 {
            try await window.startNetworkCapture(
                personaId: "owned-persona", captureSessionId: "capture-\(index)",
                targetURL: "https://target.example.test/signup", allowWebSockets: false,
                expectedNativeResourceManifestDigest: digest,
                expectedSessionId: "manifest-session"
            )
            try await window.stopNetworkCapture()
            XCTAssertEqual(window.nativeResourceManifestBinding["native_resource_manifest_digest"] as? String, digest)
            XCTAssertFalse(window.isAuthorizedRequestURL("https://static.example.test/app.js?v=1&lang=en"))
        }
        XCTAssertFalse(window.isVisible)
    }

    func testNativeResourceManifestSurvivesProductionRetentionAndRekey() async throws {
        let (manifest, digest) = try nativeResourceFixture()
        let bridge = DriverBridgeClient.shared
        let pendingID = String(repeating: "a", count: 32)
        let personaID = String(repeating: "b", count: 32)
        _ = try await bridge.launchBrowser(args: ["session_id": "resource-rekey-session"])
        let window = try bridge.getBrowser()
        defer { window.close() }
        try await window.restrictToOrigins(
            ["https://target.example.test"], lockdownMode: true,
            nativeResourceManifest: manifest, nativeResourceManifestDigest: digest
        )
        _ = try bridge.retainBrowser(for: pendingID, pendingVerification: true)
        XCTAssertTrue(try bridge.getBrowser(personaId: pendingID) === window)
        XCTAssertEqual(window.nativeResourceManifestBinding["native_resource_manifest_digest"] as? String, digest)
        let result = try bridge.rekeyPendingWindow(
            pendingWindowId: pendingID, personaId: personaID,
            sessionId: "resource-rekey-session"
        )
        XCTAssertEqual(result["persona_id"], personaID)
        XCTAssertThrowsError(try bridge.getBrowser(personaId: pendingID))
        let retained = try bridge.getBrowser(personaId: personaID)
        XCTAssertTrue(retained === window)
        XCTAssertEqual(retained.nativeResourceManifestBinding["native_resource_manifest_digest"] as? String, digest)
        try await retained.startNetworkCapture(
            personaId: personaID, captureSessionId: "after-rekey",
            targetURL: "https://target.example.test/signup", allowWebSockets: false,
            expectedNativeResourceManifestDigest: digest,
            expectedSessionId: "resource-rekey-session"
        )
        try await retained.stopNetworkCapture()
        XCTAssertFalse(retained.isAuthorizedRequestURL("https://static.example.test/app.js?v=1&lang=en"))
    }

    func testNativeResourceManifestRefusesPolicyAndCaptureBindingDrift() async throws {
        let (manifest, digest) = try nativeResourceFixture()
        let window = GhostBrowserWindow(
            contentRect: .zero, styleMask: [.titled], backing: .buffered, defer: true
        )
        defer { window.close() }
        window.eventSessionId = "manifest-session"
        do {
            try await window.restrictToOrigins(
                ["https://target.example.test"], nativeResourceManifest: manifest,
                nativeResourceManifestDigest: digest
            )
            XCTFail("Manifest installed without lockdown")
        } catch { }
        try await window.restrictToOrigins(
            ["https://target.example.test"], lockdownMode: true,
            nativeResourceManifest: manifest, nativeResourceManifestDigest: digest
        )
        do {
            try await window.restrictToOrigins(["https://target.example.test"], lockdownMode: true)
            XCTFail("Existing resource manifest was removed")
        } catch { }
        for (expectedDigest, session) in [
            (nil, "manifest-session"), (digest + "0", "manifest-session"),
            (digest, "changed-session"), (digest, nil),
        ] as [(String?, String?)] {
            do {
                try await window.startNetworkCapture(
                    personaId: "owned-persona", captureSessionId: "capture",
                    targetURL: "https://target.example.test/signup",
                    expectedNativeResourceManifestDigest: expectedDigest,
                    expectedSessionId: session
                )
                XCTFail("Capture accepted changed manifest/session binding")
            } catch { }
        }
        XCTAssertEqual(window.nativeResourceManifestBinding["native_resource_manifest_digest"] as? String, digest)
    }

    func testInitialState() {
        let state = HelixAppState(llm: LLMService())
        XCTAssertFalse(state.isScanRunning)
        XCTAssertNil(state.apiResults)
        XCTAssertTrue(state.scopeRules.isEmpty)
    }

    func testAPIErrorParsing() throws {
        let url = try XCTUnwrap(URL(string: "http://localhost"))
        let response = try XCTUnwrap(
            HTTPURLResponse(url: url, statusCode: 500, httpVersion: nil, headerFields: nil)
        )
        let toolData = try JSONSerialization.data(withJSONObject: [
            "code": "TOOL_002",
            "details": ["tool": "nmap", "exit_code": 124, "stderr": "timeout"],
        ])
        XCTAssertEqual(
            SentinelAPIClient.parseAPIError(data: toolData, response: response),
            .toolFailed(tool: "nmap", exitCode: 124, stderr: "timeout")
        )

        let timeoutData = try JSONSerialization.data(withJSONObject: [
            "code": "SCAN_003", "details": ["duration": 120],
        ])
        XCTAssertEqual(
            SentinelAPIClient.parseAPIError(data: timeoutData, response: response),
            .scanTimeout(duration: 120)
        )

        let marker = "h1_scope_sha256:" + String(repeating: "a", count: 64)
        let scopeData = try JSONSerialization.data(withJSONObject: [
            "code": "SCAN_002",
            "message": "HackerOne scope or asset instructions lack a matching reviewed authorization envelope",
            "details": ["required_basis_marker": marker],
        ])
        let scopeError = SentinelAPIClient.parseAPIError(data: scopeData, response: response)
        XCTAssertTrue(scopeError.userMessage.contains(marker))

        let reviewMarker = "h1_review_sha256:" + String(repeating: "b", count: 64)
        let reviewData = try JSONSerialization.data(withJSONObject: [
            "code": "SCAN_002",
            "message": "HackerOne program conduct lacks a matching reviewed authorization envelope",
            "details": ["required_basis_marker": reviewMarker],
        ])
        let reviewError = SentinelAPIClient.parseAPIError(data: reviewData, response: response)
        XCTAssertTrue(reviewError.userMessage.contains(reviewMarker))
    }

    func testH1SignupRecipeDraftRequiresReviewedSubmitAndNonSecretBindings() throws {
        let url = "https://staging.example.test/signup"
        let origin = "https://staging.example.test"
        let good = """
        [
          {"kind":"navigate","label":"Open signup","url":"https://staging.example.test/signup"},
          {"kind":"fill","label":"Email","selector":{"by":"css","value":"#email"},"value_binding":"persona:email"},
          {"kind":"click","label":"Submit","selector":{"by":"css","value":"#submit"},"metadata":{"account_creation_submit":true}}
        ]
        """
        let steps = try FoundryH1RecipeDraft.parseSteps(good, reviewedURL: url, origin: origin)
        XCTAssertEqual(steps.count, 3)

        for invalid in [
            good.replacingOccurrences(of: url, with: "https://other.example.test/signup"),
            good.replacingOccurrences(of: "persona:email", with: "literal:secret-value"),
            good.replacingOccurrences(of: "#submit", with: "REPLACE_WITH_REVIEWED_SELECTOR"),
            good.replacingOccurrences(of: "\"value\":\"#email\"", with: "\"value\":\"\""),
            good.replacingOccurrences(of: "\"account_creation_submit\":true", with: "\"account_creation_submit\":false"),
            good.replacingOccurrences(
                of: "{\"kind\":\"click\",\"label\":\"Submit\"",
                with: "{\"kind\":\"fill\",\"label\":\"Submit\""
            ),
            good.replacingOccurrences(
                of: "\"account_creation_submit\":true}}",
                with: "\"account_creation_submit\":true}},"
                    + "{\"kind\":\"click\",\"selector\":{\"by\":\"css\",\"value\":\"#later\"}}"
            ),
        ] {
            XCTAssertThrowsError(
                try FoundryH1RecipeDraft.parseSteps(invalid, reviewedURL: url, origin: origin)
            )
        }
    }

    func testH1SignupEntryDiscoveryCannotAuthorRecipeWithoutCandidateReview() async throws {
        H1SignupEntryCaptureProtocol.reset()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1SignupEntryCaptureProtocol.self]
        let client = FoundryAPIClient(
            baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
            session: URLSession(configuration: configuration)
        )
        let root = try await client.reviewH1SignupEntry(
            programHandle: "owned_program", targetURL: "https://research.example.test/",
            discoveryOnly: true
        )
        XCTAssertFalse(root.permitsRecipeAuthoring)
        XCTAssertFalse(root.nativeSignupSupported)
        do {
            _ = try await client.addH1SignupRecipe(serviceHandle: "owned_signup", name: "signup", review: root, steps: [])
            XCTFail("A discovery review must not be saved as a signup recipe")
        } catch let error as FoundryAPIError {
            guard case .decodingFailed = error else { return XCTFail("Unexpected error: \(error)") }
        }
        XCTAssertEqual(H1SignupEntryCaptureProtocol.capturedJSON().count, 1)
        var incomplete = H1SignupEntryCaptureProtocol.reviewPayload(
            targetURL: "https://research.example.test/signup", discovery: false, source: nil
        )
        incomplete["review_mode"] = "observed_signup_candidate"
        let decoded = try JSONDecoder().decode(
            FoundryH1SignupEntryReview.self, from: JSONSerialization.data(withJSONObject: incomplete)
        )
        XCTAssertFalse(decoded.permitsRecipeAuthoring)
    }

    func testH1SignupDocumentedEntryRemainsReadOnly() async throws {
        H1SignupEntryCaptureProtocol.reset()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1SignupEntryCaptureProtocol.self]
        let client = FoundryAPIClient(
            baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
            session: URLSession(configuration: configuration)
        )
        let entryURL = "https://research.example.test/testing"
        let reviewed = try await client.reviewH1SignupEntry(
            programHandle: "owned_program", targetURL: entryURL, discoveryOnly: true
        )
        XCTAssertEqual(reviewed.reviewMode, "scope_documented_entry_discovery_only")
        XCTAssertTrue(reviewed.isDiscoveryOnly)
        XCTAssertFalse(reviewed.permitsRecipeAuthoring)
        let observed = try await client.observeH1SignupEntry(
            review: reviewed, envelopeId: String(repeating: "a", count: 32)
        )
        XCTAssertEqual(observed.reviewMode, reviewed.reviewMode)
        let bodies = H1SignupEntryCaptureProtocol.capturedJSON()
        XCTAssertEqual(bodies.count, 2)
        XCTAssertEqual(bodies[1]["target_url"] as? String, entryURL)
        XCTAssertEqual(bodies[1]["discovery_only"] as? Bool, true)
        do {
            _ = try await client.addH1SignupRecipe(
                serviceHandle: "owned_signup", name: "signup", review: reviewed, steps: []
            )
            XCTFail("A documented-entry observation cannot become a signup recipe")
        } catch let error as FoundryAPIError {
            guard case .decodingFailed = error else { return XCTFail("Unexpected error: \(error)") }
        }
        XCTAssertEqual(H1SignupEntryCaptureProtocol.capturedJSON().count, 2)
    }

    func testH1LoginResourceDiscoveryDoesNotAuthorizeSignup() async throws {
        H1SignupEntryCaptureProtocol.reset()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1SignupEntryCaptureProtocol.self]
        let client = FoundryAPIClient(
            baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
            session: URLSession(configuration: configuration)
        )
        let page = "https://research.example.test/login"
        let reviewed = try await client.reviewH1SignupEntry(
            programHandle: "owned_program", targetURL: page, resourceDiscoveryOnly: true
        )
        XCTAssertTrue(reviewed.isResourceDiscoveryOnly)
        XCTAssertFalse(reviewed.isDiscoveryOnly)
        XCTAssertFalse(reviewed.permitsRecipeAuthoring)
        XCTAssertFalse(reviewed.nativeSignupSupported)
        let observed = try await client.observeH1PageResources(
            review: reviewed, envelopeId: String(repeating: "a", count: 32)
        )
        XCTAssertEqual(observed.reviewMode, "scope_resource_discovery_only")
        XCTAssertNil(observed.targetRequestsSent)
        XCTAssertEqual(observed.navigationCount, 1)
        XCTAssertTrue(observed.eligibleSignupURLs.isEmpty)
        let bodies = H1SignupEntryCaptureProtocol.capturedJSON()
        XCTAssertEqual(bodies.count, 2)
        XCTAssertEqual(bodies[0]["resource_discovery_only"] as? Bool, true)
        XCTAssertNil(bodies[0]["discovery_only"])
        XCTAssertEqual(bodies[1]["resource_discovery_only"] as? Bool, true)
        XCTAssertEqual(bodies[1]["discovery_only"] as? Bool, false)
        XCTAssertEqual(bodies[1]["target_url"] as? String, page)
        do {
            _ = try await client.observeH1SignupEntry(review: reviewed, envelopeId: String(repeating: "a", count: 32))
            XCTFail("Resource discovery was used as signup-link discovery")
        } catch { }
        do {
            _ = try await client.addH1SignupRecipe(
                serviceHandle: "owned_signup", name: "signup", review: reviewed, steps: []
            )
            XCTFail("Resource discovery was used as recipe authority")
        } catch { }
        var inconsistent = H1SignupEntryCaptureProtocol.reviewPayload(
            targetURL: page, discovery: false, source: nil, resourceDiscovery: true
        )
        inconsistent["recipe_authoring_supported"] = true
        let decoded = try JSONDecoder().decode(
            FoundryH1SignupEntryReview.self,
            from: JSONSerialization.data(withJSONObject: inconsistent)
        )
        XCTAssertFalse(decoded.permitsRecipeAuthoring)
        XCTAssertEqual(H1SignupEntryCaptureProtocol.capturedJSON().count, 2)
    }

    func testH1NativeResourceClientBindsObservedResourcesIntoRecipe() async throws {
        H1SignupEntryCaptureProtocol.reset()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1SignupEntryCaptureProtocol.self]
        let client = FoundryAPIClient(
            baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
            session: URLSession(configuration: configuration)
        )
        let source = "h1_signup_entry_observation:" + String(repeating: "d", count: 64)
        let signup = try await client.reviewH1SignupEntry(
            programHandle: "owned_program", targetURL: "https://research.example.test/signup",
            sourceObservationRef: source
        )
        do {
            _ = try await client.observeH1PageResources(
                review: signup, envelopeId: String(repeating: "a", count: 32)
            )
            XCTFail("A signup review was reused as native resource observation authority")
        } catch { }
        let resourcePage = try await client.reviewH1SignupEntry(
            programHandle: "owned_program", targetURL: signup.targetURL, resourceDiscoveryOnly: true
        )
        let observed = try await client.observeH1PageResources(
            review: resourcePage, envelopeId: String(repeating: "a", count: 32)
        )
        let resources = try XCTUnwrap(observed.resourceCandidates)
        let reviewed = try await client.reviewH1PageResources(
            programHandle: "owned_program", observationRef: try XCTUnwrap(observed.observationRef),
            resources: resources
        )
        _ = try await client.addH1SignupRecipe(
            serviceHandle: "owned_signup", name: "signup", review: signup, steps: [],
            resourceReview: reviewed
        )
        let bodies = H1SignupEntryCaptureProtocol.capturedJSON()
        XCTAssertEqual(bodies[1]["resource_discovery_only"] as? Bool, true)
        XCTAssertEqual(bodies[2]["discovery_only"] as? Bool, false)
        XCTAssertEqual(bodies[2]["resource_discovery_only"] as? Bool, true)
        XCTAssertNil(bodies[2]["source_observation_ref"])
        XCTAssertEqual(bodies[3]["source_observation_ref"] as? String, observed.observationRef)
        let selected = try XCTUnwrap(bodies[3]["resources"] as? [[String: String]])
        XCTAssertEqual(selected.count, 1)
        XCTAssertNil(selected[0]["scope_eligible"])
        let recipe = try XCTUnwrap(bodies[4]["recipe"] as? [String: Any])
        let provenance = try XCTUnwrap(recipe["provenance"] as? [String: Any])
        XCTAssertEqual(provenance["source_observation_ref"] as? String, source)
        XCTAssertEqual(provenance["native_resource_manifest_digest"] as? String, reviewed.nativeResourceManifestDigest)
        let manifest = try XCTUnwrap(provenance["native_resource_manifest"] as? [String: Any])
        XCTAssertEqual(manifest["source_url"] as? String, signup.targetURL)
        let excluded = FoundryH1ResourceCandidate(
            url: resources[0].url, resourceType: "script", topPageURL: signup.targetURL,
            scopeEligible: false
        )
        do {
            _ = try await client.reviewH1PageResources(programHandle: "owned_program", observationRef: source, resources: [excluded])
            XCTFail("Unreviewable resource was sent")
        } catch { }
        XCTAssertEqual(H1SignupEntryCaptureProtocol.capturedJSON().count, 5)
    }

    func testH1ResourceClientRequiresExactExplicitPageDependencySelection() async throws {
        H1SignupEntryCaptureProtocol.reset()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1SignupEntryCaptureProtocol.self]
        let client = FoundryAPIClient(
            baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
            session: URLSession(configuration: configuration)
        )
        let source = "h1_signup_entry_observation:" + String(repeating: "d", count: 64)
        let resource = FoundryH1ResourceCandidate(
            url: "https://static.example.com/app.js", resourceType: "script",
            topPageURL: "https://research.example.test/signup", scopeEligible: false
        )
        for approved: Set<String> in [[], ["unobserved"], [resource.id, "unobserved"]] {
            do {
                _ = try await client.reviewH1PageResources(
                    programHandle: "owned_program", observationRef: source, resources: [resource],
                    approvedPageDependencyIDs: approved
                )
                XCTFail("Missing or extra dependency approval was accepted")
            } catch { }
        }
        XCTAssertTrue(H1SignupEntryCaptureProtocol.capturedJSON().isEmpty)
        _ = try await client.reviewH1PageResources(
            programHandle: "owned_program", observationRef: source, resources: [resource],
            approvedPageDependencyIDs: [resource.id]
        )
        let selected = try XCTUnwrap(H1SignupEntryCaptureProtocol.capturedJSON().first?["resources"] as? [[String: String]])
        XCTAssertEqual(selected.first?["permission_basis"], "observed_page_dependency")
        XCTAssertEqual(selected.first?["url"], resource.url)
        XCTAssertNil(selected.first?["scope_eligible"])
    }

    func testH1ResourceClientBindsAdditionalObservedPageReferences() async throws {
        H1SignupEntryCaptureProtocol.reset()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1SignupEntryCaptureProtocol.self]
        let client = FoundryAPIClient(
            baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
            session: URLSession(configuration: configuration)
        )
        let source = "h1_signup_entry_observation:" + String(repeating: "a", count: 64)
        let context = "h1_signup_entry_observation:" + String(repeating: "b", count: 64)
        let resource = FoundryH1ResourceCandidate(
            url: "https://static.example.test/app.js", resourceType: "script",
            topPageURL: "https://research.example.test/signup", scopeEligible: true
        )
        let reviewed = try await client.reviewH1PageResources(
            programHandle: "owned_program", observationRef: source,
            resources: [resource], additionalContextObservationRefs: [context]
        )
        XCTAssertEqual(reviewed.additionalContextObservationRefs, [context])
        let body = try XCTUnwrap(H1SignupEntryCaptureProtocol.capturedJSON().first)
        XCTAssertEqual(body["additional_context_observation_refs"] as? [String], [context])
        XCTAssertEqual(body["source_observation_ref"] as? String, source)
        for invalid in [[context, context], [source], Array(repeating: context, count: 8)] {
            do {
                _ = try await client.reviewH1PageResources(
                    programHandle: "owned_program", observationRef: source,
                    resources: [resource], additionalContextObservationRefs: invalid
                )
                XCTFail("Invalid context references reached transport")
            } catch { }
        }
        XCTAssertEqual(H1SignupEntryCaptureProtocol.capturedJSON().count, 1)
    }

    func testH1ResourceCandidatesKeepDeferredImportsOutOfStartupSelection() throws {
        let page = "https://research.example.test/signup"
        let values: [[String: Any]] = [
            ["url": "https://static.example.test/entry.js", "resource_type": "script", "top_page_url": page, "scope_eligible": true],
            ["url": "https://static.example.test/static.js", "resource_type": "script", "top_page_url": page, "scope_eligible": true, "deferred": false],
            ["url": "https://static.example.test/lazy.js", "resource_type": "script", "top_page_url": page, "scope_eligible": true, "deferred": true],
            ["url": "https://cdn.vendor.com/required.js", "resource_type": "script", "top_page_url": page, "scope_eligible": false, "deferred": false],
            ["url": "https://cdn.vendor.com/lazy.js", "resource_type": "script", "top_page_url": page, "scope_eligible": false, "deferred": true],
        ]
        let resources = try JSONDecoder().decode(
            [FoundryH1ResourceCandidate].self,
            from: JSONSerialization.data(withJSONObject: values)
        )
        XCTAssertFalse(resources[0].isDeferred, "Legacy observations default to a startup resource")
        XCTAssertEqual(resources.filter { $0.isInScopeStartupResource }.map { $0.url }, [
            "https://static.example.test/entry.js", "https://static.example.test/static.js",
        ])
        XCTAssertTrue(resources[2].isDeferred)
        XCTAssertTrue(resources[2].scopeEligible)
        XCTAssertEqual(Set(resources[2].requestValue.keys), ["url", "resource_type", "top_page_url"])
        XCTAssertFalse(resources[3].isDeferred, "A required outside-scope script is not an optional import")
        XCTAssertFalse(resources[3].isInScopeStartupResource, "Outside-scope resources require explicit individual approval")
        var invalid = values[0]
        invalid["deferred"] = "true"
        XCTAssertThrowsError(try JSONDecoder().decode(
            FoundryH1ResourceCandidate.self,
            from: JSONSerialization.data(withJSONObject: invalid)
        ))
    }

    func testLargeResourceClientAndModuleCollectionKeepProgressSeparateFromObservation() async throws {
        H1SignupEntryCaptureProtocol.reset()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1SignupEntryCaptureProtocol.self]
        let client = FoundryAPIClient(baseURL: URL(string: "http://localhost:8765")!, session: URLSession(configuration: configuration))
        let resources = (0..<2048).map { index in
            FoundryH1ResourceCandidate(url: "https://static.example.test/chunk-\(index).js", resourceType: "script",
                topPageURL: "https://research.example.test/signup", scopeEligible: true)
        }
        let review = try await client.reviewH1PageResources(
            programHandle: "owned_program", observationRef: "h1_signup_entry_observation:" + String(repeating: "f", count: 64), resources: resources
        )
        XCTAssertEqual((H1SignupEntryCaptureProtocol.capturedJSON()[0]["resources"] as? [[String: String]])?.count, 2048)
        let progress = try await client.startH1ModuleCollection(programHandle: "owned_program", review: review, envelopeId: "owned-envelope")
        XCTAssertEqual(progress.collectionStatus, "incomplete")
        XCTAssertEqual(progress.targetRequestsSent, 128)
        XCTAssertNil(progress.observation)
        let start = H1SignupEntryCaptureProtocol.capturedJSON()[1]
        XCTAssertEqual(Set(start.keys), ["h1_program_handle", "source_observation_ref", "native_resource_manifest", "native_resource_manifest_digest", "envelope_id"])
        XCTAssertEqual(start["envelope_id"] as? String, "owned-envelope")
        let complete = try await client.continueH1ModuleCollection(collectionRef: progress.collectionRef)
        XCTAssertEqual(complete.collectionStatus, "complete")
        XCTAssertEqual(complete.pendingCount, 0)
        XCTAssertEqual(complete.observation?.observationStatus, "native_module_resources_observed")
        let continuation = H1SignupEntryCaptureProtocol.capturedJSON()[2]
        XCTAssertEqual(Set(continuation.keys), ["collection_ref"])
        XCTAssertEqual(continuation["collection_ref"] as? String, progress.collectionRef)
        do {
            _ = try await client.continueH1ModuleCollection(collectionRef: "invalid")
            XCTFail("Malformed continuation reference was sent")
        } catch { }
        XCTAssertEqual(H1SignupEntryCaptureProtocol.capturedJSON().count, 3)
        do {
            _ = try await client.continueH1ModuleCollection(collectionRef: "h1_native_module_collection:" + String(repeating: "b", count: 64))
            XCTFail("A changed collection response was accepted")
        } catch { }
        do {
            _ = try await client.reviewH1PageResources(programHandle: "owned_program", observationRef: review.sourceObservationRef,
                resources: resources + [FoundryH1ResourceCandidate(url: "https://static.example.test/extra.js", resourceType: "script", topPageURL: "https://research.example.test/signup", scopeEligible: true)])
            XCTFail("An oversized installation was dispatched")
        } catch { }
        XCTAssertEqual(H1SignupEntryCaptureProtocol.capturedJSON().count, 4)
    }

    func testModuleCollectionResultRejectsPartialResourcesAndChangedBudgets() throws {
        let progress: [String: Any] = [
            "collection_ref": "h1_native_module_collection:" + String(repeating: "a", count: 64),
            "collection_status": "incomplete", "target_requests_sent": 128, "batch_requests_sent": 128,
            "pending_count": 526, "account_creation_authority": false, "navigation_count": 0,
        ]
        func decode(_ value: [String: Any]) throws -> FoundryH1ModuleCollectionResult {
            try JSONDecoder().decode(FoundryH1ModuleCollectionResult.self, from: JSONSerialization.data(withJSONObject: value))
        }
        XCTAssertNil(try decode(progress).observation)
        for (key, value) in [
            ("collection_ref", "invalid" as Any), ("collection_status", "unknown" as Any),
            ("target_requests_sent", 2049 as Any), ("target_requests_sent", true as Any),
            ("batch_requests_sent", 129 as Any), ("batch_requests_sent", -1 as Any),
            ("pending_count", 0 as Any), ("pending_count", 8193 as Any),
            ("account_creation_authority", true as Any), ("navigation_count", 1 as Any),
            ("observation_ref", "h1_signup_entry_observation:" + String(repeating: "b", count: 64) as Any),
            ("resource_candidates", [] as Any),
        ] {
            var changed = progress
            changed[key] = value
            XCTAssertThrowsError(try decode(changed), key)
        }
        var incompleteCompletion = progress
        incompleteCompletion["collection_status"] = "complete"
        incompleteCompletion["pending_count"] = 0
        XCTAssertThrowsError(try decode(incompleteCompletion))
    }

    func testH1ModuleResourceClientBindsReviewedManifestAndSeparateEnvelope() async throws {
        H1SignupEntryCaptureProtocol.reset()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1SignupEntryCaptureProtocol.self]
        let client = FoundryAPIClient(
            baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
            session: URLSession(configuration: configuration)
        )
        let source = "h1_signup_entry_observation:" + String(repeating: "f", count: 64)
        let resource = FoundryH1ResourceCandidate(
            url: "https://static.example.test/app.js", resourceType: "script",
            topPageURL: "https://research.example.test/signup", scopeEligible: true
        )
        let review = try await client.reviewH1PageResources(
            programHandle: "owned_program", observationRef: source, resources: [resource]
        )
        XCTAssertNotNil(review.moduleObservationWorkflow)
        for (handle, workflow, accountAuthority) in [
            ("other_program", review.moduleObservationWorkflow, false),
            ("owned_program", nil, false),
            ("owned_program", review.moduleObservationWorkflow, true),
        ] {
            let invalid = FoundryH1ResourceReview(
                nativeResourceManifest: review.nativeResourceManifest,
                nativeResourceManifestDigest: review.nativeResourceManifestDigest,
                reviewMarker: review.reviewMarker, targetOrigin: review.targetOrigin,
                sourceObservationRef: review.sourceObservationRef,
                accountCreationAuthority: accountAuthority, moduleObservationWorkflow: workflow,
                moduleCollectionWorkflow: review.moduleCollectionWorkflow,
                additionalContextObservationRefs: review.additionalContextObservationRefs
            )
            do {
                _ = try await client.observeH1ModuleResources(
                    programHandle: handle, review: invalid, envelopeId: String(repeating: "c", count: 32)
                )
                XCTFail("Unbound module resource observation was sent")
            } catch { }
        }
        XCTAssertEqual(H1SignupEntryCaptureProtocol.capturedJSON().count, 1)
        let observed = try await client.observeH1ModuleResources(
            programHandle: "owned_program", review: review, envelopeId: String(repeating: "c", count: 32)
        )
        XCTAssertEqual(observed.observationStatus, "native_module_resources_observed")
        XCTAssertEqual(observed.targetRequestsSent, 2)
        XCTAssertEqual(observed.navigationCount, 0)
        XCTAssertTrue(observed.eligibleSignupURLs.isEmpty)
        XCTAssertEqual(observed.resourceCandidates?.last?.url, "https://static.example.test/chunk.js")
        XCTAssertEqual(observed.resourceCandidates?.last?.scopeEligible, true)
        let request = try XCTUnwrap(H1SignupEntryCaptureProtocol.capturedJSON().last)
        XCTAssertEqual(request["source_observation_ref"] as? String, review.sourceObservationRef)
        XCTAssertEqual(request["native_resource_manifest_digest"] as? String, review.nativeResourceManifestDigest)
        XCTAssertEqual(request["envelope_id"] as? String, String(repeating: "c", count: 32))
        XCTAssertTrue(NSDictionary(dictionary: try XCTUnwrap(request["native_resource_manifest"] as? [String: Any]))
            .isEqual(to: review.manifestValue))
    }

    func testH1SignupEntryClientPreservesDiscoveryAndRecipeProvenance() async throws {
        H1SignupEntryCaptureProtocol.reset()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1SignupEntryCaptureProtocol.self]
        let client = FoundryAPIClient(
            baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
            session: URLSession(configuration: configuration)
        )
        let root = try await client.reviewH1SignupEntry(
            programHandle: "owned_program", targetURL: "https://research.example.test/",
            discoveryOnly: true
        )
        let observed = try await client.observeH1SignupEntry(review: root, envelopeId: String(repeating: "a", count: 32))
        let source = try XCTUnwrap(observed.observationRef)
        XCTAssertEqual(observed.eligibleSignupURLs, ["https://research.example.test/signup"])
        let signup = try await client.reviewH1SignupEntry(
            programHandle: "owned_program", targetURL: observed.eligibleSignupURLs[0],
            sourceObservationRef: source
        )
        XCTAssertTrue(signup.permitsRecipeAuthoring)
        _ = try await client.addH1SignupRecipe(serviceHandle: "owned_signup", name: "signup", review: signup, steps: [])
        let bodies = H1SignupEntryCaptureProtocol.capturedJSON()
        XCTAssertEqual(bodies[0]["discovery_only"] as? Bool, true)
        XCTAssertEqual(bodies[1]["review_ref"] as? String, root.reviewRef)
        XCTAssertEqual(bodies[1]["discovery_only"] as? Bool, true)
        XCTAssertEqual(bodies[2]["source_observation_ref"] as? String, source)
        XCTAssertNil(bodies[2]["discovery_only"])
        let recipe = try XCTUnwrap(bodies[3]["recipe"] as? [String: Any])
        let provenance = try XCTUnwrap(recipe["provenance"] as? [String: String])
        XCTAssertEqual(provenance["source_observation_ref"], source)
        XCTAssertEqual(provenance["h1_review_marker"], signup.reviewMarker)
        let policyNamed = try await client.reviewH1SignupEntry(
            programHandle: "owned_program", targetURL: "https://research.example.test/signup"
        )
        XCTAssertTrue(policyNamed.permitsRecipeAuthoring)
        XCTAssertNil(H1SignupEntryCaptureProtocol.capturedJSON().last?["discovery_only"])
        XCTAssertNil(H1SignupEntryCaptureProtocol.capturedJSON().last?["source_observation_ref"])
    }

    func testGraphEventDecodingAndTypes() throws {
        let data = Data("""
        {"id":"event-123","type":"scan_started","timestamp":1234567890.0,
         "wall_time":"2023-01-01T00:00:00Z","sequence":1,
         "payload":{"target":"example.com"},"source":"api","epoch":"epoch-abc"}
        """.utf8)
        let event = try JSONDecoder().decode(GraphEvent.self, from: data)
        XCTAssertEqual(event.id, "event-123")
        XCTAssertEqual(event.sequence, 1)
        XCTAssertEqual(event.epoch, "epoch-abc")
        XCTAssertEqual(event.eventType, .scanStarted)
        XCTAssertEqual(GraphEventType(rawValue: "node_added"), .nodeAdded)
        XCTAssertNil(GraphEventType(rawValue: "unknown_event_xyz"))
    }

    func testBackoffUsesOneIndexedAttempts() {
        XCTAssertEqual(RetryBackoff.delayForAttempt(1), 0)
        XCTAssertEqual(RetryBackoff.delayForAttempt(2), 0.2)
        XCTAssertEqual(RetryBackoff.delayForAttempt(3), 0.5)
        XCTAssertEqual(RetryBackoff.delayForAttempt(4), 1)
        XCTAssertEqual(RetryBackoff.delayForAttempt(5), 5)
    }

    func testConnectionRefusedClassificationRequiresStreamCode() {
        let refused = NSError(
            domain: NSURLErrorDomain,
            code: NSURLErrorCannotConnectToHost,
            userInfo: ["_kCFStreamErrorCodeKey": 61]
        )
        XCTAssertTrue(ErrorClassifier.isConnectionRefused(refused))
        XCTAssertFalse(ErrorClassifier.shouldLogAsError(refused))

        let missingStreamCode = NSError(
            domain: NSURLErrorDomain, code: NSURLErrorCannotConnectToHost
        )
        XCTAssertFalse(ErrorClassifier.isConnectionRefused(missingStreamCode))
        XCTAssertTrue(ErrorClassifier.shouldLogAsError(missingStreamCode))
        XCTAssertFalse(ErrorClassifier.isConnectionRefused(
            NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNREFUSED))
        ))
    }

    func testBackendAttachDecisions() {
        BackendAttachDecisionTests.run()
    }

    func testRetainedPersonaCommandsResolveIdentifier() {
        let arguments: [String: Any] = ["persona": "alice"]
        for command in ["click", "fill", "wait_for", "extract", "screenshot", "get_cookies",
                        "persona_session_binding"] {
            XCTAssertEqual(
                DriverCommandPersona.identifier(for: command, args: arguments),
                "alice",
                command
            )
        }
        XCTAssertNil(DriverCommandPersona.identifier(for: "click", args: [:]))
        XCTAssertNil(DriverCommandPersona.identifier(for: "click", args: ["persona": 42]))
    }

    func testPendingWindowCloseRequiresExactUnverifiedSession() {
        let pendingId = String(repeating: "a", count: 32)
        let window = NSObject()
        let neighbor = NSObject()

        func admits(
            id: String = pendingId, session: String = "native-session",
            windowSession: String = "native-session", isPending: Bool = true,
            isDefault: Bool = false, registered: AnyObject? = window,
            sessionWindow: AnyObject? = window
        ) -> Bool {
            PendingWindowClosePolicy.admits(
                pendingWindowId: id, sessionId: session,
                windowSessionId: windowSession, isPending: isPending,
                isDefaultWindow: isDefault, registeredWindow: registered,
                sessionWindow: sessionWindow
            )
        }

        XCTAssertTrue(admits())
        XCTAssertFalse(admits(isPending: false))
        XCTAssertFalse(admits(isDefault: true))
        XCTAssertFalse(admits(session: "other-session"))
        XCTAssertFalse(admits(windowSession: "other-session"))
        XCTAssertFalse(admits(registered: neighbor))
        XCTAssertFalse(admits(sessionWindow: neighbor))
        XCTAssertFalse(admits(id: String(repeating: "b", count: 31)))
        XCTAssertFalse(admits(id: String(repeating: "A", count: 32)))
        XCTAssertFalse(admits(session: "native\nsession"))
    }

    func testRetainedWindowCloseRequiresExactNonpendingSession() {
        let personaId = String(repeating: "a", count: 32)
        let window = NSObject()
        let neighbor = NSObject()
        func admits(
            id: String = personaId, session: String = "native-session",
            windowSession: String = "native-session", isPending: Bool = false,
            isDefault: Bool = false, registered: AnyObject? = window,
            sessionWindow: AnyObject? = window
        ) -> Bool {
            RetainedWindowClosePolicy.admits(
                personaId: id, sessionId: session, windowSessionId: windowSession,
                isPending: isPending, isDefaultWindow: isDefault,
                registeredWindow: registered, sessionWindow: sessionWindow
            )
        }
        XCTAssertTrue(admits())
        XCTAssertFalse(admits(isPending: true))
        XCTAssertFalse(admits(isDefault: true))
        XCTAssertFalse(admits(session: "neighbor-session"))
        XCTAssertFalse(admits(windowSession: "neighbor-session"))
        XCTAssertFalse(admits(registered: neighbor))
        XCTAssertFalse(admits(sessionWindow: neighbor))
        XCTAssertFalse(admits(id: String(repeating: "A", count: 32)))
        XCTAssertFalse(admits(session: "native\nsession"))
    }

    func testBackgroundScrollRequiresExactRetainedNondefaultWindow() {
        let window = NSObject()
        let neighbor = NSObject()

        func admits(
            session: String = "native-session", windowSession: String = "native-session",
            registered: AnyObject? = window, sessionWindow: AnyObject? = window,
            defaultWindow: AnyObject? = nil
        ) -> Bool {
            BackgroundScrollSessionPolicy.admits(
                sessionId: session, windowSessionId: windowSession,
                registeredWindow: registered, sessionWindow: sessionWindow,
                defaultWindow: defaultWindow
            )
        }

        XCTAssertTrue(admits())
        XCTAssertFalse(admits(session: "other-session"))
        XCTAssertFalse(admits(windowSession: "other-session"))
        XCTAssertFalse(admits(registered: neighbor))
        XCTAssertFalse(admits(sessionWindow: neighbor))
        XCTAssertFalse(admits(defaultWindow: window))
        XCTAssertFalse(admits(registered: nil))
    }

    func testMenderStageJWTReplayRequiresPendingExactReadAndNoCallerAuthorization() throws {
        let policy = MenderStageOwnUserJWTPolicy.self
        let page = try XCTUnwrap(URL(string: policy.origin + "/ui/#/signup"))
        XCTAssertTrue(policy.admitsWindow(
            authorizedOrigins: [policy.origin], lockdown: true, pageURL: page,
            captureInstalled: false, challengeResourceProfile: nil
        ))
        XCTAssertFalse(policy.admitsWindow(
            authorizedOrigins: [policy.origin], lockdown: false, pageURL: page,
            captureInstalled: false, challengeResourceProfile: nil
        ))
        XCTAssertFalse(policy.admitsWindow(
            authorizedOrigins: [policy.origin], lockdown: true, pageURL: page,
            captureInstalled: true, challengeResourceProfile: nil
        ))
        XCTAssertFalse(policy.admitsWindow(
            authorizedOrigins: ["https://other.example.test"], lockdown: true,
            pageURL: page, captureInstalled: false,
            challengeResourceProfile: nil
        ))
        XCTAssertFalse(policy.admitsWindow(
            authorizedOrigins: [policy.origin], lockdown: true,
            pageURL: URL(string: "https://other.example.test/ui/"),
            captureInstalled: false, challengeResourceProfile: nil
        ))

        func admitted(
            method: String = "GET", url: String? = nil,
            headers: [String: String] = [:], session: String? = "session-a",
            pending: Bool = true, windowAdmitted: Bool = true
        ) -> Bool {
            policy.admitsRequest(
                method: method, url: url ?? policy.ownUserURL, headers: headers,
                pendingWindowId: "pending-a", requiredSessionId: session,
                windowSessionId: "session-a", pendingWindowRegistered: pending,
                windowAdmitted: windowAdmitted
            )
        }
        XCTAssertTrue(admitted())
        XCTAssertFalse(admitted(method: "POST"))
        XCTAssertFalse(admitted(url: policy.ownUserURL + "?extra=1"))
        XCTAssertFalse(admitted(session: "session-b"))
        XCTAssertFalse(admitted(session: nil))
        XCTAssertFalse(admitted(pending: false))
        XCTAssertFalse(admitted(windowAdmitted: false))
        XCTAssertFalse(admitted(headers: ["authorization": "Bearer caller-token"]))
    }

    func testFoundryEnvelopeReadsExactOriginAccountBindings() throws {
        let data = Data("""
        {
          "envelope_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "researcher_identity": "researcher",
          "target_handle": "owned-val",
          "authorized_origins": ["https://app.sentinel-lab.test:8443"],
          "allowed_workflows": ["behavioral_object_authorization", "val_owned_capture_cleanup"],
          "provisioned_persona_ids_by_origin": {
            "https://app.sentinel-lab.test:8443": ["alice"]
          },
          "signup_persona_ids_by_origin": {
            "https://app.sentinel-lab.test:8443": ["bob"]
          },
          "signup_recipe_ids_by_origin_and_persona": {
            "https://app.sentinel-lab.test:8443": {
              "bob": "cccccccccccccccccccccccccccccccc"
            }
          },
          "authorization_basis": "owned lab",
          "disclosure_attestation": true,
          "max_accounts_per_service": 2,
          "legal_posture": "owned",
          "created_at": 1000.0,
          "expires_at": 2000.0,
          "context": "approved"
        }
        """.utf8)
        let envelope = try JSONDecoder().decode(FoundryAuthorizationEnvelope.self, from: data)
        let url = "https://app.sentinel-lab.test:8443/capture/document-create-use"
        XCTAssertTrue(envelope.bindsProvisionedPersona("alice", at: url))
        XCTAssertFalse(envelope.bindsProvisionedPersona("bob", at: url))
        XCTAssertFalse(envelope.bindsProvisionedPersona("charlie", at: url))
        XCTAssertTrue(envelope.bindsH1CapturePersona("alice", at: url))
        XCTAssertTrue(envelope.bindsH1CapturePersona("bob", at: url))
        XCTAssertFalse(envelope.bindsH1CapturePersona("charlie", at: url))
        XCTAssertFalse(envelope.bindsH1CapturePersona(
            "bob", at: "https://app.sentinel-lab.test/capture"
        ))
        XCTAssertFalse(envelope.bindsProvisionedPersona(
            "alice", at: "https://app.sentinel-lab.test/capture"
        ))
    }

    func testFoundryEnvelopeBindsExactH1OwnedPagePair() throws {
        let source = String(repeating: "a", count: 32)
        let peer = String(repeating: "b", count: 32)
        let sourceURL = "https://dashboard.doppler.com/workplace/11111111111111111111/getting-started"
        let peerURL = "https://dashboard.doppler.com/workplace/22222222222222222222/getting-started"
        let data = Data("""
        {
          "envelope_id": "cccccccccccccccccccccccccccccccc",
          "researcher_identity": "researcher",
          "target_handle": "doppler",
          "authorized_origins": ["https://dashboard.doppler.com"],
          "allowed_workflows": ["behavioral_object_authorization"],
          "signup_persona_ids_by_origin": {
            "https://dashboard.doppler.com": ["\(source)", "\(peer)"]
          },
          "signup_recipe_ids_by_origin_and_persona": {
            "https://dashboard.doppler.com": {
              "\(source)": "dddddddddddddddddddddddddddddddd",
              "\(peer)": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
            }
          },
          "h1_capture_urls_by_origin_and_persona": {
            "https://dashboard.doppler.com": {
              "\(source)": "\(sourceURL)",
              "\(peer)": "\(peerURL)"
            }
          },
          "authorization_basis": "reviewed H1 scope",
          "disclosure_attestation": true,
          "max_accounts_per_service": 2,
          "legal_posture": "owned",
          "created_at": 1000.0,
          "expires_at": 4102444800.0,
          "context": "approved"
        }
        """.utf8)
        let envelope = try JSONDecoder().decode(FoundryAuthorizationEnvelope.self, from: data)
        XCTAssertTrue(envelope.bindsH1CaptureURLPair(
            sourcePersonaId: source, sourceURL: sourceURL,
            peerPersonaId: peer, peerURL: peerURL
        ))
        XCTAssertFalse(envelope.bindsH1CaptureURLPair(
            sourcePersonaId: peer, sourceURL: sourceURL,
            peerPersonaId: source, peerURL: peerURL
        ))
        XCTAssertFalse(envelope.bindsH1CaptureURLPair(
            sourcePersonaId: source, sourceURL: sourceURL,
            peerPersonaId: peer, peerURL: sourceURL
        ))
        func admitted(_ sourceId: String, _ sourcePage: String,
                      _ peerId: String, _ peerPage: String) -> Bool {
            H1CaptureScanSelection.admits(
                envelope: envelope, envelopeId: envelope.envelopeId,
                target: sourcePage, handle: "doppler",
                sourcePersonaId: sourceId, peerPersonaId: peerId,
                peerTargetURL: peerPage
            )
        }
        XCTAssertTrue(admitted(source, sourceURL, peer, peerURL))
        XCTAssertFalse(admitted(source, sourceURL, peer, ""))
        XCTAssertFalse(admitted(peer, sourceURL, source, peerURL))
        XCTAssertFalse(admitted(source, peerURL, peer, sourceURL))
        XCTAssertFalse(admitted(source, sourceURL, peer, sourceURL))
    }

    func testCrossPrincipalEnvelopePickerRequiresBoundSignupExecution() throws {
        let origin = "https://owned.example.test"
        let provisioned = String(repeating: "a", count: 32)
        let signup = String(repeating: "b", count: 32)
        let recipeId = String(repeating: "c", count: 32)
        let electionId = String(repeating: "d", count: 32)
        let executionId = String(repeating: "e", count: 32)
        let service = "owned_staging_signup"

        func envelope(
            id: String, researcher: String = "researcher", workflows: [String],
            provisionedIds: [String], signupIds: [String], recipe: String = recipeId,
            maxAccounts: Int = 2, windowDays: Int = 30
        ) throws -> FoundryAuthorizationEnvelope {
            let data = try JSONSerialization.data(withJSONObject: [
                "envelope_id": id,
                "researcher_identity": researcher,
                "target_handle": "owned-program",
                "authorized_origins": [origin],
                "allowed_workflows": workflows,
                "provisioned_persona_ids_by_origin": [origin: provisionedIds],
                "signup_persona_ids_by_origin": [origin: signupIds],
                "signup_recipe_ids_by_origin": [origin: recipe],
                "authorization_basis": "reviewed owned program",
                "disclosure_attestation": true,
                "max_accounts_per_service": maxAccounts,
                "rate_limit_window_days": windowDays,
                "legal_posture": "approved",
                "created_at": Date().timeIntervalSince1970,
                "expires_at": Date().timeIntervalSince1970 + 3600,
                "context": "approved",
            ])
            return try JSONDecoder().decode(FoundryAuthorizationEnvelope.self, from: data)
        }

        let recipeData = try JSONSerialization.data(withJSONObject: [
            "recipe_id": recipeId, "service_handle": service,
            "name": "Owned staging signup", "origin": origin,
            "step_count": 2, "challenge_count": 0,
        ])
        let recipe = try JSONDecoder().decode(FoundryRecipeSummary.self, from: recipeData)
        let target = origin + "/documents"
        let election = try envelope(
            id: electionId,
            workflows: ["behavioral_object_authorization", service],
            provisionedIds: [provisioned], signupIds: [signup]
        )
        let execution = try envelope(
            id: executionId, workflows: [service],
            provisionedIds: [], signupIds: [signup]
        )
        XCTAssertTrue(CrossPrincipalScanEnvelopeSelection.admitsElection(
            election, target: target, handle: "owned-program"
        ))
        XCTAssertEqual(CrossPrincipalScanEnvelopeSelection.selectedSignupPersonaIds(
            election: election, target: target
        ), [signup])
        XCTAssertTrue(CrossPrincipalScanEnvelopeSelection.admitsSignupExecution(
            execution, election: election, recipe: recipe,
            target: target, handle: "owned-program"
        ))
        XCTAssertFalse(CrossPrincipalScanEnvelopeSelection.admitsSignupExecution(
            election, election: election, recipe: recipe,
            target: target, handle: "owned-program"
        ))
        XCTAssertFalse(CrossPrincipalScanEnvelopeSelection.admitsSignupExecution(
            try envelope(id: executionId, researcher: "other", workflows: [service],
                         provisionedIds: [], signupIds: [signup]),
            election: election, recipe: recipe, target: target, handle: "owned-program"
        ))
        XCTAssertFalse(CrossPrincipalScanEnvelopeSelection.admitsSignupExecution(
            try envelope(id: executionId, workflows: [service],
                         provisionedIds: [], signupIds: []),
            election: election, recipe: recipe, target: target, handle: "owned-program"
        ))
        XCTAssertFalse(CrossPrincipalScanEnvelopeSelection.admitsSignupExecution(
            try envelope(id: executionId, workflows: [service],
                         provisionedIds: [], signupIds: [signup], windowDays: 7),
            election: election, recipe: recipe, target: target, handle: "owned-program"
        ))
        XCTAssertFalse(CrossPrincipalScanEnvelopeSelection.admitsSignupExecution(
            try envelope(id: executionId, workflows: [service],
                         provisionedIds: [], signupIds: [signup], maxAccounts: 3),
            election: election, recipe: recipe, target: target, handle: "owned-program"
        ))
        XCTAssertFalse(CrossPrincipalScanEnvelopeSelection.admitsSignupExecution(
            execution, election: election, recipe: recipe,
            target: "https://other.example.test/documents", handle: "owned-program"
        ))
    }

    func testScanStartUsesTargetAccountProfileWithoutManualProgramHandle() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [ScanStartCaptureProtocol.self]
        let client = SentinelAPIClient(
            baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
            session: URLSession(configuration: configuration)
        )
        try await client.startScan(
            target: "https://owned.example.test/documents", mode: "bug_bounty",
            accountFlow: true
        )
        let selected = try XCTUnwrap(ScanStartCaptureProtocol.lastJSON())
        XCTAssertEqual(selected["account_flow"] as? Bool, true)
        for key in ["bounty_handle", "bounty_json", "personas", "behavioral_one_click",
                    "h1_scope_review_envelope_id", "authorization_envelope_id",
                    "signup_execution_envelope_id"] {
            XCTAssertNil(selected[key])
        }
        try await client.startScan(target: "https://owned.example.test", mode: "standard")
        XCTAssertNil(try XCTUnwrap(ScanStartCaptureProtocol.lastJSON())["account_flow"])
    }

    func testTargetAccountFlowRejectsConflictingManualInputsBeforeDispatch() throws {
        func body(
            mode: String = "bug_bounty", personas: [[String: Any]]? = nil,
            bountyJSON: [String: Any]? = nil, scopeEnvelope: String? = nil,
            electionEnvelope: String? = nil, signupEnvelope: String? = nil,
            behavioral: BehavioralOneClickProfile? = nil
        ) throws -> [String: Any] {
            try SentinelAPIClient.scanStartBody(
                target: "https://owned.example.test", modules: [], mode: mode,
                personas: personas, oob: nil, scope: nil, scopeStrict: false,
                bountyHandle: nil, bountyJSON: bountyJSON,
                h1ScopeReviewEnvelopeId: scopeEnvelope,
                authorizationEnvelopeId: electionEnvelope,
                signupExecutionEnvelopeId: signupEnvelope,
                identityHeaders: nil, behavioralOneClick: behavioral, accountFlow: true
            )
        }
        XCTAssertThrowsError(try body(mode: "standard"))
        XCTAssertThrowsError(try body(personas: [["vault_persona_id": "owned"]]))
        XCTAssertThrowsError(try body(bountyJSON: ["handle": "owned-program"]))
        XCTAssertThrowsError(try body(scopeEnvelope: String(repeating: "a", count: 32)))
        XCTAssertThrowsError(try body(electionEnvelope: String(repeating: "b", count: 32)))
        XCTAssertThrowsError(try body(signupEnvelope: String(repeating: "c", count: 32)))
        XCTAssertThrowsError(try body(behavioral: BehavioralOneClickProfile(
            mode: .anonymousPassive, completion: .behavioralPhaseOnly,
            envelopeId: String(repeating: "d", count: 32)
        )))
        XCTAssertEqual(try body()["account_flow"] as? Bool, true)
    }

    func testScanStartSendsElectionAndSignupExecutionOnlyWhenSelected() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [ScanStartCaptureProtocol.self]
        let client = SentinelAPIClient(
            baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
            session: URLSession(configuration: configuration)
        )
        try await client.startScan(
            target: "https://owned.example.test/documents", mode: "bug_bounty",
            bountyHandle: "owned-program",
            authorizationEnvelopeId: String(repeating: "a", count: 32),
            signupExecutionEnvelopeId: String(repeating: "b", count: 32)
        )
        let selected = try XCTUnwrap(ScanStartCaptureProtocol.lastJSON())
        XCTAssertEqual(selected["authorization_envelope_id"] as? String,
                       String(repeating: "a", count: 32))
        XCTAssertEqual(selected["signup_execution_envelope_id"] as? String,
                       String(repeating: "b", count: 32))
        XCTAssertNil(selected["h1_scope_review_envelope_id"])

        try await client.startScan(target: "https://owned.example.test", mode: "standard")
        let ordinary = try XCTUnwrap(ScanStartCaptureProtocol.lastJSON())
        XCTAssertNil(ordinary["authorization_envelope_id"])
        XCTAssertNil(ordinary["signup_execution_envelope_id"])
    }

    func testScanStartSendsSignedH1PeerURL() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [ScanStartCaptureProtocol.self]
        let client = SentinelAPIClient(
            baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
            session: URLSession(configuration: configuration)
        )
        let peerURL = "https://dashboard.doppler.com/workplace/22222222222222222222/getting-started"
        try await client.startScan(
            target: "https://dashboard.doppler.com/workplace/11111111111111111111/getting-started",
            mode: "bug_bounty", bountyHandle: "doppler",
            behavioralOneClick: BehavioralOneClickProfile(
                mode: .h1DerivedArtifactCapture, completion: .behavioralPhaseOnly,
                envelopeId: String(repeating: "c", count: 32),
                sourcePersonaId: String(repeating: "a", count: 32),
                peerPersonaId: String(repeating: "b", count: 32),
                peerTargetURL: peerURL
            )
        )
        let body = try XCTUnwrap(ScanStartCaptureProtocol.lastJSON())
        let profile = try XCTUnwrap(body["behavioral_one_click"] as? [String: Any])
        XCTAssertEqual(profile["peer_target_url"] as? String, peerURL)
        XCTAssertNil(body["authorization_envelope_id"])
        XCTAssertNil(body["signup_execution_envelope_id"])
    }

    func testAccountlessScanSelectionRequiresExactAuthorityAndTarget() throws {
        func envelope(
            id: String = String(repeating: "a", count: 32),
            handle: String, origin: String, workflows: [String]
        ) throws -> FoundryAuthorizationEnvelope {
            let data = try JSONSerialization.data(withJSONObject: [
                "envelope_id": id,
                "researcher_identity": "researcher",
                "target_handle": handle,
                "authorized_origins": [origin],
                "allowed_workflows": workflows,
                "authorization_basis": "reviewed owned experiment",
                "disclosure_attestation": true,
                "max_accounts_per_service": 1,
                "legal_posture": "approved",
                "created_at": Date().timeIntervalSince1970,
                "expires_at": Date().timeIntervalSince1970 + 3600,
                "context": "approved",
            ])
            return try JSONDecoder().decode(FoundryAuthorizationEnvelope.self, from: data)
        }

        let share = try envelope(
            handle: "doppler", origin: AccountlessScanSelection.shareOrigin,
            workflows: AccountlessScanSelection.requiredWorkflows(for: .h1DopplerShare)
        )
        func shareProfile(
            target: String = AccountlessScanSelection.shareTarget,
            handle: String = "doppler", scope: [String] = [],
            hasBountyJSON: Bool = false,
            selected: FoundryAuthorizationEnvelope? = nil,
            expectedId: String? = nil, headerName: String? = nil
        ) -> BehavioralOneClickProfile? {
            AccountlessScanSelection.profile(
                mode: .h1DopplerShare, target: target, handle: handle,
                hasBountyJSON: hasBountyJSON, manualScope: scope,
                envelope: selected ?? share, expectedEnvelopeId: expectedId,
                identityHeaderName: headerName
            )
        }
        let admittedShare = try XCTUnwrap(shareProfile(expectedId: share.envelopeId))
        XCTAssertEqual(admittedShare.completion, .behavioralPhaseOnly)
        XCTAssertNil(admittedShare.sourcePersonaId)
        XCTAssertNil(admittedShare.peerPersonaId)
        XCTAssertEqual(
            AccountlessScanSelection.effectiveScope(
                for: .h1DopplerShare, manualScope: []
            ), []
        )
        XCTAssertNil(shareProfile(target: "https://share.doppler.com"))
        XCTAssertNil(shareProfile(target: "https://share.doppler.com/private"))
        XCTAssertNil(shareProfile(handle: "other"))
        XCTAssertNil(shareProfile(scope: ["https://share.doppler.com/private"]))
        XCTAssertNil(shareProfile(hasBountyJSON: true))
        XCTAssertNotNil(shareProfile(headerName: "X-HackerOne-Research"))
        XCTAssertNil(shareProfile(headerName: "X-Bug-Bounty"))
        XCTAssertNil(shareProfile(expectedId: String(repeating: "b", count: 32)))
        let incompleteShare = try envelope(
            handle: "doppler", origin: AccountlessScanSelection.shareOrigin,
            workflows: [AccountlessScanSelection.shareCreateWorkflow]
        )
        XCTAssertNil(shareProfile(selected: incompleteShare))

        let val = try envelope(
            handle: "owned-val", origin: AccountlessScanSelection.valOrigin,
            workflows: AccountlessScanSelection.requiredWorkflows(for: .valS26Race)
        )
        func valProfile(
            target: String = AccountlessScanSelection.valTarget,
            handle: String = "", scope: [String] = [],
            selected: FoundryAuthorizationEnvelope? = nil
        ) -> BehavioralOneClickProfile? {
            AccountlessScanSelection.profile(
                mode: .valS26Race, target: target, handle: handle,
                hasBountyJSON: false, manualScope: scope,
                envelope: selected ?? val
            )
        }
        let admittedVal = try XCTUnwrap(valProfile())
        XCTAssertEqual(admittedVal.completion, .behavioralPhaseOnly)
        XCTAssertNil(admittedVal.sourcePersonaId)
        XCTAssertNil(admittedVal.peerPersonaId)
        XCTAssertEqual(
            AccountlessScanSelection.effectiveScope(for: .valS26Race, manualScope: []),
            [AccountlessScanSelection.valOrigin]
        )
        XCTAssertNil(valProfile(target: AccountlessScanSelection.valOrigin))
        XCTAssertNil(valProfile(handle: "doppler"))
        XCTAssertNil(valProfile(scope: ["https://app.sentinel-lab.test:8443/api/"]))
        let incompleteVal = try envelope(
            handle: "owned-val", origin: AccountlessScanSelection.valOrigin,
            workflows: [AccountlessScanSelection.valRaceWorkflow]
        )
        XCTAssertNil(valProfile(selected: incompleteVal))
        XCTAssertTrue(BehavioralOneClickMode.h1DopplerShare.isBoundedAccountless)
        XCTAssertTrue(BehavioralOneClickMode.valS26Race.isBoundedAccountless)
        XCTAssertFalse(BehavioralOneClickMode.pairedPersona.isBoundedAccountless)
    }

    func testAccountlessScanPayloadsArePhaseOnly() throws {
        let envelopeId = String(repeating: "c", count: 32)
        func body(
            mode: BehavioralOneClickMode, target: String, scope: [String]?,
            handle: String?, headers: [String: String]?
        ) throws -> [String: Any] {
            try SentinelAPIClient.scanStartBody(
                target: target, modules: ["stale-tool"], mode: "bug_bounty",
                personas: [["name": "stale-persona"]], oob: ["stale": true],
                scope: scope, scopeStrict: false, bountyHandle: handle,
                bountyJSON: nil, h1ScopeReviewEnvelopeId: nil,
                authorizationEnvelopeId: nil, signupExecutionEnvelopeId: nil,
                identityHeaders: headers,
                behavioralOneClick: BehavioralOneClickProfile(
                    mode: mode, completion: .behavioralPhaseOnly,
                    envelopeId: envelopeId
                )
            )
        }
        let share = try body(
            mode: .h1DopplerShare, target: AccountlessScanSelection.shareTarget,
            scope: nil, handle: "doppler",
            headers: ["X-HackerOne-Research": "owned-researcher"]
        )
        let val = try body(
            mode: .valS26Race, target: AccountlessScanSelection.valTarget,
            scope: [AccountlessScanSelection.valOrigin], handle: nil,
            headers: ["X-Bug-Bounty": "stale-researcher"]
        )
        for (mode, request) in [
            (BehavioralOneClickMode.h1DopplerShare, share),
            (.valS26Race, val),
        ] {
            let profile = try XCTUnwrap(request["behavioral_one_click"] as? [String: Any])
            XCTAssertEqual(profile.count, 3)
            XCTAssertEqual(profile["mode"] as? String, mode.rawValue)
            XCTAssertEqual(profile["completion"] as? String, "behavioral_phase_only")
            XCTAssertEqual(profile["envelope_id"] as? String, envelopeId)
            XCTAssertNil(profile["source_persona_id"])
            XCTAssertNil(profile["peer_persona_id"])
            XCTAssertEqual(request["force"] as? Bool, false)
            XCTAssertEqual(request["scope_strict"] as? Bool, true)
            XCTAssertNil(request["modules"])
            XCTAssertNil(request["personas"])
            XCTAssertNil(request["oob"])
            XCTAssertNil(SentinelAPIClient.boundedAccountlessPayload(
                BehavioralOneClickProfile(
                    mode: mode, completion: .continueScan,
                    envelopeId: envelopeId
                )
            ))
            XCTAssertNil(SentinelAPIClient.boundedAccountlessPayload(
                BehavioralOneClickProfile(
                    mode: mode, completion: .behavioralPhaseOnly,
                    envelopeId: envelopeId,
                    sourcePersonaId: String(repeating: "d", count: 32)
                )
            ))
        }
        XCTAssertNil(share["scope"])
        XCTAssertEqual(share["identity_headers"] as? [String: String],
                       ["X-HackerOne-Research": "owned-researcher"])
        XCTAssertEqual(val["scope"] as? [String], [AccountlessScanSelection.valOrigin])
        XCTAssertNil(val["identity_headers"])
        XCTAssertThrowsError(try body(
            mode: .h1DopplerShare, target: AccountlessScanSelection.shareTarget,
            scope: nil, handle: "doppler",
            headers: ["X-Bug-Bounty": "stale-researcher"]
        ))
        let ordinary = try SentinelAPIClient.scanStartBody(
            target: "https://example.test", modules: ["ordinary-tool"],
            mode: "standard", personas: nil, oob: nil, scope: nil,
            scopeStrict: true, bountyHandle: nil, bountyJSON: nil,
            h1ScopeReviewEnvelopeId: nil, authorizationEnvelopeId: nil,
            signupExecutionEnvelopeId: nil, identityHeaders: nil,
            behavioralOneClick: nil
        )
        XCTAssertEqual(ordinary["force"] as? Bool, true)
        XCTAssertEqual(ordinary["modules"] as? [String], ["ordinary-tool"])
        XCTAssertNil(ordinary["scope_strict"])
    }

    func testFoundryClientSignsExactH1AccountURLs() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [FoundryEnvelopeCaptureProtocol.self]
        let client = FoundryAPIClient(
            baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
            session: URLSession(configuration: configuration)
        )
        let origin = "https://dashboard.doppler.com"
        let source = String(repeating: "a", count: 32)
        let peer = String(repeating: "b", count: 32)
        let sourceURL = origin + "/workplace/11111111111111111111/getting-started"
        let peerURL = origin + "/workplace/22222222222222222222/getting-started"
        let urls = [origin: [source: sourceURL, peer: peerURL]]
        let envelope = try await client.createAuthorizationEnvelope(
            researcherIdentity: "researcher", targetHandle: "doppler",
            authorizedOrigins: [origin], authorizationBasis: "reviewed H1 scope",
            allowedWorkflows: ["behavioral_object_authorization"],
            signupPersonaIdsByOrigin: [origin: [source, peer]],
            signupRecipeIdsByOriginAndPersona: [
                origin: [source: String(repeating: "c", count: 32),
                         peer: String(repeating: "d", count: 32)]
            ],
            h1CaptureURLsByOriginAndPersona: urls,
            disclosureAttestation: true, maxAccountsPerService: 3
        )
        let body = try XCTUnwrap(FoundryEnvelopeCaptureProtocol.lastJSON())
        let exact = try XCTUnwrap(body["h1_capture_urls_by_origin_and_persona"]
            as? [String: [String: String]])
        XCTAssertEqual(exact, urls)
        XCTAssertTrue(envelope.bindsH1CaptureURLPair(
            sourcePersonaId: source, sourceURL: sourceURL,
            peerPersonaId: peer, peerURL: peerURL
        ))
    }

    func testBlockedSignupJobIsVisibleFromResultsAndLiveStatus() throws {
        let jobId = String(repeating: "f", count: 32)
        let marker: [String: Any] = [
            "status": "blocked",
            "reason": "signup_account_verification_pending",
            "signup_job_id": jobId,
        ]
        let results = try JSONDecoder().decode(
            SentinelResults.self,
            from: JSONSerialization.data(withJSONObject: ["cross_principal_election": marker])
        )
        XCTAssertEqual(results.crossPrincipalElection?.pendingSignupJobId, jobId)
        let live = try JSONDecoder().decode(
            ScanStateDTO.self,
            from: JSONSerialization.data(withJSONObject: ["cross_principal_election": marker])
        )
        XCTAssertEqual(live.crossPrincipalElection?.pendingSignupJobId, jobId)

        let otherBlock = try JSONDecoder().decode(
            CrossPrincipalElectionStatus.self,
            from: JSONSerialization.data(withJSONObject: [
                "status": "blocked", "reason": "signup_admission_failed",
                "signup_job_id": jobId,
            ])
        )
        XCTAssertNil(otherBlock.pendingSignupJobId)

        let attemptId = String(repeating: "a", count: 32)
        let recovery = try JSONDecoder().decode(
            CrossPrincipalElectionStatus.self,
            from: JSONSerialization.data(withJSONObject: [
                "status": "blocked",
                "reason": "h1_signup_attempt_recovery_required",
                "signup_attempt_id": attemptId,
            ])
        )
        XCTAssertEqual(recovery.pendingRecoveryAttemptId, attemptId)
        XCTAssertNil(otherBlock.pendingRecoveryAttemptId)
    }

    func testH1LeadHandoffKeepsExactSourceRefsWithoutExecutionAuthority() throws {
        let data = Data("""
        {
          "status": "analyzed",
          "capture_ref": "native_ordered_capture:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "lead_manifest_digest": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
          "candidate_count": 1,
          "candidates": [{
            "candidate_id": "artifact_lineage_candidate:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "required_source_refs": ["source_ref:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"]
          }],
          "executable": false,
          "finding_authority": false,
          "promotion_authority": false
        }
        """.utf8)
        let lineage = try JSONDecoder().decode(NativeArtifactLineageSummary.self, from: data)
        let lead = try XCTUnwrap(H1ArtifactLeadHandoff(
            lineage: lineage, lead: lineage.candidates[0],
            sourceScanTarget: "https://research.example.test/discovery",
            sourceScanId: "00000000-0000-4000-8000-000000000001"
        ))
        XCTAssertEqual(lead.sourceScanId, "00000000-0000-4000-8000-000000000001")
        XCTAssertEqual(lead.leadManifestDigest, lineage.leadManifestDigest)
        XCTAssertEqual(lead.sourceCaptureRef, lineage.captureRef)
        XCTAssertEqual(lead.sourceCandidateId, lineage.candidates[0].candidateId)
        XCTAssertEqual(lead.originalScanLead.requestBody["scan_id"], lead.sourceScanId)
        XCTAssertEqual(lead.originalScanLead.requestBody["capture_ref"], lead.sourceCaptureRef)
        XCTAssertEqual(lead.originalScanLead.requestBody["candidate_id"], lead.sourceCandidateId)
        XCTAssertEqual(lead.requiredSourceRefs, lineage.candidates[0].requiredSourceRefs)
        XCTAssertEqual(lead.sourceOrigin, "https://research.example.test")
        XCTAssertTrue(lead.acceptsIdentityURL("https://research.example.test/api/me"))
        XCTAssertFalse(lead.acceptsIdentityURL("https://other.example.test/api/me"))
        XCTAssertFalse(lead.acceptsIdentityURL("http://research.example.test/api/me"))

        let unrelated = try JSONDecoder().decode(NativeArtifactLeadSummary.self, from: Data("""
        {"candidate_id":"artifact_lineage_candidate:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}
        """.utf8))
        XCTAssertNil(H1ArtifactLeadHandoff(
            lineage: lineage, lead: unrelated,
            sourceScanTarget: "https://research.example.test/discovery",
            sourceScanId: lead.sourceScanId
        ))
        XCTAssertNil(H1ArtifactLeadHandoff(
            lineage: lineage, lead: lineage.candidates[0],
            sourceScanTarget: lead.sourceScanTarget,
            sourceScanId: "not-a-scan-id"
        ))
    }

    private func initialDiscoverySource(overrides: [String: Any] = [:]) throws -> H1InitialDiscoveryHandoff? {
        var payload: [String: Any] = [
            "status": "completed_no_finding", "receipt_state": "completed",
            "receipt_reused": false, "receipt_id": "behavioral-" + String(repeating: "1", count: 64),
            "native_artifact_lineage": [
                "status": "analyzed", "capture_ref": "native_ordered_capture:" + String(repeating: "2", count: 64),
                "candidate_count": 0, "candidates": [], "executable": false,
                "finding_authority": false, "promotion_authority": false,
            ],
        ]
        payload.merge(overrides) { _, new in new }
        let summary = try JSONDecoder().decode(BehavioralOneClickPhaseSummary.self,
            from: JSONSerialization.data(withJSONObject: payload))
        return H1InitialDiscoveryHandoff(summary: summary,
            scanId: "00000000-0000-4000-8000-000000000001", target: "https://research.example.test/home")
    }

    private var accountResearchContext: [String: String] {
        [
            "mode": "h1_derived_artifact_capture", "program_handle": "owned_program",
            "origin": "https://research.example.test",
            "identity_url": "https://research.example.test/api/me",
            "email_pointer": "/email", "auth_mode": "cookie_only",
            "envelope_id": String(repeating: "a", count: 32),
            "source_persona_id": String(repeating: "b", count: 32),
            "peer_persona_id": String(repeating: "c", count: 32),
        ]
    }

    func testH1AccountResearchHandoffCarriesAcquiredPairAndIdentity() throws {
        let source = try XCTUnwrap(initialDiscoverySource(overrides: [
            "profile_mode": "h1_derived_artifact_capture",
            "account_flow_research": accountResearchContext,
        ]))
        let accounts = try XCTUnwrap(source.accountResearch)
        XCTAssertEqual(accounts.programHandle, "owned_program")
        XCTAssertEqual(accounts.envelopeId, String(repeating: "a", count: 32))
        XCTAssertEqual(accounts.sourcePersonaId, String(repeating: "b", count: 32))
        XCTAssertEqual(accounts.peerPersonaId, String(repeating: "c", count: 32))
        XCTAssertEqual(accounts.identityURL, "https://research.example.test/api/me")
        XCTAssertEqual(accounts.emailPointer, "/email")
        XCTAssertEqual(accounts.authMode, "cookie_only")
        XCTAssertNil(try initialDiscoverySource()?.accountResearch)
    }

    func testH1AccountResearchHandoffRejectsUnboundOrMalformedContext() throws {
        for (key, value) in [
            ("mode", "derived_artifact_capture"),
            ("origin", "https://other.example.test"),
            ("identity_url", "https://other.example.test/api/me"),
            ("identity_url", "https://research.example.test/api/me?unreviewed=1"),
            ("peer_persona_id", String(repeating: "b", count: 32)),
            ("source_persona_id", "unbound-persona"),
            ("envelope_id", "unbound-envelope"),
            ("program_handle", "wrong program"),
            ("auth_mode", "unreviewed-auth"),
            ("email_pointer", "email"),
        ] {
            var context = accountResearchContext
            context[key] = value
            XCTAssertNil(try initialDiscoverySource(overrides: [
                "profile_mode": "h1_derived_artifact_capture",
                "account_flow_research": context,
            ]), "Accepted invalid \(key)")
        }
        XCTAssertNil(try initialDiscoverySource(overrides: [
            "profile_mode": "derived_artifact_capture",
            "account_flow_research": accountResearchContext,
        ]))
    }

    func testH1InitialDiscoveryRequiresCompletedUnusedZeroLeadScan() throws {
        let source = try XCTUnwrap(initialDiscoverySource())
        XCTAssertEqual(source.sourceScanTarget, "https://research.example.test/home")
        XCTAssertNil(try initialDiscoverySource(overrides: ["receipt_reused": true]))
        XCTAssertNil(try initialDiscoverySource(overrides: ["receipt_state": "started"]))
        XCTAssertNil(try initialDiscoverySource(overrides: ["status": "confirmed_finding"]))
        XCTAssertNil(try initialDiscoverySource(overrides: ["native_artifact_lineage": [
            "status": "analyzed", "candidate_count": 1,
            "candidates": [["candidate_id": "artifact_lineage_candidate:unexpected"]],
            "executable": false, "finding_authority": false, "promotion_authority": false,
        ]]))
    }

    func testH1InitialDiscoveryRetainsSeparateLeadAndCleanupBinding() throws {
        let source = try XCTUnwrap(initialDiscoverySource(overrides: [
            "profile_mode": "h1_derived_artifact_capture",
            "account_flow_research": accountResearchContext,
        ]))
        let envelope = String(repeating: "e", count: 32)
        let capture = "native_ordered_capture:" + String(repeating: "a", count: 64)
        let candidate = "artifact_lineage_candidate:" + String(repeating: "b", count: 64)
        var payload: [String: Any] = [
            "status": "retained_complete_discovery", "capture_role": "initial_scan_lead",
            "source_scan_id": source.sourceScanId, "source_scan_envelope_id": envelope,
            "capture_ref": capture, "candidate_id": candidate,
            "original_scan_lead": ["scan_id": source.sourceScanId, "capture_ref": capture, "candidate_id": candidate],
            "lead_manifest_digest": String(repeating: "d", count: 64),
            "witness_receipt_id": "behavioral-" + String(repeating: "c", count: 64),
            "cleanup_obligation_ref": "h1_cleanup_obligation:initial",
            "owned_cleanup_required_if_abandoned": true,
            "finding_authority": false, "promotion_authority": false,
        ]
        func decode() throws -> H1GuidedCaptureResult {
            try JSONDecoder().decode(H1GuidedCaptureResult.self,
                from: JSONSerialization.data(withJSONObject: payload))
        }
        let lead = try XCTUnwrap(source.retainedLead(decode(), envelopeId: envelope))
        XCTAssertTrue(lead.isGuidedInitialLead)
        XCTAssertEqual(lead.sourceScanId, source.sourceScanId)
        XCTAssertEqual(lead.sourceCaptureRef, capture)
        XCTAssertEqual(lead.accountResearch, source.accountResearch)
        XCTAssertNil(try source.retainedLead(decode(), envelopeId: String(repeating: "f", count: 32)))
        payload["finding_authority"] = true
        XCTAssertNil(try source.retainedLead(decode(), envelopeId: envelope))
        payload["finding_authority"] = false
        payload.removeValue(forKey: "cleanup_obligation_ref")
        XCTAssertNil(try source.retainedLead(decode(), envelopeId: envelope))

        let saved: [String: Any] = [
            "session_id": source.sourceScanId, "status": "lead_retained",
            "finding_authority": false, "promotion_authority": false,
            "leads": [["scan_id": source.sourceScanId, "capture_ref": capture,
                "candidate_id": candidate, "lead_manifest_digest": String(repeating: "d", count: 64),
                "witness_receipt_id": "behavioral-guided", "cleanup_obligation_ref": "cleanup:initial"]],
            "cleanup_obligation": ["source_scan_id": source.sourceScanId,
                "obligation_ref": "cleanup:initial", "state": "open"],
        ]
        let restored = try JSONDecoder().decode(H1GuidedScanLeads.self,
            from: JSONSerialization.data(withJSONObject: saved))
        XCTAssertEqual(source.retainedLead(restored), lead)
        XCTAssertEqual(restored.cleanupObligation?.state, "open")
    }

    func testFoundryClientStartsInitialDiscoveryWithOriginalScanAuthority() async throws {
        H1ContinuityCaptureProtocol.reset()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1ContinuityCaptureProtocol.self]
        let client = FoundryAPIClient(baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
                                     session: URLSession(configuration: configuration))
        let source = try XCTUnwrap(initialDiscoverySource())
        let originalEnvelope = String(repeating: "a", count: 32)
        let progress = try await client.startH1GuidedCapture(
            envelopeId: String(repeating: "b", count: 32), programHandle: "owned_program",
            identityURL: "https://research.example.test/api/me", ownerPersonaId: "owner",
            memberPersonaId: "member", captureRole: .initialScanLead,
            sourceScanId: source.sourceScanId, sourceScanEnvelopeId: originalEnvelope,
            sourcePeerTargetURL: "https://research.example.test/member"
        )
        XCTAssertTrue(source.accepts(progress, envelopeId: originalEnvelope))
        let body = try XCTUnwrap(H1ContinuityCaptureProtocol.capturedJSON().first)
        XCTAssertEqual(body["source_scan_id"] as? String, source.sourceScanId)
        XCTAssertEqual(body["source_scan_envelope_id"] as? String, originalEnvelope)
        XCTAssertEqual(body["source_peer_target_url"] as? String, "https://research.example.test/member")
        XCTAssertNil(body["original_scan_lead"])
    }

    func testH1InitialRetirementRequiresValidatedReceiptAndIndependentProof() throws {
        let source = try XCTUnwrap(initialDiscoverySource())
        let receipt = "behavioral-" + String(repeating: "c", count: 64)
        let capture = "native_ordered_capture:" + String(repeating: "a", count: 64)
        let candidate = "artifact_lineage_candidate:" + String(repeating: "b", count: 64)
        let manifest = String(repeating: "d", count: 64)
        let obligation: [String: Any] = [
            "source_scan_id": source.sourceScanId, "obligation_ref": "cleanup:initial",
            "state": "verified", "retirement_receipt_id": receipt, "verified_receipt_id": receipt,
        ]
        var proof: [String: Any] = [
            "source_scan_id": source.sourceScanId, "obligation_ref": "cleanup:initial",
            "state": "verified", "cleanup_verified": true, "capture_ref": capture,
            "candidate_id": candidate, "verified_receipt_id": receipt, "manifest_digest": manifest,
            "capture_digest": "capture_set:" + String(repeating: "e", count: 64),
            "phase_refs": (1...3).map { "source_ref:" + String(repeating: String($0), count: 64) },
        ]
        var saved: [String: Any] = [
            "session_id": source.sourceScanId, "status": "lead_retained",
            "finding_authority": false, "promotion_authority": false,
            "leads": [["scan_id": source.sourceScanId, "capture_ref": capture,
                "candidate_id": candidate, "lead_manifest_digest": manifest,
                "witness_receipt_id": "behavioral-guided", "cleanup_obligation_ref": "cleanup:initial"]],
            "cleanup_obligation": obligation,
        ]
        func decode() throws -> H1GuidedScanLeads {
            try JSONDecoder().decode(H1GuidedScanLeads.self, from: JSONSerialization.data(withJSONObject: saved))
        }
        XCTAssertNil(try source.verifiedRetirement(decode()), "A verified state alone is not proof")
        saved["cleanup_verification"] = proof
        XCTAssertEqual(try source.verifiedRetirement(decode())?.verifiedReceiptId, receipt)
        let original = proof
        for (key, invalid) in [
            ("source_scan_id", "00000000-0000-4000-8000-000000000002"),
            ("capture_ref", "native_ordered_capture:" + String(repeating: "f", count: 64)),
            ("candidate_id", "artifact_lineage_candidate:" + String(repeating: "f", count: 64)),
            ("verified_receipt_id", "behavioral-" + String(repeating: "f", count: 64)),
            ("manifest_digest", String(repeating: "f", count: 64)),
        ] {
            proof = original
            proof[key] = invalid
            saved["cleanup_verification"] = proof
            XCTAssertNil(try source.verifiedRetirement(decode()), key)
        }
        proof = original
        proof["phase_refs"] = Array(repeating: "source_ref:" + String(repeating: "1", count: 64), count: 3)
        saved["cleanup_verification"] = proof
        XCTAssertNil(try source.verifiedRetirement(decode()), "Independent phase references cannot be duplicates")
        saved["cleanup_verification"] = original
        saved["promotion_authority"] = true
        XCTAssertNil(try source.verifiedRetirement(decode()))
    }

    func testH1InitialRetirementSelectionRejectsWrongTypesAndUnresolvedPaths() throws {
        XCTAssertThrowsError(try H1InitialRetirementSelection.validatedObject(from: H1InitialRetirementSelection.template))
        let resolved = H1InitialRetirementSelection.template.replacingOccurrences(of: "/replace-me", with: "/id")
        var selection = try H1InitialRetirementSelection.validatedObject(from: resolved)
        XCTAssertEqual(selection.count, 9)
        selection["owner_read_resource_locator"] = ["kind": "request_json", "pointer": "/id"]
        var raw = String(decoding: try JSONSerialization.data(withJSONObject: selection), as: UTF8.self)
        XCTAssertThrowsError(try H1InitialRetirementSelection.validatedObject(from: raw))
        selection = try H1InitialRetirementSelection.validatedObject(from: resolved)
        selection["unexpected_authority"] = true
        raw = String(decoding: try JSONSerialization.data(withJSONObject: selection), as: UTF8.self)
        XCTAssertThrowsError(try H1InitialRetirementSelection.validatedObject(from: raw))
        selection.removeValue(forKey: "unexpected_authority")
        selection.removeValue(forKey: "creation_marker_locator")
        raw = String(decoding: try JSONSerialization.data(withJSONObject: selection), as: UTF8.self)
        XCTAssertThrowsError(try H1InitialRetirementSelection.validatedObject(from: raw))
    }

    func testH1InitialRetirementBindsPhasesAndRefusesRepeatedUncertainAction() throws {
        let source = try XCTUnwrap(initialDiscoverySource())
        let capture = "native_ordered_capture:" + String(repeating: "a", count: 64)
        let candidate = "artifact_lineage_candidate:" + String(repeating: "b", count: 64)
        let saved: [String: Any] = [
            "session_id": source.sourceScanId, "status": "lead_retained",
            "finding_authority": false, "promotion_authority": false,
            "leads": [["scan_id": source.sourceScanId, "capture_ref": capture,
                "candidate_id": candidate, "lead_manifest_digest": String(repeating: "d", count: 64),
                "witness_receipt_id": "behavioral-guided", "cleanup_obligation_ref": "cleanup:initial"]],
            "cleanup_obligation": ["source_scan_id": source.sourceScanId, "obligation_ref": "cleanup:initial", "state": "open"],
        ]
        let lead = try XCTUnwrap(source.retainedLead(JSONDecoder().decode(H1GuidedScanLeads.self,
            from: JSONSerialization.data(withJSONObject: saved))))
        var payload: [String: Any] = [
            "session_ref": "h1_initial_retirement_session:" + String(repeating: "a", count: 64),
            "status": "observing", "original_scan_lead": lead.originalScanLead.requestBody,
            "cleanup_obligation_ref": "cleanup:initial", "receipt_id": "behavioral-" + String(repeating: "c", count: 64),
            "phase_index": 0, "phase_label": "owner_baseline_read", "phase_live": false,
            "completed_phases": 0, "attempted_phases": 0, "complete": false,
            "cleanup_verified": false, "reconcile_available": false, "failed_attempt": false,
            "finding_authority": false, "promotion_authority": false,
        ]
        func decode() throws -> H1InitialRetirementProgress {
            try JSONDecoder().decode(H1InitialRetirementProgress.self,
                from: JSONSerialization.data(withJSONObject: payload))
        }
        let first = try decode()
        XCTAssertTrue(H1InitialRetirementBinding.accepts(first, lead: lead, obligationRef: "cleanup:initial"))
        XCTAssertTrue(H1InitialRetirementBinding.canObserve(first))
        payload["attempted_phases"] = 1
        payload["failed_attempt"] = true
        XCTAssertFalse(try H1InitialRetirementBinding.canObserve(decode()))
        payload["failed_attempt"] = false
        XCTAssertFalse(try H1InitialRetirementBinding.canObserve(decode()))
        payload["phase_index"] = 1
        payload["completed_phases"] = 1
        XCTAssertTrue(try H1InitialRetirementBinding.accepts(decode(), lead: lead,
            obligationRef: "cleanup:initial", previous: first))
        payload["receipt_id"] = "behavioral-" + String(repeating: "f", count: 64)
        XCTAssertFalse(try H1InitialRetirementBinding.accepts(decode(), lead: lead,
            obligationRef: "cleanup:initial", previous: first))
        payload["receipt_id"] = first.receiptId
        payload["promotion_authority"] = true
        XCTAssertFalse(try H1InitialRetirementBinding.accepts(decode(), lead: lead, obligationRef: "cleanup:initial"))
    }

    func testFoundryClientRetirementUsesBoundLeadAndLocalReconciliation() async throws {
        H1ContinuityCaptureProtocol.reset()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1ContinuityCaptureProtocol.self]
        let client = FoundryAPIClient(baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
                                     session: URLSession(configuration: configuration))
        let original = H1OriginalScanLead(scanId: "00000000-0000-4000-8000-000000000001",
            captureRef: "native_ordered_capture:" + String(repeating: "a", count: 64),
            candidateId: "artifact_lineage_candidate:" + String(repeating: "b", count: 64))
        let selection = try H1InitialRetirementSelection.validatedObject(from:
            H1InitialRetirementSelection.template.replacingOccurrences(of: "/replace-me", with: "/id"))
        let started = try await client.startH1InitialRetirement(
            envelopeId: String(repeating: "e", count: 32), programHandle: "owned_program",
            identityURL: "https://research.example.test/api/me", ownerPersonaId: "owner",
            memberPersonaId: "member", originalScanLead: original, selection: selection)
        XCTAssertEqual(started.originalScanLead, original)
        let sessionRef = try XCTUnwrap(started.sessionRef)
        _ = try await client.h1InitialRetirementStatus(sessionRef: sessionRef)
        let observed = try await client.observeH1InitialRetirementPhase(sessionRef: sessionRef, phaseIndex: 0, dwellSeconds: 10)
        XCTAssertEqual(observed.phaseIndex, 1)
        let finished = try await client.finishH1InitialRetirement(sessionRef: sessionRef)
        XCTAssertTrue(finished.cleanupVerified)
        let reconciled = try await client.reconcileH1InitialRetirement(sourceScanId: original.scanId, receiptId: started.receiptId)
        XCTAssertNil(reconciled.sessionRef)
        XCTAssertTrue(reconciled.complete)
        let bodies = H1ContinuityCaptureProtocol.capturedJSON()
        XCTAssertEqual(bodies.count, 5)
        XCTAssertEqual(bodies[0]["original_scan_lead"] as? [String: String], original.requestBody)
        XCTAssertEqual((bodies[0]["selection"] as? [String: Any])?.count, 9)
        XCTAssertEqual(bodies[2]["phase_index"] as? Int, 0)
        XCTAssertEqual(bodies[3]["session_ref"] as? String, sessionRef)
        XCTAssertEqual(Set(bodies[4].keys), Set(["source_scan_id", "receipt_id"]))
    }

    func testH1GuidedCancelDecodesCleanupObligation() throws {
        let data = Data("""
        {"status":"canceled", "owned_cleanup_required_if_abandoned":true, "executable":false}
        """.utf8)
        let canceled = try JSONDecoder().decode(H1GuidedCaptureCancel.self, from: data)
        XCTAssertEqual(canceled.status, "canceled")
        XCTAssertTrue(canceled.ownedCleanupRequiredIfAbandoned)
    }

    func testH1ScanBoundResponsesDecodeExactLeadAndCompletionRefs() throws {
        let source = """
        {"scan_id":"00000000-0000-4000-8000-000000000001",
         "capture_ref":"native_ordered_capture:source",
         "candidate_id":"artifact_lineage_candidate:source"}
        """
        let manifest = String(repeating: "d", count: 64)
        let secureRef = "h1_guided_completion:secure"
        let freshRef = "h1_guided_completion:fresh"
        let progress = try JSONDecoder().decode(H1GuidedCaptureProgress.self, from: Data("""
        {"session_ref":"h1_guided_artifact_session:one", "capture_role":"secure_exemplar",
         "status":"observing", "phase_index":0, "next_phase":"create_synthetic_resource",
         "next_actor":"owner", "capture_live":false, "expires_in_seconds":600,
         "owned_cleanup_required_if_abandoned":true,
         "original_scan_lead":\(source), "lead_manifest_digest":"\(manifest)"}
        """.utf8))
        XCTAssertEqual(progress.originalScanLead?.scanId, "00000000-0000-4000-8000-000000000001")
        XCTAssertEqual(progress.leadManifestDigest, manifest)

        let retained = try JSONDecoder().decode(H1GuidedCaptureResult.self, from: Data("""
        {"status":"retained_complete_discovery", "capture_role":"secure_exemplar",
         "capture_ref":"native_ordered_capture:secure", "candidate_id":"artifact_lineage_candidate:secure",
         "owned_cleanup_required_if_abandoned":true,
         "original_scan_lead":\(source), "lead_manifest_digest":"\(manifest)",
         "guided_completion_ref":"\(secureRef)"}
        """.utf8))
        XCTAssertEqual(retained.originalScanLead, progress.originalScanLead)
        XCTAssertEqual(retained.guidedCompletionRef, secureRef)

        let exemplar = try JSONDecoder().decode(H1DerivedExemplarProgress.self, from: Data("""
        {"session_ref":"h1_derived_exemplar_session:one", "status":"observing_secure_exemplar",
         "phase_index":0, "next_phase":"direct_before", "next_actor":"member",
         "capture_live":false, "expires_in_seconds":600,
         "owned_cleanup_required_if_abandoned":true,
         "original_scan_lead":\(source), "lead_manifest_digest":"\(manifest)",
         "secure_completion_ref":"\(secureRef)"}
        """.utf8))
        XCTAssertEqual(exemplar.originalScanLead, retained.originalScanLead)
        XCTAssertEqual(exemplar.secureCompletionRef, secureRef)

        let proposal = try JSONDecoder().decode(H1DerivedExemplarProposal.self, from: Data("""
        {"status":"proposed", "proposal":{"proposal_ref":"proposal:one", "limitation":"review_only"},
         "profile_ref":"derived_experiment_profile:one", "capture_ref":"native_ordered_capture:fresh",
         "candidate_id":"artifact_lineage_candidate:fresh", "review_expires_at":"2026-12-04T00:00:00Z",
         "fresh_cleanup_required_if_abandoned":true,
         "original_scan_lead":\(source), "lead_manifest_digest":"\(manifest)",
         "secure_completion_ref":"\(secureRef)", "fresh_completion_ref":"\(freshRef)"}
        """.utf8))
        XCTAssertEqual(proposal.originalScanLead, retained.originalScanLead)
        XCTAssertEqual(proposal.freshCompletionRef, freshRef)

        let reviewed = try JSONDecoder().decode(H1DerivedReviewedProfile.self, from: Data("""
        {"status":"reviewed_profile_available", "proposal_ref":"proposal:one",
         "profile_ref":"derived_experiment_profile:one", "capture_ref":"native_ordered_capture:fresh",
         "candidate_id":"artifact_lineage_candidate:fresh", "profile":{"identity_response_format":"json_email"},
         "reviewed_profile_envelope_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
         "fresh_cleanup_required_if_abandoned":true,
         "original_scan_lead":\(source), "lead_manifest_digest":"\(manifest)",
         "secure_completion_ref":"\(secureRef)", "fresh_completion_ref":"\(freshRef)",
         "profile_binding_digest":"\(String(repeating: "e", count: 64))"}
        """.utf8))
        XCTAssertEqual(reviewed.originalScanLead, proposal.originalScanLead)
        XCTAssertEqual(reviewed.profileBindingDigest, String(repeating: "e", count: 64))

        let effect = try JSONDecoder().decode(DerivedArtifactExperimentResult.self, from: Data("""
        {"receipt_id":"behavioral:spent", "receipt_state":"completed",
         "verdict":"vulnerable_stale_artifact_effect", "cleanup_verified":true,
         "canonical_promotion":{"state":"promoted", "assessment_session_id":"assessment:one"},
         "original_scan_lead":\(source), "lead_manifest_digest":"\(manifest)",
         "scan_outcome_binding":{"state":"blocked", "reason":"local_evidence_unavailable"}}
        """.utf8))
        XCTAssertEqual(effect.originalScanLead, reviewed.originalScanLead)
        XCTAssertEqual(effect.leadManifestDigest, manifest)
        XCTAssertEqual(effect.scanOutcomeBinding?.state, "blocked")
        XCTAssertTrue(effect.scanOutcomeBinding?.isValidForScanLead == true)
        XCTAssertNil(effect.scanOutcomeBinding?.outcomeRef)
    }

    func testFoundryClientSendsExactScanLeadToBothGuidedRolesAndExemplar() async throws {
        H1ContinuityCaptureProtocol.reset()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [H1ContinuityCaptureProtocol.self]
        let client = FoundryAPIClient(
            baseURL: try XCTUnwrap(URL(string: "http://localhost:8765")),
            session: URLSession(configuration: configuration)
        )
        let original = H1OriginalScanLead(
            scanId: "00000000-0000-4000-8000-000000000001",
            captureRef: "native_ordered_capture:" + String(repeating: "a", count: 64),
            candidateId: "artifact_lineage_candidate:" + String(repeating: "b", count: 64)
        )
        let envelope = String(repeating: "c", count: 32)
        let owner = String(repeating: "d", count: 32)
        let member = String(repeating: "e", count: 32)
        for role in [H1GuidedCaptureRole.secureExemplar, .vulnerableExemplar, .freshForExperiment] {
            let progress = try await client.startH1GuidedCapture(
                envelopeId: envelope, programHandle: "owned_program",
                identityURL: "https://research.example.test/api/me",
                ownerPersonaId: owner, memberPersonaId: member,
                captureRole: role, originalScanLead: original
            )
            XCTAssertEqual(progress.captureRole, role.rawValue)
            XCTAssertEqual(progress.originalScanLead, original)
        }
        let exemplar = try await client.startH1DerivedExemplar(
            envelopeId: envelope, exemplarCaptureEnvelopeId: envelope,
            programHandle: "owned_program",
            identityURL: "https://research.example.test/api/me",
            captureRef: "native_ordered_capture:" + String(repeating: "f", count: 64),
            candidateId: "artifact_lineage_candidate:" + String(repeating: "0", count: 64),
            ownerPersonaId: owner, memberPersonaId: member,
            originalScanLead: original
        )
        XCTAssertEqual(exemplar.originalScanLead, original)
        let vulnerable = try await client.startH1DerivedExemplar(
            envelopeId: envelope, exemplarCaptureEnvelopeId: envelope,
            programHandle: "owned_program",
            identityURL: "https://research.example.test/api/me",
            captureRef: "native_ordered_capture:" + String(repeating: "f", count: 64),
            candidateId: "artifact_lineage_candidate:" + String(repeating: "0", count: 64),
            ownerPersonaId: owner, memberPersonaId: member,
            exemplarKind: .vulnerableExemplar, originalScanLead: original
        )
        XCTAssertEqual(vulnerable.vulnerableCompletionRef,
                       "h1_guided_completion:" + String(repeating: "e", count: 64))
        XCTAssertNil(vulnerable.secureCompletionRef)
        let bodies = H1ContinuityCaptureProtocol.capturedJSON()
        XCTAssertEqual(bodies.count, 5)
        XCTAssertEqual(bodies.map { $0["original_scan_lead"] as? [String: String] },
                       Array(repeating: original.requestBody, count: 5))
        XCTAssertEqual(bodies[0]["capture_role"] as? String, "secure_exemplar")
        XCTAssertEqual(bodies[1]["capture_role"] as? String, "vulnerable_exemplar")
        XCTAssertEqual(bodies[2]["capture_role"] as? String, "fresh_for_experiment")
        XCTAssertEqual(bodies[3]["exemplar_kind"] as? String, "secure_exemplar")
        XCTAssertEqual(bodies[4]["exemplar_kind"] as? String, "vulnerable_exemplar")
        XCTAssertEqual(bodies[3]["exemplar_capture_ref"] as? String,
                       "native_ordered_capture:" + String(repeating: "f", count: 64))
    }

    func testH1GuidedTerminalFinishShowsExactCleanupRefsAndNoRetry() {
        let body = """
        {"detail":{"status":"terminal_finish_refused", "reason":"h1_guided_private_capture_unavailable",
         "session_ref":"h1_guided_session:one", "capture_ref":"native_ordered_capture:one",
         "candidate_id":"artifact_lineage_candidate:one", "cleanup_obligation_ref":"h1_owned_cleanup:one",
         "owner_persona_id":"owner", "capture_retained":false,
         "manual_owner_cleanup_required":true}}
        """
        let terminal = H1GuidedFinishFailure.message(
            for: FoundryAPIError.httpError(code: 409, message: body),
            capture: "Fresh capture"
        )
        XCTAssertTrue(terminal.contains("Do not retry this finish"))
        XCTAssertTrue(terminal.contains("retained at finish attempt: no"))
        XCTAssertTrue(terminal.contains("h1_guided_session:one"))
        XCTAssertTrue(terminal.contains("native_ordered_capture:one"))
        XCTAssertTrue(terminal.contains("artifact_lineage_candidate:one"))
        XCTAssertTrue(terminal.contains("h1_owned_cleanup:one"))
        XCTAssertTrue(terminal.contains("Use owner to retire"))

        let uncertain = H1GuidedFinishFailure.message(
            for: FoundryAPIError.networkError("timeout"), capture: "Secure capture"
        )
        XCTAssertTrue(uncertain.contains("outcome may be uncertain"))
        XCTAssertTrue(uncertain.contains("Do not retry this finish"))
        XCTAssertTrue(uncertain.contains("Cancel the session if possible"))
    }

    func testH1ExemplarSelectionRequiresCompleteResolvedFields() throws {
        XCTAssertThrowsError(try H1ExemplarSelection.validatedObject(
            from: H1ExemplarSelection.template
        ))
        let resolved = H1ExemplarSelection.template.replacingOccurrences(
            of: "/replace-me", with: "/body"
        )
        let selected = try H1ExemplarSelection.validatedObject(from: resolved)
        XCTAssertEqual(selected.count, 14)
        XCTAssertEqual(
            (selected["creation_marker_locator"] as? [String: String])?["kind"],
            "request_json"
        )
        var missing = selected
        missing.removeValue(forKey: "denial_pointer")
        let missingJSON = try XCTUnwrap(String(data: JSONSerialization.data(
            withJSONObject: missing
        ), encoding: .utf8))
        XCTAssertThrowsError(try H1ExemplarSelection.validatedObject(from: missingJSON))
        var extra = selected
        extra["raw_records"] = []
        let extraJSON = try XCTUnwrap(String(data: JSONSerialization.data(
            withJSONObject: extra
        ), encoding: .utf8))
        XCTAssertThrowsError(try H1ExemplarSelection.validatedObject(from: extraJSON))
    }

    func testH1ExemplarDTOsKeepProposalSeparateFromReviewedProfile() throws {
        let progress = try JSONDecoder().decode(H1DerivedExemplarProgress.self, from: Data("""
        {"session_ref":"h1_derived_exemplar_session:abc", "status":"ready_for_fresh_capture", "phase_index":6, "next_phase":null, "next_actor":null, "capture_live":false, "expires_in_seconds":300, "owned_cleanup_required_if_abandoned":true, "executable":false}
        """.utf8))
        XCTAssertEqual(progress.phaseIndex, 6)
        XCTAssertTrue(progress.ownedCleanupRequiredIfAbandoned)

        let proposal = try JSONDecoder().decode(H1DerivedExemplarProposal.self, from: Data("""
        {"status":"proposed", "proposal":{"proposal_ref":"derived_exemplar_profile_proposal:abc", "limitation":"secure_revocation_exemplar_only"}, "profile_ref":"derived_experiment_profile:def", "capture_ref":"native_ordered_capture:ghi", "candidate_id":"artifact_lineage_candidate:jkl", "review_expires_at":"2026-12-04T00:00:00Z", "fresh_cleanup_required_if_abandoned":true, "durable_cleanup_obligation_bound":false, "executable":false}
        """.utf8))
        XCTAssertEqual(proposal.proposal.proposalRef, "derived_exemplar_profile_proposal:abc")
        XCTAssertTrue(proposal.freshCleanupRequiredIfAbandoned)
        XCTAssertEqual(proposal.durableCleanupObligationBound, false)

        let released = try JSONDecoder().decode(H1DerivedReviewedProfile.self, from: Data("""
        {"status":"reviewed_profile_available", "proposal_ref":"derived_exemplar_profile_proposal:abc", "profile_ref":"derived_experiment_profile:def", "capture_ref":"native_ordered_capture:ghi", "candidate_id":"artifact_lineage_candidate:jkl", "profile":{"identity_response_format":"json_email"}, "reviewed_profile_envelope_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fresh_cleanup_required_if_abandoned":true, "executable":false}
        """.utf8))
        XCTAssertEqual(released.privateProfile?["identity_response_format"] as? String, "json_email")

        let abandoned = try JSONDecoder().decode(H1DerivedProposalAbandon.self, from: Data("""
        {"status":"abandoned", "profile_previously_released":true, "fresh_owned_state_retirement_unverified":true, "cleanup_verified":false, "orphan_possible":true, "manual_owner_cleanup_required":true, "manual_independent_retirement_verification_required":true, "executable":false}
        """.utf8))
        XCTAssertTrue(abandoned.profilePreviouslyReleased)
        XCTAssertFalse(abandoned.cleanupVerified)
        XCTAssertTrue(abandoned.manualIndependentRetirementVerificationRequired)
    }

    func testH1ReviewedExperimentRequestUsesFreshBoundProfileAndFrozenOrigin() throws {
        let scanID = "00000000-0000-4000-8000-000000000001"
        let manifest = String(repeating: "d", count: 64)
        let original = """
        {"scan_id":"\(scanID)","capture_ref":"native_ordered_capture:source","candidate_id":"artifact_lineage_candidate:source"}
        """
        let freshCompletion = "h1_guided_completion:fresh"
        let secureCompletion = "h1_guided_completion:secure"
        let lineage = try JSONDecoder().decode(NativeArtifactLineageSummary.self, from: Data("""
        {"status":"analyzed", "capture_ref":"native_ordered_capture:source", "candidate_count":1,
         "lead_manifest_digest":"\(manifest)",
         "candidates":[{"candidate_id":"artifact_lineage_candidate:source"}],
         "executable":false, "finding_authority":false, "promotion_authority":false}
        """.utf8))
        let lead = try XCTUnwrap(H1ArtifactLeadHandoff(
            lineage: lineage, lead: lineage.candidates[0],
            sourceScanTarget: "https://research.example.test/discovery",
            sourceScanId: scanID
        ))
        let fresh = try JSONDecoder().decode(H1GuidedCaptureResult.self, from: Data("""
        {"status":"retained_complete_discovery", "capture_role":"fresh_for_experiment",
         "capture_ref":"native_ordered_capture:fresh", "candidate_id":"artifact_lineage_candidate:fresh",
         "original_scan_lead":\(original), "lead_manifest_digest":"\(manifest)",
         "guided_completion_ref":"\(freshCompletion)",
         "owned_cleanup_required_if_abandoned":true}
        """.utf8))
        let reviewed = try JSONDecoder().decode(H1DerivedReviewedProfile.self, from: Data("""
        {"status":"reviewed_profile_available", "proposal_ref":"derived_exemplar_profile_proposal:one",
         "profile_ref":"derived_experiment_profile:reviewed", "capture_ref":"native_ordered_capture:fresh",
         "candidate_id":"artifact_lineage_candidate:fresh", "profile":{"identity_response_format":"json_email"},
         "reviewed_profile_envelope_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
         "original_scan_lead":\(original), "lead_manifest_digest":"\(manifest)",
         "secure_completion_ref":"\(secureCompletion)", "fresh_completion_ref":"\(freshCompletion)",
         "profile_binding_digest":"\(String(repeating: "a", count: 64))",
         "fresh_cleanup_required_if_abandoned":true}
        """.utf8))
        let binding = try XCTUnwrap(H1ReviewedExperimentBinding(
            lead: lead, programHandle: "  owned_program ",
            identityURL: "https://research.example.test/api/me",
            captureEnvelopeId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ownerPersonaId: " owner ", memberPersonaId: " member ",
            freshCapture: fresh, reviewedProfile: reviewed
        ))
        let body = try XCTUnwrap(binding.requestBody(for: reviewed))
        XCTAssertEqual(body["h1_program_handle"] as? String, "owned_program")
        XCTAssertEqual(body["target_origin"] as? String, "https://research.example.test")
        XCTAssertEqual(body["identity_url"] as? String, "https://research.example.test/api/me")
        XCTAssertEqual(body["capture_ref"] as? String, fresh.captureRef)
        XCTAssertEqual(body["candidate_id"] as? String, fresh.candidateId)
        XCTAssertEqual(body["envelope_id"] as? String, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        XCTAssertEqual(body["reviewed_profile_envelope_id"] as? String, reviewed.reviewedProfileEnvelopeId)
        XCTAssertEqual(body["reviewed_profile_ref"] as? String, reviewed.profileRef)
        let source = try XCTUnwrap(body["original_scan_lead"] as? [String: String])
        XCTAssertEqual(source, lead.originalScanLead.requestBody)
        XCTAssertEqual(body["credential_mode"] as? String, "native_cookie")
        XCTAssertEqual(body["promote_confirmed_effect"] as? Bool, true)
        XCTAssertEqual((body["profile"] as? [String: Any])?["identity_response_format"] as? String, "json_email")
        let serialized = try String(data: JSONSerialization.data(withJSONObject: body), encoding: .utf8)
        XCTAssertTrue(try XCTUnwrap(serialized).contains("native_ordered_capture:source"))
        XCTAssertNil(H1ReviewedExperimentBinding(
            lead: lead, programHandle: "owned_program",
            identityURL: "https://outside.example.test/api/me",
            captureEnvelopeId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ownerPersonaId: "owner", memberPersonaId: "member",
            freshCapture: fresh, reviewedProfile: reviewed
        ))
        let changed = try JSONDecoder().decode(H1DerivedReviewedProfile.self, from: Data("""
        {"status":"reviewed_profile_available", "proposal_ref":"derived_exemplar_profile_proposal:one",
         "profile_ref":"derived_experiment_profile:reviewed", "capture_ref":"native_ordered_capture:other",
         "candidate_id":"artifact_lineage_candidate:fresh", "profile":{"identity_response_format":"json_email"},
         "reviewed_profile_envelope_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
         "original_scan_lead":\(original), "lead_manifest_digest":"\(manifest)",
         "secure_completion_ref":"\(secureCompletion)", "fresh_completion_ref":"\(freshCompletion)",
         "profile_binding_digest":"\(String(repeating: "a", count: 64))",
         "fresh_cleanup_required_if_abandoned":true}
        """.utf8))
        XCTAssertNil(binding.requestBody(for: changed))

        let vulnerableReviewed = try JSONDecoder().decode(H1DerivedReviewedProfile.self, from: Data("""
        {"status":"reviewed_profile_available", "proposal_ref":"derived_exemplar_profile_proposal:one",
         "profile_ref":"derived_experiment_profile:reviewed", "capture_ref":"native_ordered_capture:fresh",
         "candidate_id":"artifact_lineage_candidate:fresh", "profile":{"identity_response_format":"json_email"},
         "reviewed_profile_envelope_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
         "original_scan_lead":\(original), "lead_manifest_digest":"\(manifest)",
         "exemplar_kind":"vulnerable_exemplar",
         "vulnerable_completion_ref":"h1_guided_completion:vulnerable",
         "exemplar_cleanup_proof_ref":"h1_exemplar_cleanup_proof:verified",
         "fresh_completion_ref":"\(freshCompletion)",
         "profile_binding_digest":"\(String(repeating: "a", count: 64))",
         "fresh_cleanup_required_if_abandoned":true}
        """.utf8))
        let vulnerableBinding = try XCTUnwrap(H1ReviewedExperimentBinding(
            lead: lead, programHandle: "owned_program",
            identityURL: "https://research.example.test/api/me",
            captureEnvelopeId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ownerPersonaId: "owner", memberPersonaId: "member",
            freshCapture: fresh, reviewedProfile: vulnerableReviewed,
            exemplarKind: .vulnerableExemplar
        ))
        XCTAssertNotNil(vulnerableBinding.requestBody(for: vulnerableReviewed))
        XCTAssertNil(H1ReviewedExperimentBinding(
            lead: lead, programHandle: "owned_program",
            identityURL: "https://research.example.test/api/me",
            captureEnvelopeId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ownerPersonaId: "owner", memberPersonaId: "member",
            freshCapture: fresh, reviewedProfile: vulnerableReviewed
        ))
        let missingProof = try JSONDecoder().decode(H1DerivedReviewedProfile.self, from: Data("""
        {"status":"reviewed_profile_available", "proposal_ref":"derived_exemplar_profile_proposal:one",
         "profile_ref":"derived_experiment_profile:reviewed", "capture_ref":"native_ordered_capture:fresh",
         "candidate_id":"artifact_lineage_candidate:fresh", "profile":{"identity_response_format":"json_email"},
         "reviewed_profile_envelope_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
         "original_scan_lead":\(original), "lead_manifest_digest":"\(manifest)",
         "exemplar_kind":"vulnerable_exemplar",
         "vulnerable_completion_ref":"h1_guided_completion:vulnerable",
         "fresh_completion_ref":"\(freshCompletion)",
         "profile_binding_digest":"\(String(repeating: "a", count: 64))",
         "fresh_cleanup_required_if_abandoned":true}
        """.utf8))
        XCTAssertNil(H1ReviewedExperimentBinding(
            lead: lead, programHandle: "owned_program",
            identityURL: "https://research.example.test/api/me",
            captureEnvelopeId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ownerPersonaId: "owner", memberPersonaId: "member",
            freshCapture: fresh, reviewedProfile: missingProof,
            exemplarKind: .vulnerableExemplar
        ))
    }

    func testH1ExperimentResultSeparatesNoFindingFromPromotedAssessment() throws {
        let secure = try JSONDecoder().decode(DerivedArtifactExperimentResult.self, from: Data("""
        {"receipt_id":"behavioral:secure", "receipt_state":"completed", "verdict":"secure_revocation_honored",
         "cleanup_verified":true, "orphaned_owned_state_possible":false,
         "canonical_promotion":{"state":"ineligible", "reason":"not_confirmed_stale_effect"}}
        """.utf8))
        XCTAssertEqual(secure.receiptId, "behavioral:secure")
        XCTAssertTrue(secure.cleanupVerified)
        XCTAssertNil(secure.canonicalPromotion.assessmentSessionId)

        let promoted = try JSONDecoder().decode(DerivedArtifactExperimentResult.self, from: Data("""
        {"receipt_id":"behavioral:vulnerable", "receipt_state":"completed",
         "verdict":"vulnerable_stale_artifact_effect", "cleanup_verified":true,
         "durable_cleanup_obligation_verified":false,
         "cleanup_obligation_reconciliation_required":true,
         "cleanup_obligation_reconciliation_reason":"journal_unavailable",
         "cleanup_obligation_reconciliation_route":"/v1/foundry/h1-owned-cleanup-obligations/reconcile",
         "canonical_promotion":{"state":"promoted", "assessment_session_id":"assessment-session-1"}}
        """.utf8))
        XCTAssertEqual(promoted.canonicalPromotion.assessmentSessionId, "assessment-session-1")
        XCTAssertEqual(promoted.canonicalPromotion.state, "promoted")
        XCTAssertEqual(promoted.durableCleanupObligationVerified, false)
        XCTAssertEqual(promoted.cleanupObligationReconciliationRequired, true)
        XCTAssertEqual(promoted.cleanupObligationReconciliationReason, "journal_unavailable")
    }

    func testH1LocatorSuggestionsStayBoundAndRequireExplicitFieldApplication() throws {
        let source = "source_ref:" + String(repeating: "a", count: 64)
        var fields: [String: Any] = [:]
        for name in H1ExemplarSelection.locatorFields + H1ExemplarSelection.assertionFields {
            let isLocator = H1ExemplarSelection.locatorFields.contains(name)
            var candidate: [String: Any] = [
                "pointer": "/body", "evidence_source_refs": [source],
            ]
            if isLocator { candidate["kind"] = "response_json" }
            fields[name] = [
                "status": "unique", "candidate_count": 1, "candidates": [candidate],
            ]
        }
        let session = "h1_derived_exemplar_session:session"
        let capture = "native_ordered_capture:fresh"
        let candidateId = "artifact_lineage_candidate:fresh"
        var body: [String: Any] = [
            "schema_version": 1,
            "status": "review_required",
            "session_ref": session,
            "fresh_capture_ref": capture,
            "fresh_candidate_id": candidateId,
            "fields": fields,
            "target_traffic_sent": false,
            "executable": false,
            "finding_authority": false,
            "promotion_authority": false,
        ]
        func decode() throws -> H1DerivedLocatorSuggestions {
            try JSONDecoder().decode(H1DerivedLocatorSuggestions.self, from:
                JSONSerialization.data(withJSONObject: body)
            )
        }
        let suggested = try decode()
        XCTAssertTrue(suggested.isBound(
            to: session, freshCaptureRef: capture, freshCandidateId: candidateId
        ))
        XCTAssertFalse(suggested.isBound(
            to: session, freshCaptureRef: "native_ordered_capture:other",
            freshCandidateId: candidateId
        ))
        var selection = H1ExemplarSelection.template
        XCTAssertThrowsError(try H1ExemplarSelection.validatedObject(from: selection))
        for name in H1ExemplarSelection.locatorFields + H1ExemplarSelection.assertionFields {
            let path = try XCTUnwrap(suggested.fields[name]?.candidates.first)
            selection = try H1ExemplarSelection.applying(path, to: name, in: selection)
        }
        XCTAssertEqual(try H1ExemplarSelection.validatedObject(from: selection).count, 14)

        var ambiguous = fields
        ambiguous["effect_pointer"] = [
            "status": "ambiguous", "candidate_count": 2,
            "candidates": [
                ["pointer": "/body", "evidence_source_refs": [source]],
                ["pointer": "/text", "evidence_source_refs": [source]],
            ],
        ]
        ambiguous["denial_pointer"] = [
            "status": "missing", "candidate_count": 0, "candidates": [],
        ]
        body["fields"] = ambiguous
        let unresolved = try decode()
        XCTAssertTrue(unresolved.isBound(
            to: session, freshCaptureRef: capture, freshCandidateId: candidateId
        ))
        XCTAssertEqual(unresolved.fields["effect_pointer"]?.status, "ambiguous")
        XCTAssertTrue(unresolved.fields["denial_pointer"]?.candidates.isEmpty == true)
        body["target_traffic_sent"] = true
        XCTAssertFalse(try decode().isBound(
            to: session, freshCaptureRef: capture, freshCandidateId: candidateId
        ))
    }
}

private final class ScanStartCaptureProtocol: URLProtocol {
    private static let captureLock = NSLock()
    private static var capturedBody: Data?

    static func lastJSON() -> [String: Any]? {
        captureLock.lock()
        let body = capturedBody
        captureLock.unlock()
        guard let body else { return nil }
        return try? JSONSerialization.jsonObject(with: body) as? [String: Any]
    }

    override class func canInit(with request: URLRequest) -> Bool {
        request.url?.path == "/v1/scans/start"
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        var body = request.httpBody
        if body == nil, let stream = request.httpBodyStream {
            stream.open()
            defer { stream.close() }
            var collected = Data()
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let count = stream.read(&buffer, maxLength: buffer.count)
                if count <= 0 { break }
                collected.append(contentsOf: buffer.prefix(count))
            }
            body = collected
        }
        Self.captureLock.lock()
        Self.capturedBody = body
        Self.captureLock.unlock()

        guard let url = request.url,
              let response = HTTPURLResponse(
                url: url, statusCode: 202, httpVersion: nil, headerFields: nil
              ) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(#"{"session_id":"scan-fixture","status":"started"}"#.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

private final class FoundryEnvelopeCaptureProtocol: URLProtocol {
    private static let captureLock = NSLock()
    private static var capturedBody: Data?

    static func lastJSON() -> [String: Any]? {
        captureLock.lock()
        let body = capturedBody
        captureLock.unlock()
        guard let body else { return nil }
        return try? JSONSerialization.jsonObject(with: body) as? [String: Any]
    }

    override class func canInit(with request: URLRequest) -> Bool {
        request.url?.path == "/v1/foundry/envelopes"
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        var body = request.httpBody
        if body == nil, let stream = request.httpBodyStream {
            stream.open()
            defer { stream.close() }
            var collected = Data()
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let count = stream.read(&buffer, maxLength: buffer.count)
                if count <= 0 { break }
                collected.append(contentsOf: buffer.prefix(count))
            }
            body = collected
        }
        Self.captureLock.lock()
        Self.capturedBody = body
        Self.captureLock.unlock()

        guard let url = request.url,
              let response = HTTPURLResponse(
                url: url, statusCode: 200, httpVersion: nil, headerFields: nil
              ),
              let body,
              var payload = try? JSONSerialization.jsonObject(with: body)
                as? [String: Any]
        else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        payload["envelope_id"] = String(repeating: "e", count: 32)
        payload["created_at"] = 1000.0
        payload["expires_at"] = 2000.0
        payload["context"] = "approved"
        guard let responseBody = try? JSONSerialization.data(withJSONObject: payload) else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotParseResponse))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: responseBody)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

private final class H1ContinuityCaptureProtocol: URLProtocol {
    private static let captureLock = NSLock()
    private static var bodies: [[String: Any]] = []

    static func reset() {
        captureLock.lock()
        bodies = []
        captureLock.unlock()
    }

    static func capturedJSON() -> [[String: Any]] {
        captureLock.lock()
        defer { captureLock.unlock() }
        return bodies
    }

    override class func canInit(with request: URLRequest) -> Bool {
        request.url?.path == "/v1/foundry/h1-derived-guided-capture-start"
            || request.url?.path == "/v1/foundry/h1-derived-exemplar-start"
            || request.url?.path.hasPrefix("/v1/foundry/h1-initial-retirement") == true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        var data = request.httpBody
        if data == nil, let stream = request.httpBodyStream {
            stream.open()
            defer { stream.close() }
            var collected = Data()
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let count = stream.read(&buffer, maxLength: buffer.count)
                if count <= 0 { break }
                collected.append(contentsOf: buffer.prefix(count))
            }
            data = collected
        }
        if request.httpMethod == "GET" { data = Data("{}".utf8) }
        guard let url = request.url,
              let data,
              let body = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let response = HTTPURLResponse(
                  url: url, statusCode: 200, httpVersion: nil, headerFields: nil
              ) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        Self.captureLock.lock()
        Self.bodies.append(body)
        Self.captureLock.unlock()
        var payload: [String: Any] = [
            "session_ref": "h1_derived_exemplar_session:" + String(repeating: "a", count: 64),
            "status": "observing_secure_exemplar", "phase_index": 0,
            "next_phase": "direct_before", "next_actor": "member",
            "capture_live": false, "expires_in_seconds": 600,
            "owned_cleanup_required_if_abandoned": true,
            "original_scan_lead": body["original_scan_lead"] ?? NSNull(),
            "lead_manifest_digest": String(repeating: "d", count: 64),
            "secure_completion_ref": "h1_guided_completion:" + String(repeating: "e", count: 64),
        ]
        if url.path == "/v1/foundry/h1-derived-guided-capture-start" {
            payload["session_ref"] = "h1_guided_artifact_session:" + String(repeating: "b", count: 64)
            payload["status"] = "observing"
            payload["next_phase"] = "create_synthetic_resource"
            payload["next_actor"] = "owner"
            payload["capture_role"] = body["capture_role"]
            payload["source_scan_id"] = body["source_scan_id"]
            payload["source_scan_envelope_id"] = body["source_scan_envelope_id"]
        } else if body["exemplar_kind"] as? String == "vulnerable_exemplar" {
            payload["status"] = "observing_vulnerable_exemplar"
            payload["secure_completion_ref"] = nil
            payload["vulnerable_completion_ref"] =
                "h1_guided_completion:" + String(repeating: "e", count: 64)
        }
        if url.path.hasPrefix("/v1/foundry/h1-initial-retirement") {
            let phase = url.path.hasSuffix("observe-phase") ? (body["phase_index"] as? Int ?? 0) + 1
                : (url.path.hasSuffix("finish") || url.path.hasSuffix("reconcile") ? 3 : 0)
            payload = [
                "session_ref": url.path.hasSuffix("reconcile") ? NSNull() : "h1_initial_retirement_session:" + String(repeating: "a", count: 64),
                "status": phase == 3 ? "verified" : "observing",
                "original_scan_lead": body["original_scan_lead"] ?? [
                    "scan_id": "00000000-0000-4000-8000-000000000001",
                    "capture_ref": "native_ordered_capture:" + String(repeating: "a", count: 64),
                    "candidate_id": "artifact_lineage_candidate:" + String(repeating: "b", count: 64),
                ],
                "cleanup_obligation_ref": "cleanup:initial", "receipt_id": "behavioral-" + String(repeating: "c", count: 64),
                "phase_index": phase, "phase_live": false, "completed_phases": phase,
                "attempted_phases": phase, "complete": phase == 3, "cleanup_verified": phase == 3,
                "failed_attempt": false, "reconcile_available": false,
                "finding_authority": false, "promotion_authority": false,
            ]
        }
        guard let responseBody = try? JSONSerialization.data(withJSONObject: payload) else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotParseResponse))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: responseBody)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

private final class H1SignupEntryCaptureProtocol: URLProtocol {
    private static let captureLock = NSLock()
    private static var bodies: [[String: Any]] = []

    static func reset() {
        captureLock.lock()
        bodies = []
        captureLock.unlock()
    }

    static func capturedJSON() -> [[String: Any]] {
        captureLock.lock()
        defer { captureLock.unlock() }
        return bodies
    }

    static func reviewPayload(targetURL: String, discovery: Bool, source: String?, resourceDiscovery: Bool = false) -> [String: Any] {
        var payload: [String: Any] = [
            "target_handle": "owned_program", "target_url": targetURL,
            "target_origin": "https://research.example.test",
            "researcher_identity": "owned_researcher",
            "review_marker": "h1_active_review_sha256:" + String(repeating: "b", count: 64),
            "review_ref": "h1_signup_entry_review:" + String(repeating: "c", count: 64),
            "workflow": "h1_signup_entry_observation_v1:" + String(repeating: "c", count: 64),
            "native_signup_supported": !discovery, "recipe_authoring_supported": !discovery,
            "review_mode": discovery
                ? (targetURL == "https://research.example.test/testing"
                    ? "scope_documented_entry_discovery_only" : "scope_root_discovery_only")
                : (source == nil ? "policy_named_signup_url" : "observed_signup_candidate"),
        ]
        if resourceDiscovery {
            payload["review_mode"] = "scope_resource_discovery_only"
            payload["native_signup_supported"] = false
            payload["recipe_authoring_supported"] = false
        }
        if let source { payload["source_observation_ref"] = source }
        return payload
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        var data = request.httpBody
        if data == nil, let stream = request.httpBodyStream {
            stream.open()
            defer { stream.close() }
            var collected = Data()
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let count = stream.read(&buffer, maxLength: buffer.count)
                if count <= 0 { break }
                collected.append(contentsOf: buffer.prefix(count))
            }
            data = collected
        }
        guard let url = request.url, let data,
              let body = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        Self.captureLock.lock()
        Self.bodies.append(body)
        Self.captureLock.unlock()
        if url.path.hasPrefix("/v1/foundry/signup/refused/") {
            let refused = HTTPURLResponse(url: url, statusCode: 422, httpVersion: nil, headerFields: nil)!
            client?.urlProtocol(self, didReceive: refused, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: try! JSONSerialization.data(withJSONObject: [
                "detail": ["input": body["confirmation_url"] ?? ""],
            ]))
            client?.urlProtocolDidFinishLoading(self)
            return
        }
        let payload: [String: Any]
        switch url.path {
        case "/v1/foundry/h1-provisioned-login/review":
            var review: [String: Any] = [
                "review_ref": "h1_provisioned_login_review:" + String(repeating: "a", count: 64),
                "review_marker": "h1_active_review_sha256:" + String(repeating: "b", count: 64),
                "workflow": "h1_provisioned_login_v1:h1_provisioned_login_review:" + String(repeating: "a", count: 64),
                "target_origin": "https://staging.airtable.com", "target_handle": body["h1_program_handle"] ?? "",
                "researcher_identity": "owned_researcher", "persona_id": body["persona_id"] ?? "",
                "credential_source": "operator_provisioned_unverified",
            ]
            if let mode = body["auth_mode"] { review["auth_mode"] = body["persona_id"] as? String == "changed-mode" ? "cookie_only" : mode }
            payload = review
        case "/v1/foundry/h1-provisioned-login/start":
            payload = ["session_ref": "owned-login-session", "persona_id": body["persona_id"] ?? "",
                       "target_origin": "https://staging.airtable.com", "state": "pending_identity",
                       "auth_mode": body["auth_mode"] ?? "cookie_only"]
        case "/v1/foundry/h1-provisioned-login/resources/review":
            let session = body["session_ref"] as? String ?? ""
            payload = [
                "review_ref": "h1_authenticated_resource_review:" + String(repeating: "d", count: 64),
                "workflow": (session == "wrong-workflow" ? "other:" : "h1_authenticated_resource_observation_v1:") + String(repeating: "d", count: 64),
                "review_marker": "h1_active_review_sha256:" + String(repeating: "b", count: 64),
                "target_origin": "https://staging.airtable.com", "target_handle": "airtable",
                "researcher_identity": "owned_researcher", "persona_id": "owned-persona",
                "login_session_ref": session == "wrong-session" ? "another-session" : session,
                "page_url": session == "cross-origin" ? "https://other.example.test/workspace" : "https://staging.airtable.com/workspace",
            ]
        case "/v1/foundry/h1-provisioned-login/resources/observe":
            let changed = body["envelope_id"] as? String ?? ""
            payload = [
                "review_ref": changed == "changed-review" ? "another-review" : body["review_ref"] ?? "",
                "review_mode": "scope_resource_discovery_only",
                "observation_ref": "h1_signup_entry_observation:" + String(repeating: "f", count: 64),
                "observation_status": "authenticated_native_resources_observed",
                "source_url": changed == "changed-page" ? "https://staging.airtable.com/other" : "https://staging.airtable.com/workspace",
                "target_requests_sent": changed == "extra-requests" ? 1 : 0,
                "navigation_count": changed == "navigation" ? 1 : 0,
                "source_authentication": changed == "unauthenticated" ? "anonymous" : "verified_native_session",
                "account_creation_authority": changed == "authority",
                "eligible_signup_urls": changed == "signup" ? ["https://staging.airtable.com/signup"] : [],
                "resource_candidates": [],
            ]
        case "/v1/foundry/h1-provisioned-login/resources/handoff-review":
            let changed = body["session_ref"] as? String ?? ""
            payload = [
                "review_ref": "h1_authenticated_resource_handoff_review:" + String(repeating: "a", count: 64),
                "workflow": "h1_authenticated_resource_handoff_v1:" + String(repeating: "a", count: 64),
                "review_marker": "h1_active_review_sha256:" + String(repeating: "b", count: 64),
                "target_origin": "https://research.example.test", "target_handle": "owned_program",
                "researcher_identity": "owned_researcher", "persona_id": "owned-persona", "native_session_id": "native-owned-session",
                "login_session_ref": changed == "wrong-session" ? "another-session" : changed,
                "page_url": changed == "wrong-page" ? "https://research.example.test/other" : "https://research.example.test/signup",
                "previous_native_resource_manifest_digest": "h1_native_resource_sha256:" + String(repeating: "c", count: 64),
                "native_resource_manifest_digest": "h1_native_resource_sha256:" + String(repeating: changed == "wrong-digest" ? "f" : "e", count: 64),
                "source_observation_ref": body["source_observation_ref"] ?? "",
                "native_resource_manifest": [
                    "schema_version": 1, "h1_program_handle": "owned_program", "target_origin": "https://research.example.test",
                    "h1_review_marker": "h1_active_review_sha256:" + String(repeating: "b", count: 64),
                    "source_url": "https://research.example.test/signup", "document_sha256": String(repeating: "f", count: 64),
                    "resources": body["resources"] ?? [],
                ],
            ]
        case "/v1/foundry/h1-provisioned-login/resources/handoff", "/v1/foundry/h1-provisioned-login/resources/handoff-reconcile":
            let changed = body["envelope_id"] as? String ?? ""
            payload = [
                "review_ref": body["review_ref"] ?? "",
                "receipt_ref": changed == "receipt" ? "invalid" : "h1_authenticated_resource_handoff_receipt:" + String(repeating: "d", count: 64),
                "state": url.path.hasSuffix("handoff-reconcile") ? "reconciled" : "applied",
                "persona_id": "owned-persona", "native_session_id": "native-owned-session",
                "login_session_ref": changed == "session" ? "another-session" : body["session_ref"] ?? "",
                "page_url": changed == "page" ? "https://research.example.test/other" : "https://research.example.test/signup",
                "previous_native_resource_manifest_digest": "h1_native_resource_sha256:" + String(repeating: changed == "old-digest" ? "f" : "c", count: 64),
                "native_resource_manifest_digest": "h1_native_resource_sha256:" + String(repeating: changed == "new-digest" ? "f" : "e", count: 64),
                "source_observation_ref": body["source_observation_ref"] ?? "",
                "target_requests_sent": changed == "requests" ? 1 : 0, "navigation_count": changed == "navigation" ? 1 : 0,
                "resource_policy_changes": changed == "changes" ? 2 : 1, "session_preserved": changed != "preserved",
            ]
        case let path where path.hasSuffix("/email-confirmation-review"):
            let jobID = url.pathComponents.dropLast().last ?? ""
            payload = [
                "profile_ref": "h1_email_confirmation_profile:" + String(repeating: "a", count: 64),
                "workflow": "h1_email_confirmation_v1:" + String(repeating: "a", count: 64),
                "review_marker": "h1_active_review_sha256:" + String(repeating: "b", count: 64),
                "target_origin": jobID == "wrong-origin" ? "https://other.example.test" : "https://staging.airtable.com",
                "target_handle": jobID == "wrong-target" ? "other" : "airtable",
                "researcher_identity": "owned_researcher", "persona_id": "owned-persona",
                "pending_window_id": String(repeating: "c", count: 32),
                "confirmation_endpoint": jobID == "wrong-endpoint" ? "https://staging.airtable.com/other" : "https://staging.airtable.com/auth/verifyEmail",
            ]
        case let path where path.hasSuffix("/confirm-email"):
            let jobID = url.pathComponents.dropLast().last ?? ""
            payload = [
                "job_id": jobID == "wrong-job" ? "another-job" : jobID,
                "outcome": jobID == "wrong-outcome" ? "verified" : jobID == "already-confirmed" ? "already_confirmed" : "submitted",
                "receipt_id": jobID == "wrong-receipt" ? "invalid" : "h1_email_confirmation_receipt:" + String(repeating: "d", count: 64),
                "account_verified": jobID == "promoted",
            ]
        case "/v1/foundry/h1-signup-entry/review":
            payload = Self.reviewPayload(
                targetURL: body["target_url"] as? String ?? "",
                discovery: body["discovery_only"] as? Bool == true,
                source: body["source_observation_ref"] as? String,
                resourceDiscovery: body["resource_discovery_only"] as? Bool == true
            )
        case "/v1/foundry/h1-signup-entry/observe", "/v1/foundry/h1-signup-entry/resources/observe-native":
            let native = url.path.hasSuffix("/observe-native")
            payload = [
                "review_ref": body["review_ref"] ?? "",
                "review_mode": body["resource_discovery_only"] as? Bool == true
                    ? "scope_resource_discovery_only"
                    : (body["target_url"] as? String == "https://research.example.test/testing"
                        ? "scope_documented_entry_discovery_only" : "scope_root_discovery_only"),
                "observation_ref": "h1_signup_entry_observation:" + String(repeating: native ? "f" : "d", count: 64),
                "observation_status": native ? "native_resource_page_observed" : "html_entry_observed",
                "target_requests_sent": native ? NSNull() as Any : 1,
                "navigation_count": native ? 1 : NSNull() as Any,
                "eligible_signup_urls": native || body["resource_discovery_only"] as? Bool == true
                    ? [] : ["https://research.example.test/signup"],
                "source_url": body["target_url"] ?? "",
                "resource_candidates": [[
                    "url": "https://static.example.test/app.js", "resource_type": "script",
                    "top_page_url": body["target_url"] ?? "", "scope_eligible": true,
                ]],
            ]
        case "/v1/foundry/h1-signup-entry/resources/review":
            payload = [
                "native_resource_manifest": [
                    "schema_version": (body["resources"] as? [[String: String]])?
                        .contains(where: { $0["permission_basis"] == "observed_page_dependency" }) == true ? 2 : 1,
                    "h1_program_handle": "owned_program",
                    "target_origin": "https://research.example.test",
                    "h1_review_marker": "h1_active_review_sha256:" + String(repeating: "b", count: 64),
                    "source_url": "https://research.example.test/signup",
                    "document_sha256": String(repeating: "f", count: 64),
                    "resources": body["resources"] ?? [],
                ],
                "native_resource_manifest_digest": "h1_native_resource_sha256:" + String(repeating: "e", count: 64),
                "review_marker": "h1_active_review_sha256:" + String(repeating: "b", count: 64),
                "target_origin": "https://research.example.test",
                "source_observation_ref": body["source_observation_ref"] ?? "",
                "additional_context_observation_refs": body["additional_context_observation_refs"] ?? [],
                "account_creation_authority": false,
                "module_observation_workflow": "h1_native_module_observation_v1:" + String(repeating: "9", count: 64),
                "module_collection_workflow": "h1_native_module_collection_v2:" + String(repeating: "8", count: 64),
            ]
        case "/v1/foundry/h1-signup-entry/resources/module-collections/start":
            payload = [
                "collection_ref": "h1_native_module_collection:" + String(repeating: "a", count: 64),
                "collection_status": "incomplete", "target_requests_sent": 128, "batch_requests_sent": 128,
                "pending_count": 1, "account_creation_authority": false, "navigation_count": 0,
            ]
        case "/v1/foundry/h1-signup-entry/resources/module-collections/continue":
            payload = [
                "collection_ref": "h1_native_module_collection:" + String(repeating: "a", count: 64),
                "collection_status": "complete", "target_requests_sent": 129, "batch_requests_sent": 1,
                "pending_count": 0, "account_creation_authority": false, "navigation_count": 0,
                "review_ref": "h1_signup_entry_review:" + String(repeating: "b", count: 64),
                "review_mode": "scope_resource_discovery_only",
                "observation_ref": "h1_signup_entry_observation:" + String(repeating: "7", count: 64),
                "observation_status": "native_module_resources_observed", "eligible_signup_urls": [],
                "source_url": "https://research.example.test/signup",
                "resource_candidates": [[
                    "url": "https://static.example.test/chunk.js", "resource_type": "script",
                    "top_page_url": "https://research.example.test/signup", "scope_eligible": true,
                ]],
            ]
        case "/v1/foundry/h1-signup-entry/resources/observe-modules":
            payload = [
                "review_ref": "h1_signup_entry_review:" + String(repeating: "b", count: 64),
                "review_mode": "scope_resource_discovery_only",
                "observation_ref": "h1_signup_entry_observation:" + String(repeating: "7", count: 64),
                "observation_status": "native_module_resources_observed",
                "target_requests_sent": 2, "navigation_count": 0, "eligible_signup_urls": [],
                "source_url": "https://research.example.test/signup",
                "resource_candidates": [[
                    "url": "https://static.example.test/chunk.js", "resource_type": "script",
                    "top_page_url": "https://research.example.test/signup", "scope_eligible": true,
                ]],
            ]
        case "/v1/foundry/recipes":
            payload = ["recipe_id": String(repeating: "e", count: 32), "service_handle": "owned_signup", "step_count": 0, "required_persona_fields": []]
        default:
            client?.urlProtocol(self, didFailWithError: URLError(.unsupportedURL))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: try! JSONSerialization.data(withJSONObject: payload))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

/// Owned loopback HTTP fixture for the production WKNavigation delegate path.
@MainActor
private final class NativeNavigationLoopbackServer {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "sentinel.native-navigation-test")
    private var startup: CheckedContinuation<String, Error>?
    private var connections: [NWConnection] = []
    private var slowConnections: [NWConnection] = []
    private(set) var requestedPaths = Set<String>()

    init() throws {
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        listener = try NWListener(using: parameters)
    }

    func start() async throws -> String {
        try await withCheckedThrowingContinuation { continuation in
            startup = continuation
            listener.stateUpdateHandler = { [weak self] state in
                Task { @MainActor in
                    guard let self, let pending = self.startup else { return }
                    switch state {
                    case .ready:
                        self.startup = nil
                        pending.resume(returning: "http://127.0.0.1:\(self.listener.port!.rawValue)")
                    case .failed(let error):
                        self.startup = nil
                        pending.resume(throwing: error)
                    default: break
                    }
                }
            }
            listener.newConnectionHandler = { [weak self] connection in
                Task { @MainActor in
                    guard let self else { connection.cancel(); return }
                    self.connections.append(connection)
                    connection.start(queue: self.queue)
                    self.receive(connection, accumulated: Data())
                }
            }
            listener.start(queue: queue)
        }
    }

    private func receive(_ connection: NWConnection, accumulated: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { [weak self] data, _, complete, error in
            Task { @MainActor in
                guard let self else { connection.cancel(); return }
                let request = accumulated + (data ?? Data())
                guard request.count <= 16_384, error == nil else { connection.cancel(); return }
                guard let text = String(data: request, encoding: .utf8), text.contains("\r\n\r\n") else {
                    if complete { connection.cancel() }
                    else { self.receive(connection, accumulated: request) }
                    return
                }
                let path = text.split(separator: " ").dropFirst().first.map(String.init) ?? ""
                self.requestedPaths.insert(path)
                if path == "/slow" { self.slowConnections.append(connection) }
                else if path == "/drop" { connection.cancel() }
                else if path == "/redirect-outside" {
                    self.send(connection, response: "HTTP/1.1 302 Found\r\nLocation: http://localhost:\(self.listener.port!.rawValue)/forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                } else { self.sendPage(connection) }
            }
        }
    }

    private func send(_ connection: NWConnection, response: String) {
        connection.send(content: Data(response.utf8), completion: .contentProcessed { _ in connection.cancel() })
    }

    private func sendPage(_ connection: NWConnection) {
        let body = "<!doctype html><title>Owned navigation fixture</title><p>Ready</p>"
        send(connection, response: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: \(body.utf8.count)\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n" + body)
    }

    func completeSlowRequests() {
        let pending = slowConnections
        slowConnections.removeAll()
        pending.forEach(sendPage)
    }

    func waitForRequest(_ path: String) async throws {
        for _ in 0..<250 {
            if requestedPaths.contains(path) { return }
            try await Task.sleep(for: .milliseconds(20))
        }
        throw NSError(domain: "NativeNavigationLoopbackServer", code: 1, userInfo: [
            NSLocalizedDescriptionKey: "Timed out waiting for owned loopback request"
        ])
    }

    func stop() {
        connections.forEach { $0.cancel() }
        listener.cancel()
    }
}
