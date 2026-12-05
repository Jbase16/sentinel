"""VAL capture cleanup uses the retained owner sessions and verifies absence."""

from __future__ import annotations

import json
import time

import pytest

from core.behavior import val_owned_cleanup as cleanup
from core.foundry.authorization import AuthorizationEnvelope
from core.foundry.vault import ResearchPersona
from core.server.routers.driver import PersonaCaptureArtifact
from core.wraith.bola_replay import ReplayResponse, SessionBoundReplayResponse


ORIGIN = "https://app.sentinel-lab.test:8443"
SOURCE_ID = "doc_aaaaaaaaaaaaaaaa"
PEER_ID = "doc_bbbbbbbbbbbbbbbb"


def _persona(persona_id: str, email: str) -> ResearchPersona:
    return ResearchPersona(persona_id=persona_id, label=persona_id, email=email)


def _envelope(*, cleanup_workflow: bool = True) -> AuthorizationEnvelope:
    envelope = AuthorizationEnvelope(
        envelope_id="val-owned-cleanup-test",
        researcher_identity="researcher",
        target_handle="owned VAL",
        authorized_origins=[ORIGIN],
        authorization_basis="owned lab",
        disclosure_attestation=True,
        allowed_workflows=(
            [cleanup.VAL_OWNED_CLEANUP_WORKFLOW] if cleanup_workflow else []
        ),
        created_at=time.time() - 10,
        expires_at=time.time() + 3600,
    )
    envelope.sign()
    return envelope


def _record(persona_id: str, method: str, path: str, status: int, body: dict):
    return {
        "action": "network_capture",
        "persona_id": persona_id,
        "type": "fetch",
        "method": method,
        "url": ORIGIN + path,
        "response_status": status,
        "response_body": json.dumps(body),
        "request_truncated": False,
        "response_truncated": False,
    }


def _capture(persona_id: str, document_id: str) -> PersonaCaptureArtifact:
    records = (
        _record(persona_id, "POST", "/api/documents", 201, {"documentId": document_id}),
        _record(
            persona_id, "GET", f"/api/documents/{document_id}", 200,
            {
                "id": document_id,
                "visibility": "private",
                "owner": {"id": persona_id},
            },
        ),
    )
    return PersonaCaptureArtifact(
        persona_id=persona_id,
        path=f"/unused/{persona_id}",
        records=records,
        captured_bytes=1024,
        limit_reached=False,
        page_url=f"{ORIGIN}/capture/document-create-use",
        session_id=f"session-{persona_id}",
    )


class _NativeTarget:
    def __init__(
        self, *, false_success: bool = False, identity_mismatch: bool = False,
        opaque_redirect: bool = False, source_delete_error: bool = False,
    ):
        self.false_success = false_success
        self.identity_mismatch = identity_mismatch
        self.opaque_redirect = opaque_redirect
        self.source_delete_error = source_delete_error
        self.calls: list[tuple[str, str, str, str]] = []
        self.deleted: set[str] = set()

    async def send_bound(self, persona: str, session_id: str, request):
        self.calls.append((persona, session_id, request.method, request.url))
        assert session_id == f"session-{persona}"
        assert request.redirect_mode == "manual"
        assert request.headers == {}
        if request.url == f"{ORIGIN}/settings":
            email = (
                "bob@sentinel-lab.test"
                if self.identity_mismatch and persona == "source"
                else f"{'alice' if persona == 'source' else 'bob'}@sentinel-lab.test"
            )
            status, body = 200, f"<dl><dt>Email</dt><dd>{email}</dd></dl>"
        elif request.method == "POST":
            document_id = SOURCE_ID if persona == "source" else PEER_ID
            assert request.url == f"{ORIGIN}/documents/{document_id}/delete"
            if self.source_delete_error and persona == "source":
                raise RuntimeError("native replay failed before response")
            if not self.false_success:
                self.deleted.add(document_id)
            status, body = (0 if self.opaque_redirect else 303), ""
        else:
            document_id = SOURCE_ID if persona == "source" else PEER_ID
            assert request.url == f"{ORIGIN}/api/documents/{document_id}"
            status, body = (404, '{"error":"not_found"}') if document_id in self.deleted else (200, '{}')
        return SessionBoundReplayResponse(
            ReplayResponse(status=status, body=body),
            persona=persona,
            session_id=session_id,
        )


def _args() -> dict:
    return {
        "target_origin": ORIGIN,
        "authorization": _envelope(),
        "scope_filter": lambda url: url.startswith(ORIGIN + "/"),
        "source_capture": _capture("source", SOURCE_ID),
        "peer_capture": _capture("peer", PEER_ID),
        "source_persona": _persona("source", "alice@sentinel-lab.test"),
        "peer_persona": _persona("peer", "bob@sentinel-lab.test"),
    }


@pytest.fixture(autouse=True)
def _local_val_dns(monkeypatch):
    monkeypatch.setattr(
        cleanup.socket, "getaddrinfo",
        lambda *_args, **_kwargs: [(None, None, None, "", ("127.0.0.1", 443))],
    )


def test_val_cleanup_origin_preflight_requires_exact_loopback_host(monkeypatch):
    assert cleanup.validate_val_owned_cleanup_origin(ORIGIN) == ORIGIN
    with pytest.raises(cleanup.ValOwnedCleanupDenied, match="origin_invalid"):
        cleanup.validate_val_owned_cleanup_origin("https://other.example.test")
    monkeypatch.setattr(
        cleanup.socket, "getaddrinfo",
        lambda *_args, **_kwargs: [(None, None, None, "", ("192.0.2.7", 443))],
    )
    with pytest.raises(cleanup.ValOwnedCleanupDenied, match="host_not_loopback"):
        cleanup.validate_val_owned_cleanup_origin(ORIGIN)


@pytest.mark.asyncio
async def test_exact_native_sessions_delete_and_owner_404(monkeypatch):
    target = _NativeTarget()
    monkeypatch.setattr(cleanup, "SNDReplayTransport", lambda **_kwargs: target)
    result = await cleanup.cleanup_val_owned_capture_pair(**_args())
    assert result.verified is True
    assert result.account_binding_verified is True
    assert result.orphaned_owned_state_possible is False
    assert result.delete_statuses == (303, 303)
    assert result.delete_dispatched == (True, True)
    assert result.verification_statuses == (404, 404)
    assert result.policy_skips == 0
    assert result.opaque_redirects_verified is False
    assert result.requests_attempted == 6
    assert result.evidence_ref.startswith("bola_cleanup_evidence:")
    assert len(result.provenance_root) == 64
    assert [call[2] for call in target.calls] == ["GET", "GET", "POST", "GET", "POST", "GET"]
    serialized = str(result.to_dict())
    assert SOURCE_ID not in serialized and PEER_ID not in serialized
    assert "session-source" not in serialized


@pytest.mark.asyncio
async def test_redirect_ack_without_owner_404_is_unverified(monkeypatch):
    target = _NativeTarget(false_success=True)
    monkeypatch.setattr(cleanup, "SNDReplayTransport", lambda **_kwargs: target)
    result = await cleanup.cleanup_val_owned_capture_pair(**_args())
    assert result.verified is False
    assert result.account_binding_verified is True
    assert result.orphaned_owned_state_possible is True
    assert result.delete_statuses == (303, 303)
    assert result.delete_dispatched == (True, True)
    assert result.verification_statuses == (200, 200)
    assert result.opaque_redirects_verified is False
    assert len(target.calls) == 6


@pytest.mark.asyncio
async def test_identity_mismatch_still_cleans_but_cannot_bind_accounts(monkeypatch):
    target = _NativeTarget(identity_mismatch=True)
    monkeypatch.setattr(cleanup, "SNDReplayTransport", lambda **_kwargs: target)
    result = await cleanup.cleanup_val_owned_capture_pair(**_args())
    assert result.verified is True
    assert result.account_binding_verified is False
    assert result.orphaned_owned_state_possible is False
    assert [call[2] for call in target.calls] == ["GET", "POST", "GET", "POST", "GET"]


@pytest.mark.asyncio
async def test_native_opaque_redirect_with_owner_404_is_verified(monkeypatch):
    target = _NativeTarget(opaque_redirect=True)
    monkeypatch.setattr(cleanup, "SNDReplayTransport", lambda **_kwargs: target)
    result = await cleanup.cleanup_val_owned_capture_pair(**_args())
    assert result.verified is True
    assert result.account_binding_verified is True
    assert result.orphaned_owned_state_possible is False
    assert result.delete_statuses == (0, 0)
    assert result.delete_dispatched == (True, True)
    assert result.verification_statuses == (404, 404)
    assert result.policy_skips == 0
    assert result.opaque_redirects_verified is True
    assert result.requests_attempted == 6
    assert result.to_dict()["delete_statuses"] == [0, 0]


@pytest.mark.asyncio
async def test_runtime_policy_denial_status_zero_is_unsent(monkeypatch):
    target = _NativeTarget(opaque_redirect=True)
    # A 404 caused by unrelated deletion must not turn an unsent POST into proof.
    target.deleted.update({SOURCE_ID, PEER_ID})
    monkeypatch.setattr(cleanup, "SNDReplayTransport", lambda **_kwargs: target)
    args = _args()
    base_scope = args["scope_filter"]
    args["scope_filter"] = lambda url: (
        base_scope(url)
        and not (url.endswith("/delete") and len(target.calls) >= 2)
    )
    result = await cleanup.cleanup_val_owned_capture_pair(**args)
    assert result.verified is False
    assert result.orphaned_owned_state_possible is True
    assert result.delete_statuses == (None, None)
    assert result.delete_dispatched == (False, False)
    assert result.policy_skips == 2
    assert result.opaque_redirects_verified is False
    assert result.verification_statuses == (404, 404)
    assert all(call[2] != "POST" for call in target.calls)


@pytest.mark.asyncio
async def test_native_transport_exception_does_not_claim_dispatch(monkeypatch):
    target = _NativeTarget(opaque_redirect=True, source_delete_error=True)
    monkeypatch.setattr(cleanup, "SNDReplayTransport", lambda **_kwargs: target)
    result = await cleanup.cleanup_val_owned_capture_pair(**_args())
    assert result.verified is False
    assert result.orphaned_owned_state_possible is True
    assert result.delete_statuses == (None, 0)
    assert result.delete_dispatched == (False, True)
    assert result.verification_statuses == (200, 404)
    assert result.opaque_redirects_verified is False


@pytest.mark.asyncio
async def test_partial_capture_removes_known_document_but_never_claims_clean_pair(
    monkeypatch,
):
    target = _NativeTarget(opaque_redirect=True)
    monkeypatch.setattr(cleanup, "SNDReplayTransport", lambda **_kwargs: target)
    args = _args()
    result = await cleanup.cleanup_val_owned_partial_capture(
        target_origin=args["target_origin"],
        authorization=args["authorization"],
        scope_filter=args["scope_filter"],
        capture=args["source_capture"],
        persona=args["source_persona"],
    )
    assert result.known_document_absent is True
    assert result.delete_dispatched is True
    assert result.delete_status == 0
    assert result.verification_status == 404
    assert result.orphaned_owned_state_possible is True
    assert [call[2] for call in target.calls] == ["POST", "GET"]
    assert all(call[1] == "session-source" for call in target.calls)


@pytest.mark.asyncio
async def test_partial_capture_refuses_ambiguous_lineage_before_cleanup_traffic(
    monkeypatch,
):
    target = _NativeTarget()
    monkeypatch.setattr(cleanup, "SNDReplayTransport", lambda **_kwargs: target)
    args = _args()
    source = args["source_capture"]
    ambiguous = PersonaCaptureArtifact(
        persona_id=source.persona_id,
        path=source.path,
        records=(*source.records, source.records[0]),
        captured_bytes=source.captured_bytes,
        limit_reached=False,
        page_url=source.page_url,
        session_id=source.session_id,
    )
    with pytest.raises(cleanup.ValOwnedCleanupDenied, match="create_lineage_ambiguous"):
        await cleanup.cleanup_val_owned_partial_capture(
            target_origin=args["target_origin"],
            authorization=args["authorization"],
            scope_filter=args["scope_filter"],
            capture=ambiguous,
            persona=args["source_persona"],
        )
    assert target.calls == []


@pytest.mark.asyncio
async def test_partial_capture_delete_ack_without_absence_remains_unverified(
    monkeypatch,
):
    target = _NativeTarget(false_success=True)
    monkeypatch.setattr(cleanup, "SNDReplayTransport", lambda **_kwargs: target)
    args = _args()
    result = await cleanup.cleanup_val_owned_partial_capture(
        target_origin=args["target_origin"],
        authorization=args["authorization"],
        scope_filter=args["scope_filter"],
        capture=args["source_capture"],
        persona=args["source_persona"],
    )
    assert result.delete_dispatched is True
    assert result.delete_status == 303
    assert result.verification_status == 200
    assert result.known_document_absent is False
    assert result.orphaned_owned_state_possible is True


@pytest.mark.asyncio
async def test_ambiguous_capture_or_missing_workflow_denies_before_traffic(monkeypatch):
    target = _NativeTarget()
    monkeypatch.setattr(cleanup, "SNDReplayTransport", lambda **_kwargs: target)
    args = _args()
    args["source_capture"] = PersonaCaptureArtifact(
        persona_id="source",
        path="/unused/source",
        records=(*args["source_capture"].records, args["source_capture"].records[0]),
        captured_bytes=1024,
        limit_reached=False,
        page_url=f"{ORIGIN}/capture/document-create-use",
        session_id="session-source",
    )
    with pytest.raises(cleanup.ValOwnedCleanupDenied, match="create_lineage_ambiguous"):
        await cleanup.cleanup_val_owned_capture_pair(**args)
    args = _args()
    args["authorization"] = _envelope(cleanup_workflow=False)
    with pytest.raises(cleanup.ValOwnedCleanupDenied, match="authorization_denied"):
        await cleanup.cleanup_val_owned_capture_pair(**args)
    monkeypatch.setattr(
        cleanup.socket, "getaddrinfo",
        lambda *_args, **_kwargs: [(None, None, None, "", ("192.0.2.7", 443))],
    )
    with pytest.raises(cleanup.ValOwnedCleanupDenied, match="host_not_loopback"):
        await cleanup.cleanup_val_owned_capture_pair(**_args())
    assert target.calls == []
