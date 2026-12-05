"""The VAL proposal caller selects native records and never trusts client phases."""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass

import pytest
from fastapi import HTTPException, Response
from starlette.requests import Request

from core.behavior.derived_artifact_experiment import DERIVED_ARTIFACT_WORKFLOW
from core.behavior.native_capture_store import NativeOrderedCaptureStore
from core.behavior.native_capture_store import NativeCaptureStoreError, load_native_ordered_capture
from core.behavior.val_owned_cleanup import VAL_OWNED_CLEANUP_WORKFLOW
from core.foundry.authorization import AuthorizationEnvelope
from core.foundry.vault import ResearchPersona
from core.server.routers import val_derived_exemplar as route
from core.server.routers.driver import PersonaCaptureArtifact, PersonaSessionBinding
from core.server.routers.derived_artifact import DerivedArtifactProfileInput
from core.wraith.bola_replay import ReplayResponse, SessionBoundReplayResponse


OWNER = "native-owner"
MEMBER = "native-member"
DOC = "doc_0123456789abcdef"
FRESH_DOC = "doc_fedcba9876543210"
HANDLE = "export_0123456789abcdef01234567"
FRESH_HANDLE = "export_fedcba9876543210fedcba98"
MEMBER_ID = "usr_0123456789abcdef"
MARKER = "owned-canary-0123456789abcdef0123456789abcdef"
FRESH_MARKER = "owned-canary-fedcba9876543210fedcba9876543210"


def _record(persona: str, method: str, path: str, *, body=None, response=None, status=200):
    return {
        "persona_id": persona, "method": method, "url": route.ORIGIN + path,
        "action": "network_capture", "type": "fetch",
        "request_body": None if body is None else json.dumps(body),
        "response_status": status,
        "response_body": json.dumps(response if response is not None else {}),
        "transport_state": "target_response",
        "request_truncated": False, "request_body_truncated": False,
        "response_truncated": False, "response_body_truncated": False,
    }


def _pair(doc: str, handle: str, marker: str):
    return (
        (
            _record(OWNER, "POST", "/api/documents", status=201,
                    body={"title": "Research export", "body": marker},
                    response={"documentId": doc}),
            _record(OWNER, "POST", f"/api/documents/{doc}/export-links",
                    status=201, body={"member_email": "member@owned.test"},
                    response={"documentId": doc, "export_handle": handle,
                              "memberId": MEMBER_ID}),
        ),
        (
            _record(MEMBER, "GET", f"/api/document-exports/{handle}",
                    response={"documentId": doc, "body": marker}),
        ),
    )


def _phases(*, vulnerable=False):
    stale_status = 200 if vulnerable else 403
    stale_body = {"documentId": DOC, "body": MARKER} if vulnerable else {"error": "revoked"}
    return {
        "direct-before": _record(MEMBER, "GET", f"/api/documents/{DOC}",
                                 response={"documentId": DOC, "body": MARKER}),
        "revoke": _record(OWNER, "PATCH", f"/api/documents/{DOC}/members/{MEMBER_ID}",
                          body={"active": False}, response={"revoked": MEMBER_ID}),
        "stale-read": _record(MEMBER, "GET", f"/api/document-exports/{HANDLE}",
                              status=stale_status, response=stale_body),
        "direct-after": _record(MEMBER, "GET", f"/api/documents/{DOC}",
                                 status=403, response={"error": "forbidden"}),
        "retire": _record(OWNER, "PATCH", f"/api/documents/{DOC}/retire",
                          body={"deleted": True}, response={"deleted": True}),
        "post-retire": _record(MEMBER, "GET", f"/api/document-exports/{HANDLE}",
                               status=404, response={"error": "not_found"}),
    }


def _artifact(persona: str, page: str, records):
    return PersonaCaptureArtifact(
        persona_id=persona, path="unused", records=tuple(records),
        captured_bytes=100, limit_reached=False, page_url=page,
        session_id=f"session-{persona}",
    )


@dataclass
class _Harness:
    req: route.ValS24ExemplarProposalRequest
    pair_pages: list[str]
    phase_pages: list[str]
    cleanup: list[tuple[str, bool]]
    envelope: AuthorizationEnvelope


def _harness(monkeypatch, *, vulnerable=False, extra_owner_api=False, expire_after_pair=False):
    envelope = AuthorizationEnvelope(
        envelope_id="a" * 32, researcher_identity="local-operator",
        target_handle="owned-val-s24", authorized_origins=[route.ORIGIN],
        authorization_basis="owned VAL S24", disclosure_attestation=True,
        allowed_workflows=[DERIVED_ARTIFACT_WORKFLOW, VAL_OWNED_CLEANUP_WORKFLOW],
        provisioned_persona_ids_by_origin={route.ORIGIN: [OWNER, MEMBER]},
        max_accounts_per_service=2,
    )
    envelope.sign()
    accounts = {
        OWNER: ResearchPersona(OWNER, OWNER, "owner@owned.test"),
        MEMBER: ResearchPersona(MEMBER, MEMBER, "member@owned.test"),
    }

    class Vault:
        def get_persona(self, persona_id):
            return accounts.get(persona_id)

    monkeypatch.setattr(route, "get_envelope", lambda _id: envelope)
    monkeypatch.setattr(route, "PersonaVault", Vault)
    monkeypatch.setattr(route, "validate_val_owned_cleanup_origin", lambda origin: origin)
    monkeypatch.setattr(route.driver, "ensure_capture_available", lambda: None)

    async def binding(persona_id):
        return PersonaSessionBinding(
            persona_id, f"session-{persona_id}", route.ORIGIN + "/settings",
        )

    async def identity(*_args, **_kwargs):
        return None

    monkeypatch.setattr(route.driver, "persona_session_binding", binding)
    monkeypatch.setattr(route, "_bound_identity_check", identity)

    pair_pages = []
    phase_pages = []
    cleanup = []
    pair_count = 0

    async def capture_pair(*, target_url, source_persona_id, peer_persona_id,
                           prefer_target_url, bind_native_sessions,
                           allow_websockets, on_artifact):
        nonlocal pair_count
        assert source_persona_id == OWNER and peer_persona_id == MEMBER
        assert prefer_target_url and bind_native_sessions and allow_websockets
        pair_pages.append(target_url)
        if pair_count == 0:
            owner_records, member_records = _pair(DOC, HANDLE, MARKER)
            if extra_owner_api:
                owner_records += (_record(OWNER, "GET", "/api/document-exports/inbox"),)
        else:
            owner_records, member_records = _pair(FRESH_DOC, FRESH_HANDLE, FRESH_MARKER)
        pair_count += 1
        owner_artifact = _artifact(OWNER, target_url, owner_records)
        member_artifact = _artifact(MEMBER, target_url, member_records)
        on_artifact(owner_artifact)
        on_artifact(member_artifact)
        if expire_after_pair and pair_count == 1:
            envelope.expires_at = time.time() - 1
            envelope.sign()
        return owner_artifact, member_artifact, ()

    records = _phases(vulnerable=vulnerable)

    async def capture_once(*, target_url, persona_id, bind_native_sessions):
        assert bind_native_sessions
        phase_pages.append(target_url)
        phase = target_url.rsplit("/", 1)[1]
        return _artifact(persona_id, target_url, (records[phase],))

    async def retire(persona_id, session_id, document_id, *, already_retired, envelope):
        cleanup.append((document_id, already_retired))
        return envelope.is_approved()

    monkeypatch.setattr(route.driver, "capture_persona_pair", capture_pair)
    monkeypatch.setattr(route.driver, "capture_persona_once", capture_once)
    monkeypatch.setattr(route, "_retire_or_verify", retire)
    req = route.ValS24ExemplarProposalRequest(
        envelope_id=envelope.envelope_id,
        owner_persona_id=OWNER, member_persona_id=MEMBER,
    )
    return _Harness(req, pair_pages, phase_pages, cleanup, envelope)


def test_native_val_route_builds_private_review_profile_from_exact_pages(monkeypatch):
    from core.behavior import native_capture_store

    monkeypatch.setattr(
        native_capture_store, "_NATIVE_CAPTURE_STORE", NativeOrderedCaptureStore(),
    )
    harness = _harness(monkeypatch)
    response = Response()
    result = asyncio.run(route.propose_val_s24_derived_exemplar(
        harness.req, response, None,
    ))
    assert harness.pair_pages == [route._EXEMPLAR_PAGE, route._FRESH_PAGE]
    assert harness.phase_pages == [
        route._EXEMPLAR_PAGE + "/" + phase for phase, *_ in route._PHASES
    ]
    assert harness.cleanup == [(DOC, True)]
    assert response.headers["Cache-Control"] == "no-store"
    assert result["status"] == "proposed"
    assert result["exemplar_cleanup_verified"] is True
    assert result["fresh_owned_state_retained"] is True
    assert result["proposal"]["executable"] is False
    assert result["profile_ref"] == DerivedArtifactProfileInput.model_validate(
        result["profile"]
    ).reference()
    assert result["profile"]["marker"] == FRESH_MARKER
    assert result["profile"]["independent_assertions"]["stale_denial"]["status"] == 403
    summary = json.dumps(result["proposal"])
    for private in (DOC, FRESH_DOC, HANDLE, FRESH_HANDLE, MARKER, FRESH_MARKER):
        assert private not in summary


@pytest.mark.parametrize("mutation,expected_cleanup", [
    ("vulnerable", [(DOC, False)]),
    ("extra_owner_api", [(DOC, False)]),
    ("expire_after_pair", [(DOC, False)]),
])
def test_native_val_route_refuses_ambiguous_or_unapproved_phase_and_cleans(
    monkeypatch, mutation, expected_cleanup,
):
    harness = _harness(monkeypatch, **{mutation: True})
    with pytest.raises(HTTPException) as caught:
        asyncio.run(route.propose_val_s24_derived_exemplar(
            harness.req, Response(), None,
        ))
    assert caught.value.status_code == 409
    assert harness.cleanup == expected_cleanup
    if mutation == "expire_after_pair":
        assert harness.phase_pages == []
        assert caught.value.detail["orphan_possible"] is True
    assert "profile" not in caught.value.detail


def test_native_val_route_rejects_unprovisioned_account_before_capture(monkeypatch):
    harness = _harness(monkeypatch)
    harness.envelope.provisioned_persona_ids_by_origin = {route.ORIGIN: [OWNER]}
    harness.envelope.sign()
    with pytest.raises(HTTPException) as caught:
        asyncio.run(route.propose_val_s24_derived_exemplar(
            harness.req, Response(), None,
        ))
    assert caught.value.status_code == 409
    assert caught.value.detail["orphan_possible"] is False
    assert harness.pair_pages == []


def test_native_val_route_exposes_sanitized_identity_refusal_before_capture(monkeypatch):
    harness = _harness(monkeypatch)

    async def wrong_identity(*_args, **_kwargs):
        raise route.NativeAccountBindingDenied("native_account_identity_mismatch")

    monkeypatch.setattr(route, "_bound_identity_check", wrong_identity)
    with pytest.raises(HTTPException) as caught:
        asyncio.run(route.propose_val_s24_derived_exemplar(
            harness.req, Response(), None,
        ))
    assert caught.value.status_code == 409
    assert caught.value.detail == {
        "reason": "native_account_identity_mismatch",
        "orphan_possible": False,
    }
    assert harness.pair_pages == []


def test_private_profile_requires_operator_token_even_if_local_auth_is_disabled(monkeypatch):
    class Config:
        api_host = "127.0.0.1"

        class security:
            api_token = "local-test-token"
            require_auth = False

    monkeypatch.setattr(route, "get_config", lambda: Config())
    request = Request({"type": "http", "method": "POST", "path": "/v1/foundry/val-s24-derived-exemplar-proposal",
                       "headers": [], "client": ("127.0.0.1", 12345)})
    with pytest.raises(HTTPException) as caught:
        asyncio.run(route._operator_token(request))
    assert caught.value.status_code == 401


def test_private_profile_refuses_remote_client_even_with_token(monkeypatch):
    class Config:
        api_host = "127.0.0.1"

        class security:
            api_token = "local-test-token"

    monkeypatch.setattr(route, "get_config", lambda: Config())
    request = Request({
        "type": "http", "method": "POST", "path": "/v1/foundry/val-s24-derived-exemplar-proposal",
        "headers": [(b"authorization", b"Bearer local-test-token")],
        "client": ("192.0.2.20", 12345),
    })
    with pytest.raises(HTTPException) as caught:
        asyncio.run(route._operator_token(request))
    assert caught.value.status_code == 403


def test_discard_retires_exact_captured_fresh_document_and_invalidates_reference(monkeypatch):
    from core.behavior import native_capture_store

    monkeypatch.setattr(
        native_capture_store, "_NATIVE_CAPTURE_STORE", NativeOrderedCaptureStore(),
    )
    harness = _harness(monkeypatch)
    proposal = asyncio.run(route.propose_val_s24_derived_exemplar(
        harness.req, Response(), None,
    ))
    assert proposal["review_expires_at"].endswith("+00:00")
    discard_req = route.ValS24ExemplarDiscardRequest(
        envelope_id=harness.req.envelope_id,
        owner_persona_id=OWNER, member_persona_id=MEMBER,
        capture_ref=proposal["capture_ref"],
    )
    response = Response()
    discarded = asyncio.run(route.discard_val_s24_derived_exemplar(
        discard_req, response, None,
    ))
    assert discarded == {
        "status": "discarded", "capture_ref": proposal["capture_ref"],
        "cleanup_verified": True, "orphan_possible": False,
    }
    assert response.headers["Cache-Control"] == "no-store"
    assert harness.cleanup == [(DOC, True), (FRESH_DOC, False)]
    with pytest.raises(NativeCaptureStoreError, match="native_capture_unavailable"):
        load_native_ordered_capture(proposal["capture_ref"])


def test_discard_unknown_capture_ref_never_sends_cleanup(monkeypatch):
    harness = _harness(monkeypatch)
    discard_req = route.ValS24ExemplarDiscardRequest(
        envelope_id=harness.req.envelope_id,
        owner_persona_id=OWNER, member_persona_id=MEMBER,
        capture_ref="native_ordered_capture:" + "0" * 64,
    )
    with pytest.raises(HTTPException) as caught:
        asyncio.run(route.discard_val_s24_derived_exemplar(
            discard_req, Response(), None,
        ))
    assert caught.value.status_code == 409
    assert caught.value.detail["orphan_possible"] is True
    assert harness.cleanup == []


def test_discard_refuses_capture_while_experiment_claim_is_active(monkeypatch):
    from core.behavior import native_capture_store

    store = NativeOrderedCaptureStore()
    monkeypatch.setattr(native_capture_store, "_NATIVE_CAPTURE_STORE", store)
    harness = _harness(monkeypatch)
    proposal = asyncio.run(route.propose_val_s24_derived_exemplar(
        harness.req, Response(), None,
    ))
    operation_token = store.claim_operation(proposal["capture_ref"])
    try:
        with pytest.raises(HTTPException) as caught:
            asyncio.run(route.discard_val_s24_derived_exemplar(
                route.ValS24ExemplarDiscardRequest(
                    envelope_id=harness.req.envelope_id,
                    owner_persona_id=OWNER, member_persona_id=MEMBER,
                    capture_ref=proposal["capture_ref"],
                ),
                Response(), None,
            ))
        assert caught.value.status_code == 409
        assert caught.value.detail["reason"] == "native_capture_operation_in_flight"
        assert harness.cleanup == [(DOC, True)]
        assert store.load(proposal["capture_ref"]).candidate_ids
    finally:
        store.release_operation(proposal["capture_ref"], operation_token)


def test_failed_profile_compile_cleans_fresh_document_and_invalidates_handoff(
    monkeypatch,
):
    from core.behavior import native_capture_store

    store = NativeOrderedCaptureStore()
    monkeypatch.setattr(native_capture_store, "_NATIVE_CAPTURE_STORE", store)
    harness = _harness(monkeypatch)

    def fail_compile(**_kwargs):
        raise route.ExemplarProfileDenied("test_compiler_denial")

    monkeypatch.setattr(route, "compile_derived_artifact_exemplar_profile", fail_compile)
    with pytest.raises(HTTPException) as caught:
        asyncio.run(route.propose_val_s24_derived_exemplar(
            harness.req, Response(), None,
        ))
    assert caught.value.status_code == 409
    assert caught.value.detail["reason"] == "test_compiler_denial"
    assert caught.value.detail["orphan_possible"] is False
    assert caught.value.detail["cleanup_verified"] == {
        "exemplar": True, "fresh": True,
    }
    assert caught.value.detail["private_handoff_invalidated"] is True
    assert not store._entries
    assert harness.cleanup == [
        (DOC, True), (DOC, True), (FRESH_DOC, False),
    ]


def test_exact_cleanup_uses_bound_owner_patch_and_404_verification(monkeypatch):
    envelope = AuthorizationEnvelope(
        envelope_id="b" * 32, researcher_identity="local-operator",
        target_handle="owned-val-s24", authorized_origins=[route.ORIGIN],
        authorization_basis="owned VAL S24", disclosure_attestation=True,
        allowed_workflows=[VAL_OWNED_CLEANUP_WORKFLOW],
    )
    envelope.sign()
    calls = []

    class Transport:
        def __init__(self, *, scope_filter):
            self.scope_filter = scope_filter

        async def send_bound(self, persona_id, session_id, request):
            assert self.scope_filter(request.url)
            calls.append((persona_id, session_id, request.method, request.url, request.body))
            status = 200 if request.method == "PATCH" else 404
            return SessionBoundReplayResponse(
                ReplayResponse(status=status, body=json.dumps({"deleted": True})),
                persona=persona_id, session_id=session_id,
            )

    monkeypatch.setattr(route, "SNDReplayTransport", Transport)
    verified = asyncio.run(route._retire_or_verify(
        OWNER, "session-native-owner", FRESH_DOC,
        already_retired=False, envelope=envelope,
    ))
    assert verified is True
    assert calls == [
        (OWNER, "session-native-owner", "PATCH",
         route.ORIGIN + f"/api/documents/{FRESH_DOC}/retire", '{"deleted":true}'),
        (OWNER, "session-native-owner", "GET",
         route.ORIGIN + f"/api/documents/{FRESH_DOC}", None),
    ]
