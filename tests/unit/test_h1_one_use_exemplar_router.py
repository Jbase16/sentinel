"""Hermetic production-caller contract for H1 native one-use observations."""

from __future__ import annotations

import asyncio
import copy
from types import SimpleNamespace

import pytest
from fastapi import HTTPException, Response
from pydantic import ValidationError

from core.behavior.lineage import ValueLineageLedger
from core.behavior.native_capture_store import LoadedNativeOrderedCapture
from core.behavior.normalize import stable_hash
from core.server.routers import h1_one_use_exemplar as route
from core.server.routers.driver import PersonaCaptureArtifact
from core.wraith.bola_replay import ReplayResponse, SessionBoundReplayResponse
from tests.unit.test_derived_artifact_one_use_exemplar_profile import (
    MEMBER, MEMBER_EMAIL, MEMBER_SESSION, ORIGIN, OWNER, OWNER_SESSION, _fixture,
)


def _capture(records: list[dict]) -> LoadedNativeOrderedCapture:
    ledger = ValueLineageLedger(records)
    return LoadedNativeOrderedCapture(
        capture_ref=stable_hash("native_ordered_capture", ledger.capture_digest),
        target_origin=ORIGIN,
        source_persona_id=OWNER,
        peer_persona_id=MEMBER,
        envelope_id="a" * 32,
        envelope_signature="b" * 64,
        source_session_id=OWNER_SESSION,
        peer_session_id=MEMBER_SESSION,
        candidate_ids=tuple(item.candidate_id for item in ledger.artifact_candidates),
        ordered_records=tuple(records),
    )


def _patch_context(monkeypatch, *, accept_url=None):
    envelope = SimpleNamespace(
        envelope_id="a" * 32, attestation_signature="b" * 64,
    )
    snapshot = SimpleNamespace(
        target_origin=ORIGIN, handle="owned_program", review_digest="d" * 64,
    )
    admission = SimpleNamespace(allows=accept_url or (lambda url: url.startswith(ORIGIN + "/")))
    owner = SimpleNamespace(persona_id=OWNER, email="alice@owned.test")
    member = SimpleNamespace(persona_id=MEMBER, email=MEMBER_EMAIL)
    sessions = {OWNER: OWNER_SESSION, MEMBER: MEMBER_SESSION}

    async def context(**kwargs):
        assert kwargs["envelope_id"] == envelope.envelope_id
        assert kwargs["h1_program_handle"] == snapshot.handle
        if kwargs.get("expected_review_digest") is not None:
            assert kwargs["expected_review_digest"] == snapshot.review_digest
        return envelope, snapshot, admission, owner, member, sessions

    async def identity(**kwargs):
        assert kwargs["identity_url"] == ORIGIN + "/identity"
        return "/account/email"

    async def binding(persona_id):
        return SimpleNamespace(
            persona_id=persona_id,
            session_id=sessions[persona_id],
            current_url=ORIGIN + "/research",
        )

    monkeypatch.setattr(route, "_context", context)
    monkeypatch.setattr(route, "_identity_pointer", identity)
    monkeypatch.setattr(route.driver, "persona_session_binding", binding)
    monkeypatch.setattr(route.PersonaVault, "get_persona", lambda self, persona_id: (
        owner if persona_id == OWNER else member
    ))


def _start_request(base: LoadedNativeOrderedCapture):
    return route.StartH1OneUseExemplarRequest.model_construct(
        envelope_id="a" * 32,
        h1_program_handle="owned_program",
        identity_url=ORIGIN + "/identity",
        exemplar_capture_ref=base.capture_ref,
        exemplar_candidate_id=base.candidate_ids[0],
        owner_persona_id=OWNER,
        member_persona_id=MEMBER,
    )


def test_schema_rejects_client_supplied_raw_exchanges_or_phase_urls():
    fields = {
        "envelope_id": "a" * 32,
        "h1_program_handle": "owned_program",
        "identity_url": ORIGIN + "/identity",
        "exemplar_capture_ref": "native_ordered_capture:" + "b" * 64,
        "exemplar_candidate_id": "artifact_lineage_candidate:" + "c" * 64,
        "owner_persona_id": "d" * 32,
        "member_persona_id": "e" * 32,
    }
    with pytest.raises(ValidationError):
        route.StartH1OneUseExemplarRequest.model_validate(fields | {"raw_records": []})
    with pytest.raises(ValidationError):
        route.ObserveH1OneUsePhaseRequest.model_validate({
            "session_ref": "h1_one_use_exemplar_session:" + "f" * 64,
            "phase_index": 0, "phase_url": ORIGIN + "/api/private",
        })


def test_path_specific_same_origin_h1_asset_refused_before_observation():
    dto = SimpleNamespace(
        in_scope=[SimpleNamespace(asset_type="URL", asset_identifier=ORIGIN + "/private/")],
        out_of_scope=[],
    )
    snapshot = SimpleNamespace(target_origin=ORIGIN, dto=dto)
    with pytest.raises(route.H1OneUseExemplarDenied, match="path_specific_native_fence"):
        route._unrestricted_observation_origin(snapshot)
    dto.in_scope = [SimpleNamespace(asset_type="URL", asset_identifier=ORIGIN)]
    route._unrestricted_observation_origin(snapshot)


def test_identity_pointer_refuses_duplicate_or_ambiguous_email():
    assert route._json_identity_pointer(
        '{"account":{"email":"alice@owned.test"}}', "alice@owned.test",
    ) == "/account/email"
    with pytest.raises(route.H1OneUseExemplarDenied):
        route._json_identity_pointer(
            '{"email":"alice@owned.test","email":"alice@owned.test"}',
            "alice@owned.test",
        )
    with pytest.raises(route.H1OneUseExemplarDenied):
        route._json_identity_pointer(
            '{"email":"alice@owned.test","profile":"alice@owned.test"}',
            "alice@owned.test",
        )


@pytest.mark.parametrize("anonymous_status", [401, 403, 200])
def test_identity_pointer_requires_native_anonymous_denial_then_each_account(
    monkeypatch, anonymous_status,
):
    owner = SimpleNamespace(persona_id=OWNER, email="alice@owned.test")
    member = SimpleNamespace(persona_id=MEMBER, email=MEMBER_EMAIL)
    sessions = {OWNER: OWNER_SESSION, MEMBER: MEMBER_SESSION}
    calls = []

    class NoWaitPacer:
        def __init__(self, *, minimum_interval_seconds):
            assert minimum_interval_seconds == 1.0

        async def before_request(self):
            return None

    class BoundTransport:
        def __init__(self, *, scope_filter):
            assert scope_filter(ORIGIN + "/identity")

        async def send_bound(self, persona, session_id, request, **kwargs):
            assert request.url == ORIGIN + "/identity"
            assert request.method == "GET"
            assert request.redirect_mode == "manual"
            assert kwargs["provisioned_identity_verification"] is True
            anonymous = kwargs["omit_credentials"]
            calls.append((persona, session_id, anonymous))
            assert request.max_response_chars == (1024 if anonymous else 32768)
            email = owner.email if persona == OWNER else member.email
            return SessionBoundReplayResponse(
                response=ReplayResponse(
                    status=anonymous_status if anonymous else 200,
                    body="denied" if anonymous else '{"account":{"email":"' + email + '"}}',
                ),
                persona=persona,
                session_id=session_id,
                auth_mode=(
                    "provisioned_anonymous_cookie_omit" if anonymous
                    else "provisioned_cookie_only"
                ),
            )

    monkeypatch.setattr(route, "H1RequestPacer", NoWaitPacer)
    monkeypatch.setattr(route, "SNDReplayTransport", BoundTransport)

    async def exercise():
        return await route._identity_pointer(
            identity_url=ORIGIN + "/identity", origin=ORIGIN,
            admission=SimpleNamespace(allows=lambda url: url == ORIGIN + "/identity"),
            owner=owner, member=member, sessions=sessions,
        )

    if anonymous_status == 200:
        with pytest.raises(route.H1OneUseExemplarDenied, match="public_or_unproven"):
            asyncio.run(exercise())
        assert calls == [(OWNER, OWNER_SESSION, True)]
    else:
        assert asyncio.run(exercise()) == "/account/email"
        assert calls == [
            (OWNER, OWNER_SESSION, True), (OWNER, OWNER_SESSION, False),
            (MEMBER, MEMBER_SESSION, True), (MEMBER, MEMBER_SESSION, False),
        ]


def test_generic_caller_uses_server_records_and_emits_inert_private_proposal(monkeypatch):
    kwargs, old, fresh_values = _fixture()
    base_records = copy.deepcopy(kwargs["exemplar_records"][:4])
    phases = copy.deepcopy(kwargs["exemplar_records"][4:])
    base = _capture(base_records)
    fresh = kwargs["fresh_capture"]
    _patch_context(monkeypatch)
    monkeypatch.setattr(route, "load_native_ordered_capture", lambda ref, **ignored: (
        base if ref == base.capture_ref else fresh
    ))
    route._SESSIONS.clear()
    seen_live = []

    async def observe(*, target_url, persona_id, dwell_seconds, on_started):
        assert target_url == ORIGIN + "/research"
        assert dwell_seconds == 0.1
        index = len(next(iter(route._SESSIONS.values())).phase_refs)
        record = phases[index]
        assert record["persona_id"] == persona_id
        on_started()
        seen_live.append(next(iter(route._SESSIONS.values())).phase_live)
        return PersonaCaptureArtifact(
            persona_id=persona_id, path="/private/unused",
            records=(record,), captured_bytes=1024,
            limit_reached=False, page_url=target_url,
            session_id=OWNER_SESSION if persona_id == OWNER else MEMBER_SESSION,
        )

    monkeypatch.setattr(route.driver, "capture_persona_observation", observe)

    async def exercise():
        started = await route.start_h1_one_use_exemplar(
            _start_request(base), Response(), None,
        )
        session_ref = started["session_ref"]
        assert started["next_phase"] == "wrong_actor"
        assert started["executable"] is False
        with pytest.raises(HTTPException) as wrong:
            await route.observe_h1_one_use_phase(
                route.ObserveH1OneUsePhaseRequest.model_construct(
                    session_ref=session_ref, phase_index=1, dwell_seconds=0.1,
                ), Response(), None,
            )
        assert wrong.value.status_code == 409
        for index in range(10):
            summary = await route.observe_h1_one_use_phase(
                route.ObserveH1OneUsePhaseRequest.model_construct(
                    session_ref=session_ref, phase_index=index,
                    dwell_seconds=0.1,
                ), Response(), None,
            )
            assert summary["phase_index"] == index + 1
            assert summary["capture_live"] is False
        result = await route.finish_h1_one_use_exemplar(
            route.FinishH1OneUseExemplarRequest.model_construct(
                session_ref=session_ref,
                fresh_capture_ref=fresh.capture_ref,
                fresh_candidate_id=kwargs["fresh_candidate_id"],
            ), Response(), None,
        )
        assert result["status"] == "proposed"
        assert result["executable"] is False
        assert result["finding_authority"] is False
        assert result["promotion_authority"] is False
        assert result["fresh_cleanup_required_if_abandoned"] is True
        assert result["profile"]["marker"] == fresh_values[3]
        assert result["profile"]["identity_response_format"] == "json_email"
        assert result["profile"]["identity_email_pointer"] == "/account/email"
        assert result["profile"]["h1_min_request_interval_seconds"] == 1.0
        assert old[3] not in str(result["proposal"])
        assert MEMBER_EMAIL not in str(result["proposal"])
        assert session_ref not in route._SESSIONS

    asyncio.run(exercise())
    assert seen_live == [True] * 10


def test_observation_refuses_vulnerable_replay_without_profile(monkeypatch):
    kwargs, _, _ = _fixture()
    base = _capture(copy.deepcopy(kwargs["exemplar_records"][:4]))
    phases = copy.deepcopy(kwargs["exemplar_records"][4:])
    phases[2]["response_status"] = 200
    _patch_context(monkeypatch)
    monkeypatch.setattr(route, "load_native_ordered_capture", lambda *args, **kwargs: base)
    route._SESSIONS.clear()

    async def observe(*, target_url, persona_id, dwell_seconds, on_started):
        index = len(next(iter(route._SESSIONS.values())).phase_refs)
        on_started()
        return PersonaCaptureArtifact(
            persona_id=persona_id, path="/private/unused",
            records=(phases[index],), captured_bytes=1024,
            limit_reached=False, page_url=target_url,
            session_id=OWNER_SESSION if persona_id == OWNER else MEMBER_SESSION,
        )

    monkeypatch.setattr(route.driver, "capture_persona_observation", observe)

    async def exercise():
        session_ref = (await route.start_h1_one_use_exemplar(
            _start_request(base), Response(), None,
        ))["session_ref"]
        for index in (0, 1):
            await route.observe_h1_one_use_phase(
                route.ObserveH1OneUsePhaseRequest.model_construct(
                    session_ref=session_ref, phase_index=index,
                    dwell_seconds=0.1,
                ), Response(), None,
            )
        with pytest.raises(HTTPException) as denied:
            await route.observe_h1_one_use_phase(
                route.ObserveH1OneUsePhaseRequest.model_construct(
                    session_ref=session_ref, phase_index=2,
                    dwell_seconds=0.1,
                ), Response(), None,
            )
        assert denied.value.status_code == 409
        assert len(route._SESSIONS[session_ref].phase_refs) == 2
        await route.cancel_h1_one_use_exemplar(
            route.CancelH1OneUseExemplarRequest.model_construct(session_ref=session_ref), None,
        )
        assert session_ref not in route._SESSIONS

    asyncio.run(exercise())


def test_cancelled_native_observation_releases_live_session(monkeypatch):
    kwargs, _, _ = _fixture()
    base = _capture(copy.deepcopy(kwargs["exemplar_records"][:4]))
    _patch_context(monkeypatch)
    monkeypatch.setattr(route, "load_native_ordered_capture", lambda *args, **kw: base)
    route._SESSIONS.clear()

    async def cancelled_observation(*, target_url, persona_id, dwell_seconds, on_started):
        on_started()
        assert next(iter(route._SESSIONS.values())).phase_live is True
        raise asyncio.CancelledError()

    monkeypatch.setattr(
        route.driver, "capture_persona_observation", cancelled_observation,
    )

    async def exercise():
        session_ref = (await route.start_h1_one_use_exemplar(
            _start_request(base), Response(), None,
        ))["session_ref"]
        with pytest.raises(asyncio.CancelledError):
            await route.observe_h1_one_use_phase(
                route.ObserveH1OneUsePhaseRequest.model_construct(
                    session_ref=session_ref, phase_index=0, dwell_seconds=0.1,
                ), Response(), None,
            )
        assert route._SESSIONS[session_ref].phase_live is False
        assert (await route.cancel_h1_one_use_exemplar(
            route.CancelH1OneUseExemplarRequest.model_construct(
                session_ref=session_ref,
            ), None,
        ))["status"] == "canceled"
        assert session_ref not in route._SESSIONS

    asyncio.run(exercise())
