"""A real scan session binds repeatable Share receipts and exact HTTP scope."""

from __future__ import annotations

import asyncio
import json
import time
from types import SimpleNamespace

import httpx
import pytest
from fastapi import HTTPException

from core.base.scope import ScopeDecision
from core.base.session import ScanSession
from core.behavior.receipts import BehavioralReceiptStore
from core.bounty.h1_active_admission import H1ActiveAdmission
from core.foundry.authorization import AuthorizationEnvelope
from core.server.routers import h1_doppler_share_discovery as discovery
from core.server.routers import h1_doppler_share_effect as effect
from core.server.routers import h1_doppler_share_scan as scan
from core.server.routers import h1_doppler_share_trial as trial
from tests.unit import test_h1_doppler_share_effect_router as effect_fixtures
from tests.unit import test_h1_doppler_share_race_router as race_fixtures
from tests.unit import test_h1_doppler_share_trial_v4 as create_fixtures


_REVIEW_DIGEST = "a" * 64
_REVIEW = "h1_active_review_sha256:" + _REVIEW_DIGEST


class _ScopeRegistry:
    def __init__(self) -> None:
        self.denied: set[str] = set()

    def resolve(self, url: str):
        return SimpleNamespace(
            verdict=(
                ScopeDecision.DENY if url in self.denied else ScopeDecision.ALLOW
            ),
        )


class _H1Snapshot:
    target_origin = trial.ORIGIN
    required_basis_marker = _REVIEW
    review_digest = _REVIEW_DIGEST

    def admit(self, envelope, *, expected_review_digest=None):
        assert expected_review_digest in {None, self.review_digest}
        return H1ActiveAdmission(
            handle="doppler", target_origin=trial.ORIGIN,
            review_digest=self.review_digest, scope_digest="b" * 64,
            program_digest="c" * 64, exclusions_digest="d" * 64,
            authorization_envelope_id=envelope.envelope_id,
            authorization_signature=envelope.attestation_signature,
            _authorization=envelope,
            _allows=lambda url: url in {
                trial.HOME, trial.SEND, effect_fixtures._LINK,
            },
        )


class _Client:
    def credential_username(self) -> str:
        return "owned-h1-alias"


class _NoWaitPacer:
    def __init__(self, *, minimum_interval_seconds: float) -> None:
        assert minimum_interval_seconds == 1.0

    async def before_request(self) -> None:
        return None


class _State:
    def __init__(self) -> None:
        self.sessions: dict[str, ScanSession] = {}

    async def get_session(self, scan_id: str):
        return self.sessions.get(scan_id)


def _setup(monkeypatch, tmp_path, *, effect_mode: str = "denied"):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    receipts = BehavioralReceiptStore(tmp_path / "behavioral_receipts")
    state = _State()
    envelope = AuthorizationEnvelope(
        envelope_id="d" * 32, researcher_identity="owned-h1-alias",
        target_handle="doppler", authorized_origins=[trial.ORIGIN],
        authorization_basis=f"reviewed owned Share {_REVIEW}",
        disclosure_attestation=True,
        allowed_workflows=[
            trial._CREATE_WORKFLOW_SCAN, effect._RACE_WORKFLOW_SCAN,
        ],
    )
    envelope.sign()
    snapshot = _H1Snapshot()
    registry = _ScopeRegistry()
    create_requests: list[httpx.Request] = []
    effect_targets: list[race_fixtures._PairedTarget] = []

    def create_target(request: httpx.Request) -> httpx.Response:
        create_requests.append(request)
        if request.method == "GET" and str(request.url) == trial.HOME:
            return httpx.Response(
                200, content=b"<html>owned synthetic form</html>",
                headers={"content-type": "text/html; charset=utf-8"},
            )
        assert request.method == "POST" and str(request.url) == trial.SEND
        body = json.loads(request.content)
        assert body["expire_views"] == body["expire_days"] == "1"
        assert create_fixtures._PAYLOAD.canary not in request.content.decode()
        return httpx.Response(
            200, json={"link": effect_fixtures._LINK},
            headers={"content-type": "application/json"},
        )

    def effect_client(**kwargs):
        if len(effect_targets) == 0 or (
            effect_targets[-1].post_arrivals == 2
            and len(effect_targets[-1].requests) == 4
        ):
            effect_targets.append(race_fixtures._PairedTarget(effect_mode))
        return httpx.AsyncClient(
            transport=httpx.MockTransport(effect_targets[-1]),
            follow_redirects=False, trust_env=False,
            headers=kwargs.get("headers"),
        )

    monkeypatch.setattr(scan, "get_state", lambda: state)
    monkeypatch.setattr(scan, "get_envelope", lambda identifier: envelope if identifier == envelope.envelope_id else None)
    monkeypatch.setattr(trial, "get_envelope", lambda identifier: envelope if identifier == envelope.envelope_id else None)
    monkeypatch.setattr(effect, "get_envelope", lambda identifier: envelope if identifier == envelope.envelope_id else None)
    monkeypatch.setattr(trial, "HackerOneClient", _Client)
    monkeypatch.setattr(effect, "HackerOneClient", _Client)
    monkeypatch.setattr(trial, "BehavioralReceiptStore", lambda: receipts)
    monkeypatch.setattr(effect, "BehavioralReceiptStore", lambda: receipts)
    monkeypatch.setattr(scan, "BehavioralReceiptStore", lambda: receipts)
    monkeypatch.setattr(trial, "fetch_h1_active_snapshot", lambda *_args, **_kwargs: snapshot)
    monkeypatch.setattr(effect, "fetch_h1_active_snapshot", lambda *_args, **_kwargs: snapshot)
    monkeypatch.setattr(trial, "H1RequestPacer", _NoWaitPacer)
    monkeypatch.setattr(effect, "H1RequestPacer", _NoWaitPacer)
    monkeypatch.setattr(trial, "create_synthetic_share", lambda: create_fixtures._PAYLOAD)
    monkeypatch.setattr(discovery, "_parse_page", lambda _body: (
        "synthetic-csrf", "h1_doppler_share_page:" + "e" * 64,
    ))
    monkeypatch.setattr(
        trial, "create_async_client",
        lambda **kwargs: httpx.AsyncClient(
            transport=httpx.MockTransport(create_target),
            follow_redirects=False, trust_env=False,
            headers=kwargs.get("headers"),
        ),
    )
    monkeypatch.setattr(effect, "create_async_client", effect_client)
    monkeypatch.setattr(trial, "_prior_discovery_elapsed", lambda _receipts: pytest.fail(
        "scan attempt must not spend the historical trial gate"
    ))

    async def no_wait(_updated_at):
        return None

    monkeypatch.setattr(trial, "_pace_after_create", no_wait)

    def new_session() -> ScanSession:
        session = ScanSession(trial.HOME)
        session.scope_context = SimpleNamespace(
            scan_id=session.id, h1_active_admission=snapshot.admit(envelope),
            identity_headers={}, h1_required_per_request_header=None,
            registry=registry,
        )
        session.knowledge["h1_scope"] = {
            "active_review_digest": _REVIEW_DIGEST,
        }
        state.sessions[session.id] = session
        return session

    return SimpleNamespace(
        receipts=receipts, state=state, envelope=envelope,
        registry=registry, create_requests=create_requests,
        effect_targets=effect_targets, new_session=new_session,
    )


def _run(setup, session: ScanSession):
    return asyncio.run(scan.run_h1_doppler_share_scan_attempt(
        session=session, envelope_id=setup.envelope.envelope_id,
        scan_scope_filter=lambda url: url not in setup.registry.denied,
    ))


def test_scan_attempt_is_repeatable_across_sessions_and_spent_within_each(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    first = setup.new_session()
    first_result = _run(setup, first)
    assert first_result["status"] == "paired_read_denied_observed"
    assert first_result["application_request_count"] == 6
    assert first_result["orchestration_receipt"]["state"] == "completed"
    assert first_result["finding"] is None
    assert first_result["finding_authority"] is False
    assert first_result["promotion_authority"] is False
    assert "private_capture_ref" not in first_result
    assert create_fixtures._PAYLOAD.canary not in str(first_result)
    assert setup.receipts.load(trial._scan_create_fingerprint(first.id)).state == "completed"
    with pytest.raises(HTTPException) as replay:
        _run(setup, first)
    assert replay.value.status_code == 409
    assert len(setup.create_requests) == 2
    second = setup.new_session()
    second_result = _run(setup, second)
    assert second_result["status"] == "paired_read_denied_observed"
    assert second_result["application_request_count"] == 6
    assert trial._scan_create_fingerprint(first.id) != trial._scan_create_fingerprint(second.id)
    assert len(setup.create_requests) == 4
    for session in (first, second):
        root = tmp_path / "h1_doppler_share_scan_attempts" / session.id
        assert len(list((root / "responses").glob("*.json"))) == 5
        assert len(list((root / "captures").glob("*.json"))) == 1


def test_dynamic_share_link_manual_deny_aborts_before_effect(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    setup.registry.denied.add(effect_fixtures._LINK)
    session = setup.new_session()
    result = _run(setup, session)
    assert result["status"] == "aborted"
    assert result["application_request_count"] == 2
    assert result["orchestration_receipt"]["state"] == "aborted"
    assert result["finding_authority"] is False
    assert len(setup.create_requests) == 2
    assert setup.effect_targets == []
    terminal = setup.receipts.load(trial._scan_create_fingerprint(session.id))
    assert terminal.state == "aborted"
    assert terminal.terminal_evidence["post_dispatched"] is True


def test_ambiguous_second_read_records_aborted_scan_result(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path, effect_mode="ambiguous")
    session = setup.new_session()
    result = _run(setup, session)
    assert result["status"] == "aborted"
    assert result["application_request_count"] == 6
    assert result["orchestration_receipt"]["state"] == "aborted"
    assert result["finding"] is None
    assert result["finding_authority"] is False
    assert result["promotion_authority"] is False
    assert setup.effect_targets[0].post_arrivals == 2
    captured = next(
        (tmp_path / "h1_doppler_share_scan_attempts" / session.id / "captures")
        .glob("*.json")
    )
    effect_fingerprint = effect._scan_race_fingerprint(
        session.id, captured.stem,
    )
    assert setup.receipts.load(effect_fingerprint).state == "aborted"


def test_completed_create_with_effect_preflight_refusal_retains_owned_state(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    session = setup.new_session()

    async def refuse_effect(**_kwargs):
        raise HTTPException(status_code=409, detail="doppler_race_h1_review_changed")

    monkeypatch.setattr(effect, "_run_scan_race_effect", refuse_effect)
    result = _run(setup, session)
    assert result["status"] == "aborted"
    assert result["effect_state"] == "unsettled"
    assert result["orchestration_receipt"]["state"] == "completed"
    assert result["source_create_receipt_id"] == result["orchestration_receipt"]["receipt_id"]
    assert result["orphaned_owned_state_possible"] is True
    assert "application_request_count" not in result
    assert result["finding_authority"] is False
    assert setup.effect_targets == []


def test_next_scan_sweeps_expired_private_data_in_prior_partition(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    first = setup.new_session()
    assert _run(setup, first)["status"] == "paired_read_denied_observed"
    first_root = tmp_path / "h1_doppler_share_scan_attempts" / first.id
    records = list(first_root.glob("*/*.json"))
    assert len(records) == 7
    for path in records:
        value = json.loads(path.read_text())
        value["created_at"] = float(time.time() - 200_000)
        path.write_text(json.dumps(value))
    second = setup.new_session()
    scan._scan_stores(second.id)
    assert list(first_root.glob("*/*.json")) == []


def test_missing_required_attribution_refuses_before_target_traffic(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    session = setup.new_session()
    session.scope_context.h1_required_per_request_header = "X-HackerOne-Research"
    with pytest.raises(HTTPException) as denied:
        _run(setup, session)
    assert denied.value.detail == "doppler_scan_attribution_missing"
    assert setup.create_requests == []


def test_session_or_transport_header_refuses_before_target_traffic(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    session = setup.new_session()
    session.scope_context.identity_headers = {"Cookie": "session=foreign"}
    with pytest.raises(HTTPException) as denied:
        _run(setup, session)
    assert denied.value.detail == "doppler_scan_headers_invalid"
    assert setup.create_requests == []


def test_duplicate_casefold_attribution_header_refuses_before_target_traffic(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    session = setup.new_session()
    session.scope_context.identity_headers = {
        "X-HackerOne-Research": "owned-h1-alias",
        "x-hackerone-research": "different-alias",
    }
    with pytest.raises(HTTPException) as denied:
        _run(setup, session)
    assert denied.value.detail == "doppler_scan_headers_invalid"
    assert setup.create_requests == []


def test_scan_attribution_is_sent_on_all_six_requests(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    session = setup.new_session()
    session.scope_context.h1_required_per_request_header = "X-HackerOne-Research"
    session.scope_context.identity_headers = {"X-HackerOne-Research": "owned-h1-alias"}
    result = _run(setup, session)
    assert result["status"] == "paired_read_denied_observed"
    all_requests = [*setup.create_requests, *setup.effect_targets[0].requests]
    assert len(all_requests) == 6
    assert all(
        request.headers.get("X-HackerOne-Research") == "owned-h1-alias"
        for request in all_requests
    )


def test_unregistered_scan_session_refuses_before_target_traffic(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    session = setup.new_session()
    del setup.state.sessions[session.id]
    with pytest.raises(HTTPException) as denied:
        _run(setup, session)
    assert denied.value.detail == "doppler_scan_session_unregistered"
    assert setup.create_requests == []
