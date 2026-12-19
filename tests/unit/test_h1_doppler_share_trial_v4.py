"""One fresh v4 Share creation bound to the completed v3 receipt."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi import HTTPException

from core.behavior.doppler_share_crypto import _encrypt_synthetic_canary
from core.behavior.doppler_share_private_store import (
    DopplerPrivatePendingPayloadStore, DopplerPrivateResponseStore,
    DopplerPrivateShareStore,
)
from core.behavior.receipts import (
    BehavioralReceiptStore, redacted_outcome, redacted_receipt_context,
)
from core.foundry.authorization import AuthorizationEnvelope
from core.server.api import app
from core.server.routers import h1_doppler_share_discovery as discovery
from core.server.routers import h1_doppler_share_trial as trial


_REVIEW = "h1_active_review_sha256:" + "a" * 64
_LINK = "https://share.doppler.com/s/owned_123"
_PAYLOAD = _encrypt_synthetic_canary(
    "sentinel-owned-share-0123456789abcdef0123456789abcdef",
    "A" * 64, bytes(range(16)), bytes(range(16, 28)),
)


def _ref(prefix: str, digit: int) -> str:
    return f"{prefix}:{digit:064x}"


def _prior_v3_outcome() -> dict:
    return {
        "kind": "h1_doppler_share_trial_create",
        "schema_version": 1,
        "status": "created_link_observed",
        "target_ref": trial._TARGET_REF,
        "reviewed_trial_ref": trial._PROFILE_REF_V3,
        "reviewed_form_ref": discovery._FORM_REF,
        "h1_review_ref": _REVIEW,
        "page_ref": _ref("h1_doppler_share_page", 1),
        "create_response_ref": _ref("h1_doppler_share_response", 2),
        "private_capture_ref": _ref("h1_doppler_share_capture", 3),
        "pending_payload_ref": _ref("h1_doppler_share_pending_payload", 4),
        "private_response_ref": _ref("h1_doppler_share_diagnostic", 5),
        "application_request_count": 2,
        "mutation_request_count": 1,
        "one_view_requested": True,
        "one_day_requested": True,
        "expiry_verified": False,
        "cleanup_verified": False,
        "orphaned_owned_state_possible": True,
        "finding_authority": False,
        "promotion_authority": False,
    }


def _seed_prior(receipts: BehavioralReceiptStore) -> None:
    fingerprint = trial._CREATE_FINGERPRINT_V3
    reservation = receipts.reserve(
        fingerprint,
        context=redacted_receipt_context(
            target_origin=trial.ORIGIN, envelope_id="c" * 32,
            source_persona_id="anonymous", peer_persona_id="anonymous",
        ),
    )
    assert reservation.created and reservation.reservation_token is not None
    receipts.complete(
        fingerprint, reservation_token=reservation.reservation_token,
        outcome=_prior_v3_outcome(),
    )


class _Snapshot:
    target_origin = trial.ORIGIN
    required_basis_marker = _REVIEW
    review_digest = "a" * 64

    def admit(self, envelope, *, expected_review_digest=None):
        assert expected_review_digest in {None, self.review_digest}
        assert self.required_basis_marker in envelope.authorization_basis.split()
        return SimpleNamespace(allows=lambda url: url in {trial.HOME, trial.SEND, _LINK})


class _Client:
    def credential_username(self) -> str:
        return "owned-h1-alias"


class _NoWaitPacer:
    def __init__(self, *, minimum_interval_seconds: float) -> None:
        assert minimum_interval_seconds == 1.0

    async def before_request(self) -> None:
        return None


def _setup(monkeypatch, tmp_path, *, seed_prior: bool):
    receipts = BehavioralReceiptStore(tmp_path / "receipts")
    if seed_prior:
        _seed_prior(receipts)
    private = DopplerPrivateShareStore(tmp_path / "private")
    pending = DopplerPrivatePendingPayloadStore(tmp_path / "pending")
    responses = DopplerPrivateResponseStore(tmp_path / "responses")
    envelope = AuthorizationEnvelope(
        envelope_id="d" * 32,
        researcher_identity="owned-h1-alias",
        target_handle="doppler",
        authorized_origins=[trial.ORIGIN],
        authorization_basis=f"reviewed owned Share {_REVIEW}",
        disclosure_attestation=True,
        allowed_workflows=[trial._CREATE_WORKFLOW_V4],
    )
    envelope.sign()
    requests: list[httpx.Request] = []
    reviews: list[str] = []

    def target(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.method == "GET" and request.url.path == "/":
            return httpx.Response(
                200, content=b"<html>owned synthetic form</html>",
                headers={"content-type": "text/html; charset=utf-8"},
            )
        assert request.method == "POST" and request.url.path == "/send"
        body = json.loads(request.content)
        assert body["expire_views"] == body["expire_days"] == "1"
        assert body["_csrf"] == "synthetic-csrf"
        assert _PAYLOAD.canary not in request.content.decode()
        return httpx.Response(
            200, json={"link": _LINK},
            headers={"content-type": "application/json"},
        )

    monkeypatch.setattr(trial, "_prior_discovery_elapsed", lambda _receipts: None)
    monkeypatch.setattr(trial, "get_envelope", lambda identifier: envelope if identifier == envelope.envelope_id else None)
    monkeypatch.setattr(trial, "HackerOneClient", _Client)
    monkeypatch.setattr(trial, "BehavioralReceiptStore", lambda: receipts)
    monkeypatch.setattr(trial, "DopplerPrivateShareStore", lambda: private)
    monkeypatch.setattr(trial, "DopplerPrivatePendingPayloadStore", lambda: pending)
    monkeypatch.setattr(trial, "DopplerPrivateResponseStore", lambda: responses)
    monkeypatch.setattr(trial, "H1RequestPacer", _NoWaitPacer)
    monkeypatch.setattr(trial, "create_synthetic_share", lambda: _PAYLOAD)
    monkeypatch.setattr(
        discovery, "_parse_page",
        lambda _body: ("synthetic-csrf", _ref("h1_doppler_share_page", 6)),
    )

    def snapshot(_client, *, handle, target_url):
        assert handle == "doppler"
        reviews.append(target_url)
        return _Snapshot()

    monkeypatch.setattr(trial, "fetch_h1_active_snapshot", snapshot)
    monkeypatch.setattr(
        trial, "create_async_client",
        lambda **_kwargs: httpx.AsyncClient(
            transport=httpx.MockTransport(target), follow_redirects=False,
            trust_env=False,
        ),
    )
    request = trial.TrialCreateRequest(
        envelope_id=envelope.envelope_id,
        reviewed_trial_ref=trial._PROFILE_REF_V4,
    )
    return SimpleNamespace(
        request=request, receipts=receipts, private=private, pending=pending,
        responses=responses, requests=requests, reviews=reviews,
    )


def _run(request: trial.TrialCreateRequest) -> dict:
    return asyncio.run(trial.create_doppler_share_trial_v4(request, True))


def test_v4_profile_and_create_are_mounted_and_one_shot(monkeypatch, tmp_path):
    paths = app.openapi()["paths"]
    for suffix in ("profile-v4", "create-v4"):
        assert f"/v1/foundry/h1-doppler-share-trial/{suffix}" in paths
    profile = asyncio.run(trial.doppler_share_trial_profile_v4(True))
    assert profile["reviewed_trial_ref"] == trial._PROFILE_REF_V4
    assert profile["create_workflow"] == trial._CREATE_WORKFLOW_V4
    assert profile["prior_completed_create_ref"] == trial._PROFILE_REF_V3
    assert profile["required_private_response_slots"] == 5
    assert profile["maximum_create_stage_requests"] == 2
    assert profile["maximum_create_stage_mutations"] == 1
    assert profile["finding_authority"] is False

    setup = _setup(monkeypatch, tmp_path, seed_prior=True)
    outcome = _run(setup.request)
    assert outcome["status"] == "created_link_observed"
    assert outcome["reviewed_trial_ref"] == trial._PROFILE_REF_V4
    assert outcome["application_request_count"] == 2
    assert outcome["mutation_request_count"] == 1
    assert [(item.method, item.url.path) for item in setup.requests] == [
        ("GET", "/"), ("POST", "/send"),
    ]
    assert setup.private.load(outcome["private_capture_ref"]).payload == _PAYLOAD
    assert setup.receipts.load(trial._CREATE_FINGERPRINT_V4).state == "completed"
    public = json.dumps(outcome)
    persisted = next((tmp_path / "receipts").glob(
        f"behavioral-{trial._CREATE_FINGERPRINT_V4}.json"
    )).read_text()
    assert redacted_outcome({key: value for key, value in outcome.items() if key != "receipt_id"}) == {
        key: value for key, value in outcome.items() if key != "receipt_id"
    }
    for private_value in (_LINK, _PAYLOAD.canary, _PAYLOAD.passphrase):
        assert private_value not in public and private_value not in persisted
    with pytest.raises(HTTPException) as denied:
        _run(setup.request)
    assert denied.value.detail == "doppler_trial_create_receipt_spent"
    assert len(setup.requests) == 2


def test_v4_missing_prior_refuses_before_h1_or_target(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path, seed_prior=False)
    with pytest.raises(HTTPException) as denied:
        _run(setup.request)
    assert denied.value.detail == "doppler_trial_prior_v3_create_unavailable"
    assert setup.reviews == setup.requests == []
    assert setup.receipts.load(trial._CREATE_FINGERPRINT_V4) is None


def test_v4_changed_profile_refuses_before_h1_or_target(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path, seed_prior=True)
    changed = setup.request.model_copy(update={
        "reviewed_trial_ref": trial._PROFILE_REF_V3,
    })
    with pytest.raises(HTTPException) as denied:
        _run(changed)
    assert denied.value.detail == "doppler_trial_profile_changed"
    assert setup.reviews == setup.requests == []
    assert setup.receipts.load(trial._CREATE_FINGERPRINT_V4) is None


def test_v4_prior_gate_refuses_wrong_or_unsettled_source():
    valid = SimpleNamespace(
        state="completed",
        receipt_id=f"behavioral-{trial._CREATE_FINGERPRINT_V3}",
        outcome=_prior_v3_outcome(),
        updated_at=trial._now(),
    )
    trial._prior_v3_create_confirmed(SimpleNamespace(load=lambda _key: valid))
    for changed in (
        SimpleNamespace(**{**vars(valid), "state": "aborted"}),
        SimpleNamespace(**{**vars(valid), "outcome": {
            **valid.outcome, "reviewed_trial_ref": trial._PROFILE_REF,
        }}),
    ):
        with pytest.raises(trial.DopplerTrialDenied, match="prior_v3_create_unavailable"):
            trial._prior_v3_create_confirmed(SimpleNamespace(load=lambda _key: changed))


def test_v4_requires_five_response_slots_before_h1_or_target(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path, seed_prior=True)
    for number in range(12):
        setup.responses.save_response(
            receipt_id="behavioral-" + f"{number + 50:064x}",
            envelope_id=f"{number + 50:032x}",
            reviewed_form_ref=discovery._FORM_REF,
            h1_review_ref=_REVIEW,
            status=200, headers={"content-type": "application/json"}, body=b"{}",
        )
    with pytest.raises(HTTPException):
        _run(setup.request)
    assert setup.reviews == setup.requests == []
    assert setup.receipts.load(trial._CREATE_FINGERPRINT_V4) is None
