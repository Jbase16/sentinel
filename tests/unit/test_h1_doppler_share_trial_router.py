"""Transport-injected checks for the separately receipted Doppler Share trial."""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from fastapi import HTTPException

from core.behavior.doppler_share_crypto import _encrypt_synthetic_canary
from core.behavior.doppler_share_private_store import (
    DopplerPrivatePendingPayloadStore,
    DopplerPrivateResponseStore,
    DopplerPrivateShareStore,
    DopplerPrivateStoreError,
)
from core.behavior.receipts import BehavioralReceiptStore, redacted_receipt_context
from core.bounty.h1_active_admission import H1ActiveAdmissionError
from core.foundry.authorization import AuthorizationEnvelope
from core.server.api import app
from core.server.routers import auth
from core.server.routers import h1_doppler_share_discovery as discovery
from core.server.routers import h1_doppler_share_trial as trial


_CSRF = "synthetic-csrf-value"
_LINK = "https://share.doppler.com/s/owned_123"
_REVIEW = (
    "h1_active_review_sha256:"
    "a8d1c6b094e1c256d522bac8500c3cbeed43a40a59edb968ef96a148d7bb8cd4"
)
_V1_PROFILE_REF = (
    "h1_doppler_share_trial:"
    "57605fea67ef7b9efcc5bc10c6f7e2f3ffb32c7edcc02d7b9a51f99ed96ab786"
)
_V1_CREATE_FINGERPRINT = (
    "a50a2dcf165ac594e2b55ab4c4e0963c2007824c297bb0013d732426f668136f"
)
_PAYLOAD = _encrypt_synthetic_canary(
    "sentinel-owned-share-0123456789abcdef0123456789abcdef",
    "A" * 64, bytes(range(16)), bytes(range(16, 28)),
)
_VIEW_HTML = b'<html><form action="/unreviewed-view">private view page</form></html>'


def _homepage() -> bytes:
    config = json.dumps({
        "host": "share.doppler.com", "title": "Share", "name": "Share",
        "delimeter": "-", "media": "", "csrf": _CSRF,
        "page_analytics": False,
    })
    controls = "".join(
        f'<input type="hidden" name="{name}" value="">'
        for name in sorted(discovery._HIDDEN)
    )
    views = "".join(
        f'<option value="{value}">{value}</option>'
        for value in discovery._VIEW_OPTIONS
    )
    days = "".join(
        f'<option value="{value}">{value}</option>'
        for value in discovery._DAY_OPTIONS
    )
    return (
        f'<html><script>  window.config = {config};  </script>'
        '<script src="/ext/jquery/dist/jquery.min.js?v=0123456789abcdef0123456789abcdef"></script>'
        f'<script src="{discovery._GLOBAL}"></script>'
        f'<script src="{discovery._TOOLTIP}"></script>'
        f'<script src="{discovery._SEND_JS}"></script>'
        f'<script src="{discovery._CRYPTO}"></script>'
        f'<script src="{discovery._ANALYTICS}"></script>'
        '<form method="POST" action="/send" class="ignore share-send" data-callback="callback">'
        '<textarea class="raw-secret" placeholder="Enter sensitive data to securely share..." autofocus required></textarea>'
        f'{controls}'
        f'<select name="expire_views">{views}</select>'
        f'<select name="expire_days">{days}</select>'
        '</form></html>'
    ).encode()


@dataclass
class _Admission:
    review: str
    envelope: AuthorizationEnvelope
    forbidden: set[str]

    def allows(self, url: str) -> bool:
        return bool(
            self.envelope.is_approved()
            and self.review in self.envelope.authorization_basis.split()
            and url.startswith(trial.ORIGIN + "/")
            and url not in self.forbidden
        )


@dataclass
class _Snapshot:
    required_basis_marker: str
    forbidden: set[str]
    target_origin: str = trial.ORIGIN

    @property
    def review_digest(self) -> str:
        return self.required_basis_marker.removeprefix("h1_active_review_sha256:")

    def admit(self, envelope, *, expected_review_digest=None):
        if (
            expected_review_digest is not None
            and expected_review_digest != self.review_digest
        ):
            raise H1ActiveAdmissionError("h1_active_review_drift")
        if self.required_basis_marker not in envelope.authorization_basis.split():
            raise H1ActiveAdmissionError("h1_active_review_not_authorized")
        return _Admission(self.required_basis_marker, envelope, self.forbidden)


class _NoWaitPacer:
    def __init__(self, *, minimum_interval_seconds):
        assert minimum_interval_seconds == 1.0

    async def before_request(self):
        return None


class _H1Client:
    def credential_username(self):
        return "owned-h1-alias"


class _Target:
    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.request_times: list[float] = []
        self.homepage = _homepage()
        self.post_response = httpx.Response(200, json={"link": _LINK})
        self.view_response = httpx.Response(
            200, content=_VIEW_HTML,
            headers={"content-type": "text/html; charset=utf-8"},
        )

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        self.request_times.append(time.monotonic())
        assert request.url.host == "share.doppler.com"
        if request.method == "GET" and request.url.path == "/":
            return httpx.Response(
                200, content=self.homepage,
                headers={
                    "content-type": "text/html; charset=utf-8",
                    "set-cookie": "session=synthetic-cookie; Path=/; Secure; HttpOnly",
                },
            )
        if request.method == "POST" and request.url.path == "/send":
            assert request.headers.get("cookie") == "session=synthetic-cookie"
            body = json.loads(request.content)
            assert set(body) == {
                "encrypted_secret", "hashed_password", "encryption_kdf",
                "encryption_salt_rounds", "expire_views", "expire_days", "_csrf",
            }
            assert body["expire_views"] == body["expire_days"] == "1"
            assert body["_csrf"] == _CSRF
            assert _PAYLOAD.canary not in request.content.decode()
            assert _PAYLOAD.passphrase not in request.content.decode()
            return self.post_response
        assert request.method == "GET" and request.url.path == "/s/owned_123"
        assert request.url.fragment == ""
        return self.view_response


def _envelope(
    identifier: str, review: str, workflow: str,
    *, researcher: str = "owned-h1-alias",
):
    envelope = AuthorizationEnvelope(
        envelope_id=identifier,
        researcher_identity=researcher,
        target_handle="doppler",
        authorized_origins=[trial.ORIGIN],
        authorization_basis=f"reviewed owned share trial {review}",
        disclosure_attestation=True,
        allowed_workflows=[workflow],
    )
    envelope.sign()
    return envelope


def _seed_v1_pre_post_abort(receipts):
    reservation = receipts.reserve(
        _V1_CREATE_FINGERPRINT,
        context=redacted_receipt_context(
            target_origin=trial.ORIGIN,
            envelope_id="a" * 32,
            source_persona_id="anonymous",
            peer_persona_id="anonymous",
        ),
    )
    assert reservation.created and reservation.reservation_token is not None
    receipts.abort(
        _V1_CREATE_FINGERPRINT,
        reservation_token=reservation.reservation_token,
        reason="h1_doppler_share_trial_create_incomplete",
        terminal_evidence={
            "kind": "h1_doppler_share_trial_create_terminal",
            "schema_version": 1,
            "target_ref": trial._TARGET_REF,
            "reviewed_trial_ref": _V1_PROFILE_REF,
            "h1_review_ref": _REVIEW,
            "post_dispatched": False,
            "one_day_requested": False,
            "orphaned_owned_state_possible": False,
            "pending_payload_ref": None,
            "private_response_ref": None,
            "private_capture_ref": None,
            "finding_authority": False,
            "promotion_authority": False,
        },
    )


def _setup(monkeypatch, tmp_path, *, seed_prior=True, seed_v1=True):
    monkeypatch.setattr(trial, "_CREATE_NOT_BEFORE_EPOCH", 0)
    monkeypatch.setattr(trial, "_now", lambda: 1796477000)
    review = _REVIEW
    create_envelope = _envelope("b" * 32, review, trial._CREATE_WORKFLOW)
    receive_envelope = _envelope("c" * 32, review, trial._RECEIVE_WORKFLOW)
    preflight_envelope = _envelope("e" * 32, review, trial._HOME_PREFLIGHT_WORKFLOW)
    envelopes = {
        create_envelope.envelope_id: create_envelope,
        receive_envelope.envelope_id: receive_envelope,
        preflight_envelope.envelope_id: preflight_envelope,
    }
    receipts_path = tmp_path / "receipts"
    receipts = BehavioralReceiptStore(receipts_path)
    if seed_prior:
        reservation = receipts.reserve(
            trial._PRIOR_DISCOVERY_FINGERPRINT,
            context=redacted_receipt_context(
                target_origin=trial.ORIGIN,
                envelope_id="a" * 32,
                source_persona_id="anonymous", peer_persona_id="anonymous",
            ),
        )
        receipts.abort(
            trial._PRIOR_DISCOVERY_FINGERPRINT,
            reservation_token=reservation.reservation_token,
            reason="h1_doppler_share_discovery_incomplete",
            terminal_evidence={
                "kind": "h1_doppler_share_discovery_terminal",
                "schema_version": 1,
                "target_ref": trial._TARGET_REF,
                "reviewed_form_ref": discovery._FORM_REF,
                "h1_review_ref": trial._PRIOR_DISCOVERY_REVIEW_REF,
                "post_dispatched": True,
                "one_day_requested": True,
                "orphaned_owned_state_possible": True,
                "finding_authority": False,
                "promotion_authority": False,
            },
        )
        prior_path = receipts_path / (
            "behavioral-" + trial._PRIOR_DISCOVERY_FINGERPRINT + ".json"
        )
        recorded = json.loads(prior_path.read_text())
        recorded["created_at"] = 1796390362.260559
        recorded["updated_at"] = 1796390365.3711529
        prior_path.write_text(json.dumps(recorded, sort_keys=True))
        if seed_v1:
            _seed_v1_pre_post_abort(receipts)
    private = DopplerPrivateShareStore(tmp_path / "private")
    pending = DopplerPrivatePendingPayloadStore(tmp_path / "pending")
    response = DopplerPrivateResponseStore(tmp_path / "diagnostics")
    preflight_response = DopplerPrivateResponseStore(tmp_path / "preflight-diagnostics")
    target = _Target()
    snapshots = {
        trial.HOME: _Snapshot(review, set()),
        trial.SEND: _Snapshot(review, set()),
        _LINK: _Snapshot(review, set()),
    }
    calls = []

    def snapshot(_client, *, handle, target_url):
        calls.append((handle, target_url))
        return snapshots[target_url]

    monkeypatch.setattr(trial, "get_envelope", envelopes.get)
    monkeypatch.setattr(trial, "HackerOneClient", _H1Client)
    monkeypatch.setattr(trial, "BehavioralReceiptStore", lambda: receipts)
    monkeypatch.setattr(trial, "DopplerPrivateShareStore", lambda: private)
    monkeypatch.setattr(trial, "DopplerPrivatePendingPayloadStore", lambda: pending)
    monkeypatch.setattr(trial, "DopplerPrivateResponseStore", lambda: response)
    monkeypatch.setattr(trial, "_home_preflight_response_store", lambda: preflight_response)
    monkeypatch.setattr(trial, "H1RequestPacer", _NoWaitPacer)
    monkeypatch.setattr(trial, "create_synthetic_share", lambda: _PAYLOAD)
    monkeypatch.setattr(trial, "fetch_h1_active_snapshot", snapshot)
    monkeypatch.setattr(
        trial, "create_async_client",
        lambda **_kwargs: httpx.AsyncClient(
            transport=httpx.MockTransport(target), follow_redirects=False,
            trust_env=False,
        ),
    )
    create_req = trial.TrialCreateRequest(
        envelope_id=create_envelope.envelope_id,
        reviewed_trial_ref=trial._PROFILE_REF,
    )
    return SimpleNamespace(
        target=target, receipts=receipts, receipts_path=receipts_path,
        private=private, pending=pending, response=response,
        preflight_response=preflight_response,
        snapshots=snapshots, calls=calls, envelopes=envelopes,
        create_req=create_req, receive_envelope=receive_envelope,
        preflight_envelope=preflight_envelope,
    )


def _create(setup):
    return asyncio.run(trial.create_doppler_share_trial(setup.create_req, True))


def _v3_request(setup):
    envelope = _envelope("d" * 32, _REVIEW, trial._CREATE_WORKFLOW_V3)
    setup.envelopes[envelope.envelope_id] = envelope
    return trial.TrialCreateRequest(
        envelope_id=envelope.envelope_id,
        reviewed_trial_ref=trial._PROFILE_REF_V3,
    )


def _create_v3(request):
    return asyncio.run(trial.create_doppler_share_trial_v3(request, True))


def _preflight(setup):
    return asyncio.run(trial.preflight_doppler_share_homepage(
        trial.TrialCreateRequest(
            envelope_id=setup.preflight_envelope.envelope_id,
            reviewed_trial_ref=trial._PROFILE_REF_V3,
        ), True,
    ))


def _ready_preflight(setup, monkeypatch):
    _create(setup)
    prior = setup.receipts.load(trial._CREATE_FINGERPRINT)
    monkeypatch.setattr(trial, "_now", lambda: prior.updated_at)
    setup.target.requests.clear()
    setup.target.request_times.clear()
    setup.calls.clear()


def _receive(setup, capture_ref):
    return asyncio.run(trial.observe_doppler_share_receive_page(
        trial.TrialReceivePageRequest(
            envelope_id=setup.receive_envelope.envelope_id,
            reviewed_trial_ref=trial._PROFILE_REF,
            private_capture_ref=capture_ref,
        ), True,
    ))


def test_mounted_profile_is_nonauthoritative_and_sensitive(monkeypatch):
    paths = app.openapi()["paths"]
    for suffix in ("profile", "create", "receive-page"):
        assert f"/v1/foundry/h1-doppler-share-trial/{suffix}" in paths
    for suffix in ("profile-v3", "homepage-preflight", "create-v3"):
        assert f"/v1/foundry/h1-doppler-share-trial/{suffix}" in paths
    profile = asyncio.run(trial.doppler_share_trial_profile(True))
    v3_profile = asyncio.run(trial.doppler_share_trial_profile_v3(True))
    assert profile["reviewed_trial_ref"] == trial._PROFILE_REF
    assert trial._PROFILE_REF != _V1_PROFILE_REF
    assert trial._CREATE_FINGERPRINT != _V1_CREATE_FINGERPRINT
    assert profile["maximum_create_stage_mutations"] == 1
    assert profile["maximum_receive_page_requests"] == 1
    assert profile["receive_page_may_consume_view"] is True
    assert profile["prior_share_cleanup_verified"] is False
    assert profile["ambiguous_response_recovery_implemented"] is False
    assert profile["create_not_before_epoch"] == 1796476800
    assert profile["finding_authority"] is False
    assert v3_profile["reviewed_trial_ref"] == trial._PROFILE_REF_V3
    assert v3_profile["create_workflow"] == trial._CREATE_WORKFLOW_V3
    assert v3_profile["homepage_preflight_workflow"] == trial._HOME_PREFLIGHT_WORKFLOW
    assert v3_profile["maximum_homepage_preflight_requests"] == 1
    assert v3_profile["homepage_preflight_one_shot"] is True
    assert v3_profile["homepage_preflight_private_response_slots"] == 1
    assert v3_profile["prior_completed_create_ref"] == trial._PROFILE_REF
    assert v3_profile["prior_create_wait_seconds"] == 0
    assert v3_profile["required_private_response_slots"] == 5
    assert v3_profile["prior_share_cleanup_verified"] is False
    assert v3_profile["finding_authority"] is False
    monkeypatch.setattr(
        auth, "get_config",
        lambda: SimpleNamespace(
            api_host="0.0.0.0",
            security=SimpleNamespace(require_auth=True, api_token="unit-test-token"),
        ),
    )

    async def requests():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://sentinel.test",
        ) as client:
            return [await client.request(method, path) for method, path in (
                ("GET", "/v1/foundry/h1-doppler-share-trial/profile"),
                ("POST", "/v1/foundry/h1-doppler-share-trial/create"),
                ("POST", "/v1/foundry/h1-doppler-share-trial/receive-page"),
                ("GET", "/v1/foundry/h1-doppler-share-trial/profile-v3"),
                ("POST", "/v1/foundry/h1-doppler-share-trial/homepage-preflight"),
                ("POST", "/v1/foundry/h1-doppler-share-trial/create-v3"),
            )]

    assert [response.status_code for response in asyncio.run(requests())] == [401] * 6


def test_homepage_preflight_mounted_auth_path_only_gets_target_home(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    _ready_preflight(setup, monkeypatch)
    for number in range(5):
        setup.response.save_response(
            receipt_id="behavioral-" + f"{number + 80:064x}",
            envelope_id=f"{number + 80:032x}",
            reviewed_form_ref=discovery._FORM_REF,
            h1_review_ref=_REVIEW,
            status=200, headers={"content-type": "application/json"}, body=b"{}",
        )
    regular_before = set((tmp_path / "diagnostics").glob("*.json"))
    assert len(regular_before) == 6
    monkeypatch.setattr(
        auth, "get_config",
        lambda: SimpleNamespace(
            api_host="0.0.0.0",
            security=SimpleNamespace(require_auth=True, api_token="unit-test-token"),
        ),
    )

    async def request():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://sentinel.test",
        ) as client:
            return await client.post(
                "/v1/foundry/h1-doppler-share-trial/homepage-preflight",
                headers={"Authorization": "Bearer unit-test-token"},
                json={
                    "envelope_id": setup.preflight_envelope.envelope_id,
                    "reviewed_trial_ref": trial._PROFILE_REF_V3,
                },
            )

    response = asyncio.run(request())
    assert response.status_code == 200
    outcome = response.json()
    assert outcome["status"] == "homepage_profile_confirmed"
    assert outcome["application_request_count"] == 1
    assert outcome["mutation_request_count"] == 0
    assert outcome["finding_authority"] is False
    assert outcome["promotion_authority"] is False
    assert [(sent.method, str(sent.url)) for sent in setup.target.requests] == [
        ("GET", trial.HOME),
    ]
    assert setup.calls == [("doppler", trial.HOME)]
    saved = setup.receipts.load(trial._HOME_PREFLIGHT_FINGERPRINT)
    assert saved.state == "completed"
    diagnostic = setup.preflight_response.load_response(
        outcome["private_response_ref"],
    )
    assert diagnostic.body == _homepage()
    assert set((tmp_path / "diagnostics").glob("*.json")) == regular_before

    with pytest.raises(HTTPException) as denied:
        _preflight(setup)
    assert denied.value.detail == "doppler_trial_preflight_receipt_spent"
    assert len(setup.target.requests) == 1


def test_homepage_preflight_retains_changed_form_before_aborting(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    _ready_preflight(setup, monkeypatch)
    setup.target.homepage = b"<html>changed form</html>"

    with pytest.raises(HTTPException):
        _preflight(setup)

    assert [sent.method for sent in setup.target.requests] == ["GET"]
    saved = setup.receipts.load(trial._HOME_PREFLIGHT_FINGERPRINT)
    assert saved.state == "aborted"
    assert saved.terminal_evidence["get_dispatched"] is True
    diagnostic = setup.preflight_response.load_response(
        saved.terminal_evidence["private_response_ref"],
    )
    assert diagnostic.body == b"<html>changed form</html>"


def test_homepage_preflight_denies_scope_change_before_target_or_receipt(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    _ready_preflight(setup, monkeypatch)
    setup.snapshots[trial.HOME].forbidden.add(trial.SEND)

    with pytest.raises(HTTPException) as denied:
        _preflight(setup)

    assert denied.value.detail == "doppler_trial_preflight_h1_scope_denied"
    assert setup.target.requests == []
    assert setup.receipts.load(trial._HOME_PREFLIGHT_FINGERPRINT) is None


def test_homepage_preflight_requires_completed_v2_receipt_before_h1_or_target(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)

    with pytest.raises(HTTPException) as denied:
        _preflight(setup)

    assert denied.value.detail == "doppler_trial_prior_v2_create_unavailable"
    assert setup.calls == [] and setup.target.requests == []
    assert setup.receipts.load(trial._HOME_PREFLIGHT_FINGERPRINT) is None


def test_homepage_preflight_requires_create_effect_capacity_before_h1(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    _ready_preflight(setup, monkeypatch)
    for number in range(11):
        setup.response.save_response(
            receipt_id="behavioral-" + f"{number + 80:064x}",
            envelope_id=f"{number + 80:032x}",
            reviewed_form_ref=discovery._FORM_REF,
            h1_review_ref=_REVIEW,
            status=200, headers={"content-type": "application/json"}, body=b"{}",
        )

    with pytest.raises(HTTPException) as denied:
        _preflight(setup)

    assert denied.value.status_code == 409
    assert len(list((tmp_path / "diagnostics").glob("*.json"))) == 12
    assert setup.calls == [] and setup.target.requests == []
    assert setup.receipts.load(trial._HOME_PREFLIGHT_FINGERPRINT) is None


def test_homepage_preflight_diagnostic_root_is_separate_even_with_empty_env(
    monkeypatch, tmp_path,
):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    assert trial._home_preflight_response_store()._root == (
        tmp_path / "h1_doppler_preflight_responses"
    )
    assert trial._home_preflight_response_store()._root != (
        tmp_path / "h1_doppler_private_responses"
    )
    monkeypatch.setenv("SENTINEL_DATA_DIR", "")
    assert trial._home_preflight_response_store()._root == (
        Path.home() / ".sentinelforge" / "h1_doppler_preflight_responses"
    )


def test_v3_create_paces_after_completed_optional_homepage_preflight(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    _ready_preflight(setup, monkeypatch)
    _preflight(setup)
    first_get_at = setup.target.request_times[-1]

    created = _create_v3(_v3_request(setup))

    assert created["status"] == "created_link_observed"
    assert [(request.method, request.url.path) for request in setup.target.requests] == [
        ("GET", "/"), ("GET", "/"), ("POST", "/send"),
    ]
    assert setup.target.request_times[1] - first_get_at >= 0.9


def test_v3_create_paces_after_aborted_dispatched_homepage_preflight(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    _ready_preflight(setup, monkeypatch)
    setup.target.homepage = b"<html>changed form</html>"
    with pytest.raises(HTTPException):
        _preflight(setup)
    first_get_at = setup.target.request_times[-1]
    terminal = setup.receipts.load(trial._HOME_PREFLIGHT_FINGERPRINT)
    assert terminal.state == "aborted"
    assert terminal.terminal_evidence["get_dispatched"] is True
    setup.target.homepage = _homepage()

    created = _create_v3(_v3_request(setup))

    assert created["status"] == "created_link_observed"
    assert [(request.method, request.url.path) for request in setup.target.requests] == [
        ("GET", "/"), ("GET", "/"), ("POST", "/send"),
    ]
    assert setup.target.request_times[1] - first_get_at >= 0.9


def test_v3_create_refuses_future_homepage_preflight_clock_before_h1(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    _ready_preflight(setup, monkeypatch)
    _preflight(setup)
    receipt_path = setup.receipts_path / (
        "behavioral-" + trial._HOME_PREFLIGHT_FINGERPRINT + ".json"
    )
    recorded = json.loads(receipt_path.read_text())
    recorded["updated_at"] = time.time() + 3
    receipt_path.write_text(json.dumps(recorded, sort_keys=True))
    calls_before = len(setup.calls)
    requests_before = len(setup.target.requests)

    with pytest.raises(HTTPException) as denied:
        _create_v3(_v3_request(setup))

    assert denied.value.detail == "doppler_trial_create_clock_invalid"
    assert len(setup.calls) == calls_before
    assert len(setup.target.requests) == requests_before
    assert setup.receipts.load(trial._CREATE_FINGERPRINT_V3) is None


def test_v3_create_refuses_unsettled_preflight_before_h1_or_target(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    _ready_preflight(setup, monkeypatch)
    reservation = setup.receipts.reserve(
        trial._HOME_PREFLIGHT_FINGERPRINT,
        context=redacted_receipt_context(
            target_origin=trial.ORIGIN,
            envelope_id=setup.preflight_envelope.envelope_id,
            source_persona_id="anonymous", peer_persona_id="anonymous",
        ),
    )
    assert reservation.created

    with pytest.raises(HTTPException) as denied:
        _create_v3(_v3_request(setup))

    assert denied.value.detail == "doppler_trial_homepage_preflight_unsettled"
    assert setup.calls == [] and setup.target.requests == []
    assert setup.receipts.load(trial._CREATE_FINGERPRINT_V3) is None


def test_v3_create_allows_proven_nondispatched_preflight_abort(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    _ready_preflight(setup, monkeypatch)
    reservation = setup.receipts.reserve(
        trial._HOME_PREFLIGHT_FINGERPRINT,
        context=redacted_receipt_context(
            target_origin=trial.ORIGIN,
            envelope_id=setup.preflight_envelope.envelope_id,
            source_persona_id="anonymous", peer_persona_id="anonymous",
        ),
    )
    setup.receipts.abort(
        trial._HOME_PREFLIGHT_FINGERPRINT,
        reservation_token=reservation.reservation_token,
        reason="h1_doppler_share_trial_homepage_preflight_incomplete",
        terminal_evidence=trial._home_preflight_terminal(
            trial._HomePreflightState(), _REVIEW,
        ),
    )

    created = _create_v3(_v3_request(setup))

    assert created["status"] == "created_link_observed"
    assert [(request.method, request.url.path) for request in setup.target.requests] == [
        ("GET", "/"), ("POST", "/send"),
    ]


def test_v3_create_requires_completed_v2_receipt_before_h1_or_target(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    request = _v3_request(setup)

    with pytest.raises(HTTPException) as denied:
        _create_v3(request)

    assert denied.value.detail == "doppler_trial_prior_v2_create_unavailable"
    assert setup.calls == [] and setup.target.requests == []
    assert setup.receipts.load(trial._CREATE_FINGERPRINT_V3) is None


def test_v3_create_immediately_after_completed_v2_receipt_is_one_shot(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    v2 = _create(setup)
    prior = setup.receipts.load(trial._CREATE_FINGERPRINT)
    request = _v3_request(setup)
    monkeypatch.setattr(trial, "_now", lambda: prior.updated_at)
    created = _create_v3(request)

    assert created["status"] == "created_link_observed"
    assert created["reviewed_trial_ref"] == trial._PROFILE_REF_V3
    assert created["one_view_requested"] is True
    assert created["one_day_requested"] is True
    assert created["cleanup_verified"] is False
    assert created["finding_authority"] is False
    assert [sent.method for sent in setup.target.requests] == ["GET", "POST", "GET", "POST"]
    assert setup.private.load(created["private_capture_ref"]).payload == _PAYLOAD
    assert setup.receipts.load(trial._CREATE_FINGERPRINT).receipt_id == v2["receipt_id"]
    assert setup.receipts.load(trial._CREATE_FINGERPRINT_V3).state == "completed"

    with pytest.raises(HTTPException) as denied:
        _create_v3(request)
    assert denied.value.detail == "doppler_trial_create_receipt_spent"
    assert len(setup.target.requests) == 4


def test_v3_create_refuses_when_effect_diagnostics_would_exceed_capacity(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    _create(setup)
    prior = setup.receipts.load(trial._CREATE_FINGERPRINT)
    request = _v3_request(setup)
    monkeypatch.setattr(trial, "_now", lambda: prior.updated_at)
    for number in range(11):
        setup.response.save_response(
            receipt_id="behavioral-" + f"{number + 50:064x}",
            envelope_id=f"{number + 50:032x}",
            reviewed_form_ref=discovery._FORM_REF,
            h1_review_ref=_REVIEW,
            status=200, headers={"content-type": "application/json"}, body=b"{}",
        )
    calls_before = len(setup.calls)
    requests_before = len(setup.target.requests)

    with pytest.raises(HTTPException) as denied:
        _create_v3(request)

    assert denied.value.status_code == 409
    assert len(list((tmp_path / "diagnostics").glob("*.json"))) == 12
    assert len(setup.calls) == calls_before
    assert len(setup.target.requests) == requests_before
    assert setup.receipts.load(trial._CREATE_FINGERPRINT_V3) is None


def test_v3_create_scope_drift_aborts_before_second_post(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path)
    _create(setup)
    prior = setup.receipts.load(trial._CREATE_FINGERPRINT)
    request = _v3_request(setup)
    monkeypatch.setattr(trial, "_now", lambda: prior.updated_at)
    setup.snapshots[trial.SEND].forbidden.add(trial.SEND)

    with pytest.raises(HTTPException) as denied:
        _create_v3(request)

    assert denied.value.status_code == 409
    assert [sent.method for sent in setup.target.requests] == ["GET", "POST", "GET"]
    spent = setup.receipts.load(trial._CREATE_FINGERPRINT_V3)
    assert spent.state == "aborted"
    assert spent.terminal_evidence["post_dispatched"] is False
    assert spent.terminal_evidence["orphaned_owned_state_possible"] is False
    assert spent.terminal_evidence["reviewed_trial_ref"] == trial._PROFILE_REF_V3


def test_create_then_receive_page_is_private_and_receipted(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path)
    created = _create(setup)
    assert created["status"] == "created_link_observed"
    assert created["application_request_count"] == 2
    assert created["mutation_request_count"] == 1
    assert created["finding_authority"] is False
    assert [request.method for request in setup.target.requests] == ["GET", "POST"]
    pending = setup.pending.load_pending_payload(created["pending_payload_ref"])
    assert pending.payload == _PAYLOAD
    capture = setup.private.load(created["private_capture_ref"])
    assert capture.payload == _PAYLOAD and capture.link.full_url == _LINK + "#" + _PAYLOAD.passphrase
    assert setup.response.load_response(created["private_response_ref"]).status == 200

    viewed = _receive(setup, created["private_capture_ref"])
    assert viewed["status"] == "receive_page_observed"
    assert viewed["possible_view_consumption"] is True
    assert viewed["first_secret_read_verified"] is False
    assert viewed["expiry_verified"] is False
    assert viewed["cleanup_verified"] is False
    assert [request.method for request in setup.target.requests] == ["GET", "POST", "GET"]
    assert setup.target.request_times[2] - setup.target.request_times[1] >= 0.99
    assert setup.target.requests[-1].url.path == "/s/owned_123"
    assert setup.response.load_response(viewed["private_page_ref"]).body == _VIEW_HTML
    public = json.dumps([created, viewed])
    receipts = "".join(path.read_text() for path in setup.receipts_path.glob("*.json"))
    for secret in (_CSRF, _LINK, _PAYLOAD.canary, _PAYLOAD.passphrase, _PAYLOAD.encrypted_secret):
        assert secret not in public and secret not in receipts
    assert setup.receipts.load(trial._CREATE_FINGERPRINT).state == "completed"
    assert setup.receipts.load(trial._receive_fingerprint(created["private_capture_ref"])).state == "completed"


def test_prior_share_wait_refuses_before_target_or_receipt(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path)
    assert trial._CREATE_NOT_BEFORE_EPOCH == 0  # fixture allows the after-boundary path
    monkeypatch.setattr(trial, "_CREATE_NOT_BEFORE_EPOCH", 1796477100)
    with pytest.raises(HTTPException) as denied:
        _create(setup)
    assert denied.value.detail == "doppler_trial_prior_share_wait"
    assert setup.target.requests == []
    assert setup.receipts.load(trial._CREATE_FINGERPRINT) is None
    monkeypatch.setattr(trial, "_CREATE_NOT_BEFORE_EPOCH", 0)
    assert _create(setup)["status"] == "created_link_observed"


def test_missing_prior_receipt_or_wrong_data_root_refuses_before_h1_and_target(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path, seed_prior=False)
    with pytest.raises(HTTPException) as denied:
        _create(setup)
    assert denied.value.detail == "doppler_trial_prior_receipt_unavailable"
    assert setup.calls == [] and setup.target.requests == []
    assert list(setup.receipts_path.glob("*.json")) == []

    setup = _setup(monkeypatch, tmp_path / "seeded")
    monkeypatch.setattr(
        trial, "BehavioralReceiptStore",
        lambda: BehavioralReceiptStore(tmp_path / "wrong-root"),
    )
    with pytest.raises(HTTPException) as denied:
        _create(setup)
    assert denied.value.detail == "doppler_trial_prior_receipt_unavailable"
    assert setup.calls == [] and setup.target.requests == []


def test_prior_receipt_must_show_post_and_elapsed_day(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path)
    path = setup.receipts_path / (
        "behavioral-" + trial._PRIOR_DISCOVERY_FINGERPRINT + ".json"
    )
    raw = json.loads(path.read_text())
    raw["terminal_evidence"].update({
        "post_dispatched": False,
        "one_day_requested": False,
        "orphaned_owned_state_possible": False,
    })
    path.write_text(json.dumps(raw, sort_keys=True))
    with pytest.raises(HTTPException) as denied:
        _create(setup)
    assert denied.value.detail == "doppler_trial_prior_receipt_unavailable"
    assert setup.calls == [] and setup.target.requests == []

    raw["terminal_evidence"].update({
        "post_dispatched": True,
        "one_day_requested": True,
        "orphaned_owned_state_possible": True,
    })
    raw["created_at"] = 1796393000.0
    raw["updated_at"] = 1796393965.0
    path.write_text(json.dumps(raw, sort_keys=True))
    with pytest.raises(HTTPException) as denied:
        _create(setup)
    assert denied.value.detail == "doppler_trial_prior_share_wait"
    assert setup.calls == [] and setup.target.requests == []


def test_v2_create_preserves_spent_v1_pre_post_receipt(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path)
    v1_path = setup.receipts_path / f"behavioral-{_V1_CREATE_FINGERPRINT}.json"
    before = v1_path.read_bytes()

    created = _create(setup)

    assert created["status"] == "created_link_observed"
    assert v1_path.read_bytes() == before
    assert setup.receipts.load(_V1_CREATE_FINGERPRINT).state == "aborted"
    assert setup.receipts.load(trial._CREATE_FINGERPRINT).state == "completed"
    assert [request.method for request in setup.target.requests] == ["GET", "POST"]


@pytest.mark.parametrize("alteration", [
    "missing", "post_dispatched", "private_ref", "review_ref", "profile_ref",
])
def test_v2_create_requires_exact_spent_v1_pre_post_record(
    monkeypatch, tmp_path, alteration,
):
    setup = _setup(monkeypatch, tmp_path, seed_v1=alteration != "missing")
    v1_path = setup.receipts_path / f"behavioral-{_V1_CREATE_FINGERPRINT}.json"
    if alteration != "missing":
        recorded = json.loads(v1_path.read_text())
        terminal = recorded["terminal_evidence"]
        if alteration == "post_dispatched":
            terminal["post_dispatched"] = True
            terminal["one_day_requested"] = True
            terminal["orphaned_owned_state_possible"] = True
        elif alteration == "private_ref":
            terminal["private_response_ref"] = "h1_doppler_share_diagnostic:" + "a" * 64
        elif alteration == "review_ref":
            terminal["h1_review_ref"] = "h1_active_review_sha256:" + "d" * 64
        else:
            terminal["reviewed_trial_ref"] = "h1_doppler_share_trial:" + "d" * 64
        v1_path.write_text(json.dumps(recorded, sort_keys=True))

    with pytest.raises(HTTPException) as denied:
        _create(setup)

    assert denied.value.status_code == 409
    assert setup.calls == [] and setup.target.requests == []
    assert setup.receipts.load(trial._CREATE_FINGERPRINT) is None


def test_failed_homepage_preflight_spends_v2_create_without_post(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path)
    v1_path = setup.receipts_path / f"behavioral-{_V1_CREATE_FINGERPRINT}.json"
    before = v1_path.read_bytes()
    setup.target.homepage = _homepage().replace(
        b"</form>", b"</form><div class='g-recaptcha'></div>",
    )

    with pytest.raises(HTTPException):
        _create(setup)

    assert [request.method for request in setup.target.requests] == ["GET"]
    spent = setup.receipts.load(trial._CREATE_FINGERPRINT)
    assert spent.state == "aborted"
    assert spent.terminal_evidence["post_dispatched"] is False
    assert spent.terminal_evidence["orphaned_owned_state_possible"] is False
    assert v1_path.read_bytes() == before

    setup.target.homepage = _homepage()
    with pytest.raises(HTTPException) as denied:
        _create(setup)
    assert denied.value.detail == "doppler_trial_create_receipt_spent"
    assert [request.method for request in setup.target.requests] == ["GET"]
    assert v1_path.read_bytes() == before


def test_create_spent_across_restart_and_changed_h1_review(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path)
    _create(setup)
    review = "h1_active_review_sha256:" + "d" * 64
    second = _envelope("d" * 32, review, trial._CREATE_WORKFLOW)
    setup.envelopes[second.envelope_id] = second
    setup.snapshots[trial.HOME] = _Snapshot(review, set())
    setup.snapshots[trial.SEND] = _Snapshot(review, set())
    monkeypatch.setattr(
        trial, "BehavioralReceiptStore",
        lambda: BehavioralReceiptStore(setup.receipts_path),
    )
    req = trial.TrialCreateRequest(
        envelope_id=second.envelope_id, reviewed_trial_ref=trial._PROFILE_REF,
    )
    with pytest.raises(HTTPException) as denied:
        asyncio.run(trial.create_doppler_share_trial(req, True))
    assert denied.value.detail == "doppler_trial_create_receipt_spent"
    assert [request.method for request in setup.target.requests] == ["GET", "POST"]


def test_create_scope_change_denies_before_post(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path)
    setup.snapshots[trial.SEND].forbidden.add(trial.SEND)
    with pytest.raises(HTTPException) as denied:
        _create(setup)
    assert denied.value.status_code == 409
    assert [request.method for request in setup.target.requests] == ["GET"]
    saved = setup.receipts.load(trial._CREATE_FINGERPRINT)
    assert saved.state == "aborted"
    assert saved.terminal_evidence["post_dispatched"] is False


def test_create_malformed_link_keeps_pending_payload_and_response(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path)
    setup.target.post_response = httpx.Response(
        200, json={"link": "https://other.example/s/owned_123"},
    )
    with pytest.raises(HTTPException):
        _create(setup)
    assert [request.method for request in setup.target.requests] == ["GET", "POST"]
    saved = setup.receipts.load(trial._CREATE_FINGERPRINT)
    assert saved.state == "aborted"
    terminal = saved.terminal_evidence
    assert terminal["post_dispatched"] is True
    assert terminal["private_capture_ref"] is None
    assert setup.pending.load_pending_payload(terminal["pending_payload_ref"]).payload == _PAYLOAD
    assert setup.response.load_response(terminal["private_response_ref"]).status == 200
    with pytest.raises(HTTPException) as denied:
        _create(setup)
    assert denied.value.detail == "doppler_trial_create_receipt_spent"


def test_pending_payload_write_failure_refuses_before_post(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path)
    monkeypatch.setattr(
        setup.pending, "save_pending_payload",
        lambda **_kwargs: (_ for _ in ()).throw(
            DopplerPrivateStoreError("synthetic_pending_write_failure")
        ),
    )
    with pytest.raises(HTTPException):
        _create(setup)
    assert [request.method for request in setup.target.requests] == ["GET"]
    terminal = setup.receipts.load(trial._CREATE_FINGERPRINT).terminal_evidence
    assert terminal["post_dispatched"] is False
    assert terminal["pending_payload_ref"] is None


def test_post_diagnostic_failure_keeps_spent_pending_payload(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path)
    monkeypatch.setattr(
        setup.response, "save_response",
        lambda **_kwargs: (_ for _ in ()).throw(
            DopplerPrivateStoreError("synthetic_response_write_failure")
        ),
    )
    with pytest.raises(HTTPException):
        _create(setup)
    assert [request.method for request in setup.target.requests] == ["GET", "POST"]
    terminal = setup.receipts.load(trial._CREATE_FINGERPRINT).terminal_evidence
    assert terminal["post_dispatched"] is True
    assert terminal["private_response_ref"] is None
    assert setup.pending.load_pending_payload(terminal["pending_payload_ref"]).payload == _PAYLOAD
    with pytest.raises(HTTPException) as denied:
        _create(setup)
    assert denied.value.detail == "doppler_trial_create_receipt_spent"


def test_receive_requires_created_capture_before_h1_or_target(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path)
    with pytest.raises(HTTPException) as denied:
        _receive(setup, "h1_doppler_share_capture:" + "a" * 64)
    assert denied.value.detail == "doppler_trial_create_proof_unavailable"
    assert setup.calls == []
    assert setup.target.requests == []


def test_receive_redirect_is_spent_and_keeps_private_capture(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path)
    created = _create(setup)
    setup.target.view_response = httpx.Response(302, headers={"location": "/"})
    with pytest.raises(HTTPException):
        _receive(setup, created["private_capture_ref"])
    assert setup.private.load(created["private_capture_ref"]).payload == _PAYLOAD
    saved = setup.receipts.load(trial._receive_fingerprint(created["private_capture_ref"]))
    assert saved.state == "aborted"
    assert saved.terminal_evidence["get_dispatched"] is True
    assert saved.terminal_evidence["possible_view_consumption"] is True
    with pytest.raises(HTTPException) as denied:
        _receive(setup, created["private_capture_ref"])
    assert denied.value.detail == "doppler_trial_receive_receipt_spent"
    assert [request.method for request in setup.target.requests] == ["GET", "POST", "GET"]


def test_receive_scope_change_refuses_before_get(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path)
    created = _create(setup)
    setup.snapshots[_LINK].forbidden.add(_LINK)
    with pytest.raises(HTTPException) as denied:
        _receive(setup, created["private_capture_ref"])
    assert denied.value.detail == "doppler_trial_receive_scope_denied"
    assert [request.method for request in setup.target.requests] == ["GET", "POST"]


def test_receive_refuses_different_researcher_custody_before_h1_or_get(
    monkeypatch, tmp_path,
):
    setup = _setup(monkeypatch, tmp_path)
    created = _create(setup)
    other = _envelope(
        "d" * 32, _REVIEW,
        trial._RECEIVE_WORKFLOW, researcher="other-owned-researcher",
    )
    setup.envelopes[other.envelope_id] = other

    class _OtherH1Client:
        def credential_username(self):
            return "other-owned-researcher"

    monkeypatch.setattr(trial, "HackerOneClient", _OtherH1Client)
    with pytest.raises(HTTPException) as denied:
        asyncio.run(trial.observe_doppler_share_receive_page(
            trial.TrialReceivePageRequest(
                envelope_id=other.envelope_id,
                reviewed_trial_ref=trial._PROFILE_REF,
                private_capture_ref=created["private_capture_ref"],
            ), True,
        ))
    assert denied.value.detail == "doppler_trial_researcher_binding_changed"
    assert [request.method for request in setup.target.requests] == ["GET", "POST"]
    assert setup.calls == [("doppler", trial.HOME), ("doppler", trial.SEND)]


def test_receive_review_drift_after_reservation_refuses_before_get(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path)
    created = _create(setup)
    first = setup.snapshots[_LINK]
    changed = _Snapshot("h1_active_review_sha256:" + "d" * 64, set())
    reads = 0

    def drifting_snapshot(_client, *, handle, target_url):
        nonlocal reads
        if target_url == _LINK:
            reads += 1
            return first if reads == 1 else changed
        return setup.snapshots[target_url]

    monkeypatch.setattr(trial, "fetch_h1_active_snapshot", drifting_snapshot)
    with pytest.raises(HTTPException) as denied:
        _receive(setup, created["private_capture_ref"])
    assert denied.value.status_code == 409
    assert reads == 2
    assert [request.method for request in setup.target.requests] == ["GET", "POST"]
    saved = setup.receipts.load(trial._receive_fingerprint(created["private_capture_ref"]))
    assert saved.state == "aborted"
    assert saved.terminal_evidence["get_dispatched"] is False


def test_receive_oversize_page_spends_get_without_losing_link(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path)
    created = _create(setup)
    setup.target.view_response = httpx.Response(
        200, content=b"x" * (_MAX := 16 * 1024 + 1),
        headers={"content-type": "text/html"},
    )
    assert _MAX > trial._MAX_VIEW_PAGE_BYTES
    with pytest.raises(HTTPException):
        _receive(setup, created["private_capture_ref"])
    saved = setup.receipts.load(trial._receive_fingerprint(created["private_capture_ref"]))
    assert saved.state == "aborted"
    assert saved.terminal_evidence["get_dispatched"] is True
    assert saved.terminal_evidence["private_page_ref"] is None
    assert setup.private.load(created["private_capture_ref"]).payload == _PAYLOAD
