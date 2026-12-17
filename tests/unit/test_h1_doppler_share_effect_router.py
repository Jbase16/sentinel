"""Transport-injected owned-canary proof for the Doppler Share effect stage."""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import dataclass
from types import SimpleNamespace

import httpx
import pytest
from fastapi import HTTPException

from core.behavior.doppler_share_crypto import (
    _encrypt_synthetic_canary,
    build_private_share_link,
)
from core.behavior.doppler_share_private_store import (
    DopplerPrivateResponseStore,
    DopplerPrivateShareStore,
)
from core.behavior.receipts import BehavioralReceiptStore, redacted_receipt_context
from core.bounty.h1_active_admission import H1ActiveAdmissionError
from core.foundry.authorization import AuthorizationEnvelope
from core.safety.action_classifier import PRIVILEGE_MUTATION
from core.safety.proof_budget import ProofBudget
from core.server.api import app
from core.server.routers import auth
from core.server.routers import h1_doppler_share_discovery as discovery
from core.server.routers import h1_doppler_share_trial as trial
from core.server.routers import h1_doppler_share_effect as effect


_REVIEW = "h1_active_review_sha256:" + "a" * 64
_LINK = "https://share.doppler.com/s/" + "a" * 40
_PAGE_CSRF = "synthetic-page-csrf"
_FIRST_CSRF = "synthetic-after-first-csrf"
_REPLAY_CSRF = "synthetic-after-replay-csrf"
_COOKIE = "session=synthetic-owned-cookie"
_ROTATED_COOKIE = "session=synthetic-after-first-cookie"
_HOME_CSRF = "synthetic-home-csrf"
_PAGE_B_CSRF = "synthetic-page-b-csrf"
_COOKIE_B = "session=synthetic-owned-cookie-b"
_PAYLOAD = _encrypt_synthetic_canary(
    "sentinel-owned-share-0123456789abcdef0123456789abcdef",
    "A" * 64, bytes(range(16)), bytes(range(16, 28)),
)


def _receive_page(csrf: str = _PAGE_CSRF) -> bytes:
    config = json.dumps({
        "host": "share.doppler.com", "title": "Share", "name": "Share",
        "delimeter": "-", "media": "", "csrf": csrf,
        "page_analytics": False,
    })
    return (
        f'<html><body class="share_receive"><script>window.config = {config};</script>'
        '<script src="/ext/jquery/dist/jquery.min.js?v=2c872dbe60f4ba70fb85356113d8b35e"></script>'
        f'<script src="{discovery._GLOBAL}"></script>'
        '<script src="/js/min/c3f18ecbe615c7e44f98e77bf2906204f60725384a1cf026e050cda53d554578/receive.js"></script>'
        f'<script src="{discovery._TOOLTIP}"></script>'
        f'<script src="{discovery._CRYPTO}"></script>'
        f'<script src="{discovery._ANALYTICS}"></script>'
        f'<form method="POST" class="ignore" action="/s/{"a" * 40}" data-callback-async="callback">'
        '<input type="password" class="password" placeholder="Password" autocomplete="none" required>'
        '<input type="hidden" name="hashed_password">'
        '<button class="button" type="submit" data-waiting="Decrypting">View</button></form>'
        '<textarea class="secret tall"></textarea></body></html>'
    ).encode()


def _homepage(csrf: str = _HOME_CSRF) -> bytes:
    config = json.dumps({
        "host": "share.doppler.com", "title": "Share", "name": "Share",
        "delimeter": "-", "media": "", "csrf": csrf,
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


def _encrypted_response(csrf: str) -> dict[str, object]:
    return {
        "encrypted_secret": _PAYLOAD.encrypted_secret,
        "encryption_kdf": _PAYLOAD.encryption_kdf,
        "encryption_salt_rounds": _PAYLOAD.encryption_salt_rounds,
        "csrf": csrf,
        "views_left": 0,
        "show_reshare_button": False,
    }


@dataclass
class _Admission:
    review: str
    envelope: AuthorizationEnvelope
    denied: bool = False

    def allows(self, url: str) -> bool:
        return (
            not self.denied
            and self.envelope.is_approved()
            and self.review in self.envelope.authorization_basis.split()
            and url in {_LINK, discovery.HOME}
        )


@dataclass
class _Snapshot:
    required_basis_marker: str = _REVIEW
    target_origin: str = trial.ORIGIN
    denied: bool = False

    @property
    def review_digest(self) -> str:
        return self.required_basis_marker.removeprefix("h1_active_review_sha256:")

    def admit(self, envelope, *, expected_review_digest=None):
        if expected_review_digest is not None and expected_review_digest != self.review_digest:
            raise H1ActiveAdmissionError("h1_active_review_drift")
        if self.required_basis_marker not in envelope.authorization_basis.split():
            raise H1ActiveAdmissionError("h1_active_review_not_authorized")
        return _Admission(self.required_basis_marker, envelope, self.denied)


class _H1Client:
    def credential_username(self):
        return "owned-h1-alias"


class _NoWaitPacer:
    def __init__(self, *, minimum_interval_seconds):
        assert minimum_interval_seconds == 1.0

    async def before_request(self):
        return None


class _Target:
    def __init__(self, *, replay: str):
        self.replay = replay
        self.requests: list[httpx.Request] = []
        self.post_bodies: list[dict[str, object]] = []
        self.first_response = _encrypted_response(_FIRST_CSRF)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert str(request.url) == _LINK
        assert request.url.fragment == ""
        if request.method == "GET":
            assert len(self.requests) == 1
            return httpx.Response(
                200, content=_receive_page(),
                headers={
                    "content-type": "text/html; charset=utf-8",
                    "set-cookie": _COOKIE + "; Path=/; Secure; HttpOnly",
                },
            )
        assert request.method == "POST"
        assert request.headers.get("referer") == _LINK
        assert request.headers.get("cookie") == (
            _COOKIE if not self.post_bodies else _ROTATED_COOKIE
        )
        assert request.headers.get("content-type") == "application/json; charset=utf-8"
        body = json.loads(request.content)
        assert set(body) == {"hashed_password", "_csrf"}
        assert body["hashed_password"] == _PAYLOAD.hashed_password
        self.post_bodies.append(body)
        if len(self.post_bodies) == 1:
            assert body["_csrf"] == _PAGE_CSRF
            return httpx.Response(
                200, json=self.first_response,
                headers={"set-cookie": _ROTATED_COOKIE + "; Path=/; Secure; HttpOnly"},
            )
        assert len(self.post_bodies) == 2
        assert body["_csrf"] == _FIRST_CSRF
        if self.replay == "owned":
            return httpx.Response(200, json=_encrypted_response(_REPLAY_CSRF))
        if self.replay == "denied":
            return httpx.Response(403, json={
                "csrf": _REPLAY_CSRF,
                "messages": ["This share has expired"],
            })
        if self.replay == "csrf":
            return httpx.Response(403, json={
                "csrf": _REPLAY_CSRF,
                "messages": ["Invalid CSRF token"],
            })
        if self.replay == "mixed":
            return httpx.Response(403, json={
                "csrf": _REPLAY_CSRF,
                "messages": ["This share has expired", "Invalid CSRF token"],
            })
        raise AssertionError("unexpected replay mode")


class _ContinuationTarget:
    def __init__(self, *, replay: str):
        self.replay = replay
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.method == "GET":
            assert str(request.url) == discovery.HOME
            assert len(self.requests) == 1
            return httpx.Response(
                200, content=_homepage(),
                headers={
                    "content-type": "text/html; charset=utf-8",
                    "set-cookie": _COOKIE + "; Path=/; Secure; HttpOnly",
                },
            )
        assert request.method == "POST" and str(request.url) == _LINK
        assert len(self.requests) == 2
        assert request.headers.get("referer") == _LINK
        assert request.headers.get("cookie") == _COOKIE
        assert request.headers.get("content-type") == "application/json; charset=utf-8"
        body = json.loads(request.content)
        assert body == {
            "hashed_password": _PAYLOAD.hashed_password,
            "_csrf": _HOME_CSRF,
        }
        if self.replay == "owned":
            return httpx.Response(200, json={
                "encrypted_secret": _PAYLOAD.encrypted_secret,
                "encryption_kdf": "pbkdf2",
                "encryption_salt_rounds": 1_000_000,
                "views_left": "This link has now expired.",
                "success": True,
            })
        if self.replay == "expired":
            return httpx.Response(403, json={
                "csrf": "synthetic-new-csrf",
                "messages": ["This share has expired"],
            })
        if self.replay == "csrf":
            return httpx.Response(403, json={
                "csrf": "synthetic-new-csrf",
                "messages": ["Invalid CSRF token"],
            })
        if self.replay in {"html_expired", "html_mixed"}:
            suffix = "<p>Invalid CSRF token</p>" if self.replay == "html_mixed" else ""
            page = (
                "<!doctype html><html><head><title>Share Something | Doppler Share"
                "</title></head><body class=\"page_not_found\">"
                "<main class=\"main-content-container\"><div class=\"error-container\">"
                "<h1 class=\"error\">This link does not exist or has expired.</h1>"
                f"</div></main>{suffix}</body></html>"
            )
            return httpx.Response(
                400, content=page.encode(),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        raise AssertionError("unexpected continuation mode")


def _envelope(identifier: str, workflow: str) -> AuthorizationEnvelope:
    envelope = AuthorizationEnvelope(
        envelope_id=identifier,
        researcher_identity="owned-h1-alias",
        target_handle="doppler",
        authorized_origins=[trial.ORIGIN],
        authorization_basis=f"reviewed owned share trial {_REVIEW}",
        disclosure_attestation=True,
        allowed_workflows=[workflow],
    )
    envelope.sign()
    return envelope


def _context(envelope: AuthorizationEnvelope):
    return redacted_receipt_context(
        target_origin=trial.ORIGIN,
        envelope_id=envelope.envelope_id,
        source_persona_id="anonymous",
        peer_persona_id="anonymous",
    )


def _seed_prerequisites(receipts, private, diagnostics, envelopes):
    create_envelope, page_envelope = envelopes[:2]
    created = receipts.reserve(trial._CREATE_FINGERPRINT, context=_context(create_envelope))
    assert created.created and created.reservation_token is not None
    capture = private.save(
        receipt_id=created.receipt.receipt_id,
        envelope_id=create_envelope.envelope_id,
        reviewed_form_ref=discovery._FORM_REF,
        h1_review_ref=_REVIEW,
        payload=_PAYLOAD,
        link=build_private_share_link(_LINK, _PAYLOAD),
    )
    receipts.complete(
        trial._CREATE_FINGERPRINT,
        reservation_token=created.reservation_token,
        outcome={
            "kind": "h1_doppler_share_trial_create",
            "schema_version": 1,
            "status": "created_link_observed",
            "target_ref": trial._TARGET_REF,
            "reviewed_trial_ref": trial._PROFILE_REF,
            "reviewed_form_ref": discovery._FORM_REF,
            "h1_review_ref": _REVIEW,
            "page_ref": "h1_doppler_share_page:" + "a" * 64,
            "create_response_ref": "h1_doppler_share_response:" + "a" * 64,
            "private_capture_ref": capture.capture_ref,
            "pending_payload_ref": "h1_doppler_share_pending_payload:" + "a" * 64,
            "private_response_ref": "h1_doppler_share_diagnostic:" + "a" * 64,
            "application_request_count": 2,
            "mutation_request_count": 1,
            "one_view_requested": True,
            "one_day_requested": True,
            "expiry_verified": False,
            "cleanup_verified": False,
            "orphaned_owned_state_possible": True,
            "finding_authority": False,
            "promotion_authority": False,
        },
    )
    page_fp = trial._receive_fingerprint(capture.capture_ref)
    viewed = receipts.reserve(page_fp, context=_context(page_envelope))
    assert viewed.created and viewed.reservation_token is not None
    page_body = _receive_page()
    page = diagnostics.save_response(
        receipt_id=viewed.receipt.receipt_id,
        envelope_id=page_envelope.envelope_id,
        reviewed_form_ref=discovery._FORM_REF,
        h1_review_ref=_REVIEW,
        status=200,
        headers={"content-type": "text/html; charset=utf-8"},
        body=page_body,
    )
    receipts.complete(
        page_fp,
        reservation_token=viewed.reservation_token,
        outcome={
            "kind": "h1_doppler_share_trial_receive_page",
            "schema_version": 1,
            "status": "receive_page_observed",
            "target_ref": trial._TARGET_REF,
            "reviewed_trial_ref": trial._PROFILE_REF,
            "source_capture_ref": capture.capture_ref,
            "h1_review_ref": _REVIEW,
            "private_page_ref": page.diagnostic_ref,
            "page_body_sha256": hashlib.sha256(page_body).hexdigest(),
            "application_request_count": 1,
            "possible_view_consumption": True,
            "first_secret_read_verified": False,
            "expiry_verified": False,
            "cleanup_verified": False,
            "finding_authority": False,
            "promotion_authority": False,
        },
    )
    return capture, page


def _setup(monkeypatch, tmp_path, *, replay: str):
    receipts = BehavioralReceiptStore(tmp_path / "receipts")
    private = DopplerPrivateShareStore(tmp_path / "private")
    diagnostics = DopplerPrivateResponseStore(tmp_path / "diagnostics")
    envelopes = [
        _envelope("b" * 32, trial._CREATE_WORKFLOW),
        _envelope("c" * 32, trial._RECEIVE_WORKFLOW),
        _envelope("d" * 32, effect._WORKFLOW),
    ]
    capture, page = _seed_prerequisites(receipts, private, diagnostics, envelopes)
    target = _Target(replay=replay)
    snapshot = _Snapshot()
    snapshot_calls = []
    envelope_by_id = {item.envelope_id: item for item in envelopes}

    def fetch(_client, *, handle, target_url):
        snapshot_calls.append((handle, target_url))
        assert handle == "doppler" and target_url == _LINK
        return snapshot

    monkeypatch.setattr(effect, "get_envelope", envelope_by_id.get)
    monkeypatch.setattr(trial, "get_envelope", envelope_by_id.get)
    monkeypatch.setattr(effect, "HackerOneClient", _H1Client)
    monkeypatch.setattr(effect, "BehavioralReceiptStore", lambda: receipts)
    monkeypatch.setattr(effect, "DopplerPrivateShareStore", lambda: private)
    monkeypatch.setattr(effect, "DopplerPrivateResponseStore", lambda: diagnostics)
    monkeypatch.setattr(effect, "H1RequestPacer", _NoWaitPacer)
    monkeypatch.setattr(effect, "fetch_h1_active_snapshot", fetch)
    monkeypatch.setattr(
        effect, "create_async_client",
        lambda **_kwargs: httpx.AsyncClient(
            transport=httpx.MockTransport(target), follow_redirects=False,
            trust_env=False,
        ),
    )
    request = effect.EffectRunRequest(
        envelope_id=envelopes[-1].envelope_id,
        reviewed_effect_ref=effect._EFFECT_REF,
        private_capture_ref=capture.capture_ref,
        private_page_ref=page.diagnostic_ref,
    )
    return SimpleNamespace(
        receipts=receipts, private=private, diagnostics=diagnostics,
        envelopes=envelopes, capture=capture, page=page,
        target=target, snapshot=snapshot, snapshot_calls=snapshot_calls,
        request=request,
    )


def _run(setup):
    return asyncio.run(effect.run_doppler_share_effect(setup.request, True))


def _setup_continuation(monkeypatch, tmp_path, *, replay: str):
    setup = _setup(monkeypatch, tmp_path, replay="owned")
    setup.target.first_response = {
        "encrypted_secret": _PAYLOAD.encrypted_secret,
        "encryption_kdf": "pbkdf2",
        "encryption_salt_rounds": 1_000_000,
        "views_left": "This link has now expired.",
        "show_reshare_button": True,
        "success": True,
    }
    with pytest.raises(HTTPException) as stopped:
        _run(setup)
    assert stopped.value.status_code == 409
    assert stopped.value.detail == "doppler_effect_csrf_invalid"
    first = setup.receipts.load(effect._fingerprint(setup.capture.capture_ref))
    assert first.state == "aborted"
    assert first.terminal_evidence["get_dispatched"] is True
    assert first.terminal_evidence["first_post_dispatched"] is True
    assert first.terminal_evidence["replay_post_dispatched"] is False
    first_ref = first.terminal_evidence["private_first_response_ref"]
    assert first_ref is not None

    replay_envelope = _envelope("e" * 32, effect._REPLAY_WORKFLOW)
    envelopes = {item.envelope_id: item for item in (*setup.envelopes, replay_envelope)}
    monkeypatch.setattr(effect, "get_envelope", envelopes.get)
    monkeypatch.setattr(trial, "get_envelope", envelopes.get)
    target = _ContinuationTarget(replay=replay)
    snapshot_calls = []

    def fetch(_client, *, handle, target_url):
        snapshot_calls.append((handle, target_url))
        assert handle == "doppler" and target_url in {discovery.HOME, _LINK}
        return setup.snapshot

    monkeypatch.setattr(effect, "fetch_h1_active_snapshot", fetch)
    monkeypatch.setattr(
        effect, "create_async_client",
        lambda **_kwargs: httpx.AsyncClient(
            transport=httpx.MockTransport(target), follow_redirects=False,
            trust_env=False,
        ),
    )
    request = effect.ReplayContinuationRequest(
        envelope_id=replay_envelope.envelope_id,
        reviewed_replay_ref=effect._REPLAY_REF,
        private_capture_ref=setup.capture.capture_ref,
        private_first_response_ref=first_ref,
    )
    return SimpleNamespace(
        setup=setup, target=target, snapshot_calls=snapshot_calls,
        request=request, first=first, replay_envelope=replay_envelope,
    )


def _run_continuation(setup):
    return asyncio.run(effect.run_doppler_share_replay_continuation(setup.request, True))


class _TwoSessionTarget:
    def __init__(self, *, replay: str):
        self.replay = replay
        self.requests: list[httpx.Request] = []
        self.post_bodies: list[dict[str, object]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert str(request.url) == _LINK
        assert request.url.fragment == ""
        assert [item.method for item in self.requests] == [
            "GET", "GET", "POST", "POST",
        ][:len(self.requests)]
        if request.method == "GET":
            is_b = len(self.requests) == 2
            if is_b and self.replay == "malformed_b":
                return httpx.Response(
                    200, content=b"<html><body>changed form</body></html>",
                    headers={"content-type": "text/html; charset=utf-8"},
                )
            same_session = is_b and self.replay == "same_session"
            return httpx.Response(
                200, content=_receive_page(
                    _PAGE_B_CSRF if is_b and not same_session else _PAGE_CSRF
                ),
                headers={
                    "content-type": "text/html; charset=utf-8",
                    "set-cookie": (
                        _COOKIE_B if is_b and not same_session else _COOKIE
                    ) + (
                        "; Path=/unrelated; Secure; HttpOnly"
                        if is_b and self.replay == "unrelated_cookie"
                        else "; Path=/; Secure; HttpOnly"
                    ),
                },
            )
        assert request.method == "POST"
        assert request.headers.get("referer") == _LINK
        assert request.headers.get("content-type") == "application/json; charset=utf-8"
        body = json.loads(request.content)
        assert set(body) == {"hashed_password", "_csrf"}
        assert body["hashed_password"] == _PAYLOAD.hashed_password
        self.post_bodies.append(body)
        if len(self.post_bodies) == 1:
            assert request.headers.get("cookie") == _COOKIE
            assert body["_csrf"] == _PAGE_CSRF
            first = {
                "encrypted_secret": _PAYLOAD.encrypted_secret,
                "encryption_kdf": "pbkdf2",
                "encryption_salt_rounds": 1_000_000,
                "views_left": "This link has now expired.",
                "success": True,
            }
            if self.replay == "bad_first":
                first["encrypted_secret"] = "invalid-ciphertext"
            if self.replay == "unexpired_first":
                first["views_left"] = 1
            return httpx.Response(200, json=first)
        assert len(self.post_bodies) == 2
        assert request.headers.get("cookie") == _COOKIE_B
        assert body["_csrf"] == _PAGE_B_CSRF
        if self.replay == "owned":
            return httpx.Response(200, json={
                "encrypted_secret": _PAYLOAD.encrypted_secret,
                "encryption_kdf": "pbkdf2",
                "encryption_salt_rounds": 1_000_000,
                "views_left": "This link has now expired.",
                "success": True,
            })
        if self.replay == "csrf":
            return httpx.Response(403, json={
                "csrf": "synthetic-new-csrf", "messages": ["Invalid CSRF token"],
            })
        if self.replay == "contradictory_denial":
            return httpx.Response(403, json={
                "success": True, "csrf": "synthetic-new-csrf",
                "messages": ["This share has expired"],
            })
        if self.replay == "html_expired":
            return httpx.Response(
                400, content=(
                    "<!doctype html><html><head><title>Share Something | Doppler Share"
                    "</title></head><body class=\"page_not_found\">"
                    "<main class=\"main-content-container\"><div class=\"error-container\">"
                    "<h1 class=\"error\">This link does not exist or has expired.</h1>"
                    "</div></main></body></html>"
                ).encode(),
                headers={"content-type": "text/html; charset=utf-8"},
            )
        raise AssertionError("unexpected replay mode")


def _setup_two_session(monkeypatch, tmp_path, *, replay: str):
    setup = _setup(monkeypatch, tmp_path, replay="owned")
    create_envelope = _envelope("e" * 32, trial._CREATE_WORKFLOW_V3)
    effect_envelope = _envelope("f" * 32, effect._TWO_SESSION_WORKFLOW)
    created = setup.receipts.reserve(
        trial._CREATE_FINGERPRINT_V3, context=_context(create_envelope),
    )
    assert created.created and created.reservation_token is not None
    capture = setup.private.save(
        receipt_id=created.receipt.receipt_id,
        envelope_id=create_envelope.envelope_id,
        reviewed_form_ref=discovery._FORM_REF,
        h1_review_ref=_REVIEW,
        payload=_PAYLOAD,
        link=build_private_share_link(_LINK, _PAYLOAD),
    )
    setup.receipts.complete(
        trial._CREATE_FINGERPRINT_V3,
        reservation_token=created.reservation_token,
        outcome={
            "kind": "h1_doppler_share_trial_create",
            "schema_version": 1,
            "status": "created_link_observed",
            "target_ref": trial._TARGET_REF,
            "reviewed_trial_ref": trial._PROFILE_REF_V3,
            "reviewed_form_ref": discovery._FORM_REF,
            "h1_review_ref": _REVIEW,
            "page_ref": "h1_doppler_share_page:" + "b" * 64,
            "create_response_ref": "h1_doppler_share_response:" + "b" * 64,
            "private_capture_ref": capture.capture_ref,
            "pending_payload_ref": "h1_doppler_share_pending_payload:" + "b" * 64,
            "private_response_ref": "h1_doppler_share_diagnostic:" + "b" * 64,
            "application_request_count": 2,
            "mutation_request_count": 1,
            "one_view_requested": True,
            "one_day_requested": True,
            "expiry_verified": False,
            "cleanup_verified": False,
            "orphaned_owned_state_possible": True,
            "finding_authority": False,
            "promotion_authority": False,
        },
    )
    envelope_by_id = {
        item.envelope_id: item
        for item in (*setup.envelopes, create_envelope, effect_envelope)
    }
    monkeypatch.setattr(effect, "get_envelope", envelope_by_id.get)
    monkeypatch.setattr(trial, "get_envelope", envelope_by_id.get)

    async def no_wait(_updated_at):
        return None

    monkeypatch.setattr(trial, "_pace_after_create", no_wait)
    target = _TwoSessionTarget(replay=replay)
    monkeypatch.setattr(
        effect, "create_async_client",
        lambda **_kwargs: httpx.AsyncClient(
            transport=httpx.MockTransport(target), follow_redirects=False,
            trust_env=False,
        ),
    )
    request = effect.TwoSessionEffectRequest(
        envelope_id=effect_envelope.envelope_id,
        reviewed_effect_ref=effect._TWO_SESSION_REF,
        private_capture_ref=capture.capture_ref,
    )
    return SimpleNamespace(
        receipts=setup.receipts, capture=capture, request=request,
        target=target, snapshot=setup.snapshot,
    )


def _run_two_session(setup):
    return asyncio.run(effect.run_doppler_share_two_session_effect(setup.request, True))


def test_effect_routes_are_mounted_sensitive_and_nonauthoritative(monkeypatch):
    paths = app.openapi()["paths"]
    for suffix in ("profile", "run"):
        assert f"/v1/foundry/h1-doppler-share-effect/{suffix}" in paths
    profile = asyncio.run(effect.doppler_share_effect_profile(True))
    assert profile["reviewed_effect_ref"] == effect._EFFECT_REF
    assert profile["maximum_application_requests"] == 3
    assert profile["cleanup_verified"] is False
    assert profile["finding_authority"] is False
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
            return [
                await client.get("/v1/foundry/h1-doppler-share-effect/profile"),
                await client.post("/v1/foundry/h1-doppler-share-effect/run"),
            ]

    assert [response.status_code for response in asyncio.run(requests())] == [401, 401]


def test_unreviewed_post_referer_refuses_before_target():
    target = _Target(replay="owned")
    budget = ProofBudget(
        max_total_requests=1, max_requests_per_endpoint=1,
        max_cross_object_reads=0, max_privilege_mutations=1,
        max_creates=0, allow_delete=False,
        allow_real_user_data_access=False,
    )

    async def request():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(target), follow_redirects=False,
            trust_env=False,
        ) as client:
            await discovery._bounded_request(
                client, method="POST", url=_LINK,
                authorize=lambda url: url == _LINK,
                limit=1024, pacer=_NoWaitPacer(minimum_interval_seconds=1.0),
                budget=budget, action_class=PRIVILEGE_MUTATION,
                body=b"{}", post_referer="https://evil.example/s/other",
            )

    with pytest.raises(discovery.DopplerDiscoveryDenied) as denied:
        asyncio.run(request())
    assert str(denied.value) == "doppler_post_referer_unreviewed"
    assert target.requests == []


def test_changed_planned_post_cookie_refuses_before_target():
    target = _Target(replay="owned")
    budget = ProofBudget(
        max_total_requests=1, max_requests_per_endpoint=1,
        max_cross_object_reads=0, max_privilege_mutations=1,
        max_creates=0, allow_delete=False,
        allow_real_user_data_access=False,
    )

    async def request():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(target), follow_redirects=False,
            trust_env=False,
        ) as client:
            client.cookies.set(
                "session", "synthetic-current-cookie",
                domain="share.doppler.com", path="/",
            )
            await discovery._bounded_request(
                client, method="POST", url=_LINK,
                authorize=lambda url: url == _LINK,
                limit=1024, pacer=_NoWaitPacer(minimum_interval_seconds=1.0),
                budget=budget, action_class=PRIVILEGE_MUTATION,
                body=b"{}", post_referer=_LINK,
                expected_cookie_header="session=synthetic-stale-cookie",
            )

    with pytest.raises(discovery.DopplerDiscoveryDenied) as denied:
        asyncio.run(request())
    assert str(denied.value) == "doppler_request_cookie_changed"
    assert target.requests == []


def test_owned_first_read_and_replay_are_verified_by_decryption(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path, replay="owned")
    outcome = _run(setup)

    assert outcome["first_owned_canary_verified"] is True
    assert outcome["replay_owned_canary_verified"] is True
    assert outcome["finding_authority"] is False
    assert outcome["promotion_authority"] is False
    assert [request.method for request in setup.target.requests] == ["GET", "POST", "POST"]
    assert setup.target.post_bodies[0]["hashed_password"] == setup.target.post_bodies[1]["hashed_password"]
    assert setup.target.post_bodies[0]["_csrf"] != setup.target.post_bodies[1]["_csrf"]
    public = json.dumps(outcome) + "".join(
        path.read_text() for path in (tmp_path / "receipts").glob("*.json")
    )
    for secret in (
        _LINK, _PAYLOAD.canary, _PAYLOAD.passphrase,
        _PAYLOAD.encrypted_secret, _PAGE_CSRF, _FIRST_CSRF,
        _COOKIE, _ROTATED_COOKIE,
    ):
        assert secret not in public
    assert setup.receipts.load(effect._fingerprint(setup.capture.capture_ref)).state == "completed"

    with pytest.raises(HTTPException) as denied:
        _run(setup)
    assert denied.value.status_code == 409
    assert [request.method for request in setup.target.requests] == ["GET", "POST", "POST"]


def test_protocol_valid_replay_denial_is_nonfinding(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path, replay="denied")
    outcome = _run(setup)

    assert outcome["first_owned_canary_verified"] is True
    assert outcome["replay_owned_canary_verified"] is False
    assert outcome["finding_authority"] is False
    assert outcome["promotion_authority"] is False
    assert [request.method for request in setup.target.requests] == ["GET", "POST", "POST"]
    assert setup.target.post_bodies[1]["_csrf"] == _FIRST_CSRF


@pytest.mark.parametrize("replay", ["csrf", "mixed"])
def test_csrf_replay_failure_is_inconclusive(monkeypatch, tmp_path, replay):
    setup = _setup(monkeypatch, tmp_path, replay=replay)
    outcome = _run(setup)

    assert outcome["status"] == "replay_inconclusive"
    assert outcome["first_owned_canary_verified"] is True
    assert outcome["replay_owned_canary_verified"] is False
    assert outcome["replay_denial_observed"] is False
    assert outcome["finding_authority"] is False
    assert setup.target.post_bodies[1]["_csrf"] == _FIRST_CSRF


def test_first_response_must_decrypt_owned_canary_before_replay(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path, replay="owned")
    setup.target.first_response = {
        **_encrypted_response(_FIRST_CSRF),
        "encrypted_secret": "not-a-valid-ciphertext",
    }

    with pytest.raises(HTTPException) as denied:
        _run(setup)

    assert denied.value.status_code == 409
    assert [request.method for request in setup.target.requests] == ["GET", "POST"]
    spent = setup.receipts.load(effect._fingerprint(setup.capture.capture_ref))
    assert spent.state == "aborted"
    assert spent.terminal_evidence["first_post_dispatched"] is True
    assert spent.terminal_evidence["replay_post_dispatched"] is False


def test_changed_h1_scope_refuses_before_target_and_effect_receipt(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path, replay="owned")
    setup.snapshot.denied = True

    with pytest.raises(HTTPException) as denied:
        _run(setup)

    assert denied.value.status_code == 409
    assert setup.target.requests == []
    assert setup.receipts.load(effect._fingerprint(setup.capture.capture_ref)) is None


def test_wrong_private_page_binding_refuses_before_target(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path, replay="owned")
    setup.request.private_page_ref = "h1_doppler_share_diagnostic:" + "f" * 64

    with pytest.raises(HTTPException) as denied:
        _run(setup)

    assert denied.value.status_code == 409
    assert setup.target.requests == []
    assert setup.receipts.load(effect._fingerprint(setup.capture.capture_ref)) is None


def test_replay_continuation_is_mounted_sensitive_and_nonauthoritative(monkeypatch):
    paths = app.openapi()["paths"]
    assert "/v1/foundry/h1-doppler-share-effect/replay-continuation-profile" in paths
    assert "/v1/foundry/h1-doppler-share-effect/replay-continuation" in paths
    profile = asyncio.run(effect.doppler_share_replay_continuation_profile(True))
    assert profile["reviewed_replay_ref"] == effect._REPLAY_REF
    assert profile["maximum_application_requests"] == 2
    assert profile["finding_authority"] is False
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
            return [
                await client.get(
                    "/v1/foundry/h1-doppler-share-effect/replay-continuation-profile"
                ),
                await client.post(
                    "/v1/foundry/h1-doppler-share-effect/replay-continuation"
                ),
            ]

    assert [response.status_code for response in asyncio.run(requests())] == [401, 401]


def test_replay_continuation_verifies_owned_canary_without_new_share(monkeypatch, tmp_path):
    setup = _setup_continuation(monkeypatch, tmp_path, replay="owned")
    outcome = _run_continuation(setup)
    assert outcome["status"] == "replay_effect_observed"
    assert outcome["first_owned_canary_verified"] is True
    assert outcome["replay_owned_canary_verified"] is True
    assert outcome["finding_authority"] is False
    assert outcome["promotion_authority"] is False
    assert [request.method for request in setup.target.requests] == ["GET", "POST"]
    assert [str(request.url) for request in setup.target.requests] == [discovery.HOME, _LINK]
    assert all(str(request.url) != discovery.SEND for request in setup.target.requests)
    spent = setup.setup.receipts.load(effect._replay_fingerprint(setup.setup.capture.capture_ref))
    assert spent.state == "completed"
    public = json.dumps(outcome) + "".join(
        path.read_text() for path in (tmp_path / "receipts").glob("*.json")
    )
    for secret in (_LINK, _PAYLOAD.canary, _PAYLOAD.passphrase,
                   _PAYLOAD.encrypted_secret, _HOME_CSRF, _COOKIE):
        assert secret not in public
    with pytest.raises(HTTPException) as denied:
        _run_continuation(setup)
    assert denied.value.status_code == 409
    assert [request.method for request in setup.target.requests] == ["GET", "POST"]


@pytest.mark.parametrize("replay,expected", [
    ("expired", "replay_denied_observed"),
    ("html_expired", "replay_denied_observed"),
    ("csrf", "replay_inconclusive"),
    ("html_mixed", "replay_inconclusive"),
])
def test_replay_continuation_distinguishes_expiry_from_csrf(
    monkeypatch, tmp_path, replay, expected,
):
    setup = _setup_continuation(monkeypatch, tmp_path, replay=replay)
    outcome = _run_continuation(setup)
    assert outcome["status"] == expected
    assert outcome["first_owned_canary_verified"] is True
    assert outcome["replay_owned_canary_verified"] is False
    assert outcome["replay_denial_observed"] is (
        replay in {"expired", "html_expired"}
    )
    assert [request.method for request in setup.target.requests] == ["GET", "POST"]


def test_replay_continuation_requires_private_first_response_before_traffic(
    monkeypatch, tmp_path,
):
    setup = _setup_continuation(monkeypatch, tmp_path, replay="owned")
    setup.request.private_first_response_ref = "h1_doppler_share_diagnostic:" + "f" * 64
    with pytest.raises(HTTPException) as denied:
        _run_continuation(setup)
    assert denied.value.status_code == 409
    assert setup.target.requests == []
    assert setup.setup.receipts.load(
        effect._replay_fingerprint(setup.setup.capture.capture_ref)
    ) is None


def test_replay_continuation_rejects_swapped_source_page_before_traffic(
    monkeypatch, tmp_path,
):
    setup = _setup_continuation(monkeypatch, tmp_path, replay="owned")
    path = tmp_path / "receipts" / f"{setup.first.receipt_id}.json"
    record = json.loads(path.read_text())
    record["terminal_evidence"]["source_page_ref"] = (
        "h1_doppler_share_diagnostic:" + "f" * 64
    )
    path.write_text(json.dumps(record, sort_keys=True))
    with pytest.raises(HTTPException) as denied:
        _run_continuation(setup)
    assert denied.value.status_code == 409
    assert setup.target.requests == []
    assert setup.setup.receipts.load(
        effect._replay_fingerprint(setup.setup.capture.capture_ref)
    ) is None


def test_replay_continuation_h1_scope_change_refuses_before_traffic(monkeypatch, tmp_path):
    setup = _setup_continuation(monkeypatch, tmp_path, replay="owned")
    setup.setup.snapshot.denied = True
    with pytest.raises(HTTPException) as denied:
        _run_continuation(setup)
    assert denied.value.status_code == 409
    assert setup.target.requests == []


def test_two_session_profile_is_mounted_sensitive_and_nonauthoritative(monkeypatch):
    paths = app.openapi()["paths"]
    assert "/v1/foundry/h1-doppler-share-effect/two-session-profile" in paths
    assert "/v1/foundry/h1-doppler-share-effect/two-session-run" in paths
    profile = asyncio.run(effect.doppler_share_two_session_profile(True))
    assert profile["reviewed_effect_ref"] == effect._TWO_SESSION_REF
    assert profile["source_trial_ref"] == trial._PROFILE_REF_V3
    assert profile["request_order"] == ["GET A", "GET B", "POST A", "POST B"]
    assert profile["maximum_application_requests"] == 4
    assert profile["finding_authority"] is False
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
            return [
                await client.get(
                    "/v1/foundry/h1-doppler-share-effect/two-session-profile"
                ),
                await client.post(
                    "/v1/foundry/h1-doppler-share-effect/two-session-run"
                ),
            ]

    assert [response.status_code for response in asyncio.run(requests())] == [401, 401]


def test_two_session_effect_dispatches_through_authenticated_api(monkeypatch, tmp_path):
    setup = _setup_two_session(monkeypatch, tmp_path, replay="html_expired")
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
                "/v1/foundry/h1-doppler-share-effect/two-session-run",
                headers={"Authorization": "Bearer unit-test-token"},
                json=setup.request.model_dump(),
            )

    response = asyncio.run(request())
    assert response.status_code == 200
    assert response.json()["status"] == "replay_denied_observed"
    assert [item.method for item in setup.target.requests] == [
        "GET", "GET", "POST", "POST",
    ]


@pytest.mark.parametrize("replay,expected", [
    ("owned", "replay_effect_observed"),
    ("html_expired", "replay_denied_observed"),
    ("csrf", "replay_inconclusive"),
    ("contradictory_denial", "replay_inconclusive"),
])
def test_two_session_effect_uses_prepositioned_tokens_and_is_one_use(
    monkeypatch, tmp_path, replay, expected,
):
    setup = _setup_two_session(monkeypatch, tmp_path, replay=replay)
    outcome = _run_two_session(setup)
    assert outcome["status"] == expected
    assert outcome["application_request_count"] == 4
    assert outcome["first_owned_canary_verified"] is True
    assert outcome["replay_owned_canary_verified"] is (replay == "owned")
    assert outcome["replay_denial_observed"] is (replay == "html_expired")
    assert outcome["cleanup_verified"] is False
    assert outcome["finding_authority"] is False
    assert outcome["promotion_authority"] is False
    assert [request.method for request in setup.target.requests] == [
        "GET", "GET", "POST", "POST",
    ]
    assert [str(request.url) for request in setup.target.requests] == [_LINK] * 4
    assert [body["_csrf"] for body in setup.target.post_bodies] == [
        _PAGE_CSRF, _PAGE_B_CSRF,
    ]
    spent = setup.receipts.load(effect._two_session_fingerprint(setup.capture.capture_ref))
    assert spent.state == "completed"
    public = json.dumps(outcome) + "".join(
        path.read_text() for path in (tmp_path / "receipts").glob("*.json")
    )
    for secret in (
        _LINK, _PAYLOAD.canary, _PAYLOAD.passphrase, _PAYLOAD.encrypted_secret,
        _PAGE_CSRF, _PAGE_B_CSRF, _COOKIE, _COOKIE_B,
    ):
        assert secret not in public

    with pytest.raises(HTTPException) as denied:
        _run_two_session(setup)
    assert denied.value.status_code == 409
    assert [request.method for request in setup.target.requests] == [
        "GET", "GET", "POST", "POST",
    ]


def test_two_session_first_canary_failure_aborts_before_replay(monkeypatch, tmp_path):
    setup = _setup_two_session(monkeypatch, tmp_path, replay="bad_first")
    with pytest.raises(HTTPException) as denied:
        _run_two_session(setup)
    assert denied.value.status_code == 409
    assert denied.value.detail == "doppler_two_session_first_canary_unconfirmed"
    assert [request.method for request in setup.target.requests] == [
        "GET", "GET", "POST",
    ]
    spent = setup.receipts.load(effect._two_session_fingerprint(setup.capture.capture_ref))
    assert spent.state == "aborted"
    terminal = spent.terminal_evidence
    assert terminal["get_a_dispatched"] is True
    assert terminal["get_b_dispatched"] is True
    assert terminal["first_post_dispatched"] is True
    assert terminal["replay_post_dispatched"] is False
    assert terminal["private_first_response_ref"] is not None
    assert terminal["private_replay_response_ref"] is None


def test_two_session_nonexhausted_first_read_aborts_before_replay(monkeypatch, tmp_path):
    setup = _setup_two_session(monkeypatch, tmp_path, replay="unexpired_first")
    with pytest.raises(HTTPException) as denied:
        _run_two_session(setup)
    assert denied.value.status_code == 409
    assert denied.value.detail == "doppler_two_session_first_exhaustion_unconfirmed"
    assert [request.method for request in setup.target.requests] == [
        "GET", "GET", "POST",
    ]
    spent = setup.receipts.load(effect._two_session_fingerprint(setup.capture.capture_ref))
    assert spent.state == "aborted"
    terminal = spent.terminal_evidence
    assert terminal["first_post_dispatched"] is True
    assert terminal["private_first_response_ref"] is not None
    assert terminal["replay_post_dispatched"] is False
    assert terminal["private_replay_response_ref"] is None


def test_two_session_malformed_b_page_aborts_before_first_post(monkeypatch, tmp_path):
    setup = _setup_two_session(monkeypatch, tmp_path, replay="malformed_b")
    with pytest.raises(HTTPException) as denied:
        _run_two_session(setup)
    assert denied.value.status_code == 409
    assert [request.method for request in setup.target.requests] == ["GET", "GET"]
    spent = setup.receipts.load(effect._two_session_fingerprint(setup.capture.capture_ref))
    assert spent.state == "aborted"
    assert spent.terminal_evidence["get_b_dispatched"] is True
    assert spent.terminal_evidence["first_post_dispatched"] is False
    assert spent.terminal_evidence["private_page_b_ref"] is not None


def test_two_session_requires_distinct_prepared_sessions_before_post(monkeypatch, tmp_path):
    setup = _setup_two_session(monkeypatch, tmp_path, replay="same_session")
    with pytest.raises(HTTPException) as denied:
        _run_two_session(setup)
    assert denied.value.status_code == 409
    assert denied.value.detail == "doppler_two_session_sessions_unconfirmed"
    assert [request.method for request in setup.target.requests] == ["GET", "GET"]
    spent = setup.receipts.load(effect._two_session_fingerprint(setup.capture.capture_ref))
    assert spent.state == "aborted"
    assert spent.terminal_evidence["first_post_dispatched"] is False


def test_two_session_requires_distinct_wire_cookies_before_post(monkeypatch, tmp_path):
    setup = _setup_two_session(monkeypatch, tmp_path, replay="unrelated_cookie")
    with pytest.raises(HTTPException) as denied:
        _run_two_session(setup)
    assert denied.value.status_code == 409
    assert denied.value.detail == "doppler_two_session_sessions_unconfirmed"
    assert [item.method for item in setup.target.requests] == ["GET", "GET"]
    spent = setup.receipts.load(effect._two_session_fingerprint(setup.capture.capture_ref))
    assert spent.state == "aborted"
    assert spent.terminal_evidence["first_post_dispatched"] is False


def test_two_session_changed_scope_refuses_before_target_or_receipt(monkeypatch, tmp_path):
    setup = _setup_two_session(monkeypatch, tmp_path, replay="owned")
    setup.snapshot.denied = True
    with pytest.raises(HTTPException) as denied:
        _run_two_session(setup)
    assert denied.value.status_code == 409
    assert setup.target.requests == []
    assert setup.receipts.load(
        effect._two_session_fingerprint(setup.capture.capture_ref)
    ) is None


def test_two_session_requires_four_private_response_slots_before_target(
    monkeypatch, tmp_path,
):
    setup = _setup_two_session(monkeypatch, tmp_path, replay="owned")
    diagnostics = DopplerPrivateResponseStore(tmp_path / "diagnostics")
    for index in range(12):
        diagnostics.save_response(
            receipt_id=setup.capture.receipt_id,
            envelope_id=setup.capture.envelope_id,
            reviewed_form_ref=discovery._FORM_REF,
            h1_review_ref=_REVIEW,
            status=200,
            headers={"content-type": "text/plain"},
            body=f"owned diagnostic {index}".encode(),
        )
    assert len(list((tmp_path / "diagnostics").glob("h1_doppler_share_diagnostic:*.json"))) == 13

    with pytest.raises(HTTPException) as denied:
        _run_two_session(setup)
    assert denied.value.status_code == 409
    assert setup.target.requests == []
    assert setup.receipts.load(
        effect._two_session_fingerprint(setup.capture.capture_ref)
    ) is None


def test_two_session_rechecks_h1_before_second_page(monkeypatch, tmp_path):
    setup = _setup_two_session(monkeypatch, tmp_path, replay="owned")
    calls = 0

    def changed_after_first(_client, *, handle, target_url):
        nonlocal calls
        assert handle == "doppler" and target_url == _LINK
        calls += 1
        if calls == 3:
            setup.snapshot.denied = True
        return setup.snapshot

    monkeypatch.setattr(effect, "fetch_h1_active_snapshot", changed_after_first)
    with pytest.raises(HTTPException) as denied:
        _run_two_session(setup)
    assert denied.value.status_code == 409
    assert [request.method for request in setup.target.requests] == ["GET"]
    spent = setup.receipts.load(effect._two_session_fingerprint(setup.capture.capture_ref))
    assert spent.state == "aborted"
    assert spent.terminal_evidence["get_a_dispatched"] is True
    assert spent.terminal_evidence["get_b_dispatched"] is False


def test_two_session_receipt_remains_spent_after_store_reopen(monkeypatch, tmp_path):
    setup = _setup_two_session(monkeypatch, tmp_path, replay="owned")
    _run_two_session(setup)
    reopened = BehavioralReceiptStore(tmp_path / "receipts")
    monkeypatch.setattr(effect, "BehavioralReceiptStore", lambda: reopened)
    with pytest.raises(HTTPException) as denied:
        _run_two_session(setup)
    assert denied.value.status_code == 409
    assert [request.method for request in setup.target.requests] == [
        "GET", "GET", "POST", "POST",
    ]


def test_two_session_swapped_capture_ref_refuses_before_target(monkeypatch, tmp_path):
    setup = _setup_two_session(monkeypatch, tmp_path, replay="owned")
    setup.request.private_capture_ref = "h1_doppler_share_capture:" + "f" * 64
    with pytest.raises(HTTPException) as denied:
        _run_two_session(setup)
    assert denied.value.status_code == 409
    assert setup.target.requests == []
    assert setup.receipts.load(
        effect._two_session_fingerprint(setup.request.private_capture_ref)
    ) is None
