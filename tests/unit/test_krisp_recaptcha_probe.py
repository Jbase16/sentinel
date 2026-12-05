"""The no-submit Krisp challenge probe is one-use and review-bound."""

from __future__ import annotations

import asyncio
import hashlib

import pytest
from fastapi import HTTPException

from core.foundry.authorization import create_envelope, save_envelope
from core.foundry.krisp_stage_recipe import API_ORIGIN, API_SIGNUP_URLS, ORIGIN, SIGNUP_URL
from core.server.routers.foundry import (
    KrispStageRecaptchaProbeRequest,
    _redacted_krisp_recaptcha_probe,
    krisp_stage_recaptcha_probe_endpoint,
)


SITE_KEY = "A" * 40
APP_MARKER = "h1_active_review_sha256:" + "a" * 64
API_MARKER = "h1_active_review_sha256:" + "b" * 64
RESEARCHER = "owned_researcher"


def _setup(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    envelope = create_envelope(
        researcher_identity=RESEARCHER,
        target_handle="krisp",
        authorized_origins=[ORIGIN, API_ORIGIN],
        authorization_basis=(
            f"HackerOne Krisp staging review {APP_MARKER} {API_MARKER} "
            "krisp_stage_recaptcha_key_sha256:"
            + hashlib.sha256(SITE_KEY.encode()).hexdigest()
        ),
        allowed_workflows=["krisp_staging_recaptcha_probe"],
        disclosure_attestation=True,
        max_accounts_per_service=0,
        ttl_days=1,
    )
    monkeypatch.setattr(
        "core.bounty.h1_client.HackerOneClient.credential_username",
        lambda _self: RESEARCHER,
    )
    calls = []

    class Admission:
        def __init__(self, origin):
            self.origin = origin

        def allows(self, url):
            calls.append(("allows", self.origin, url))
            return url in ((SIGNUP_URL,) if self.origin == ORIGIN else API_SIGNUP_URLS)

    class Snapshot:
        def __init__(self, url):
            self.target_origin = ORIGIN if url == SIGNUP_URL else API_ORIGIN
            self.required_basis_marker = (
                APP_MARKER if self.target_origin == ORIGIN
                else "h1_active_review_sha256:" + "c" * 64
                if ("h1_drift",) in calls else API_MARKER
            )

        def admit(self, reviewed):
            calls.append(("admit", self.target_origin))
            if self.required_basis_marker not in reviewed.authorization_basis.split():
                raise ValueError("review marker changed")
            return Admission(self.target_origin)

    def snapshot(_client, *, handle, target_url):
        calls.append(("snapshot", handle, target_url))
        return Snapshot(target_url)

    monkeypatch.setattr(
        "core.bounty.h1_active_admission.fetch_h1_active_snapshot", snapshot,
    )
    return envelope, calls


def _driver(monkeypatch, calls, *, fail_at=None, wire_observed=False, on_restrict=None):
    class Driver:
        async def restrict_to_origins(self, origins, **kwargs):
            calls.append(("restrict", origins, kwargs))
            if fail_at == "restrict":
                raise RuntimeError("native fence failed")
            if on_restrict is not None:
                on_restrict()

        async def start_krisp_signup_wire_diagnostic(self):
            calls.append(("wire_hook",))

        def set_h1_research_username(self, username):
            calls.append(("researcher", username))

        async def navigate(self, url):
            calls.append(("navigate", url))
            if fail_at == "navigate":
                raise RuntimeError("navigation failed")

        async def wait_for(self, selector, timeout):
            calls.append(("wait", selector, timeout))

        async def current_url(self):
            return SIGNUP_URL

        async def _send(self, command, args, timeout):
            calls.append(("probe", command, timeout))
            if fail_at == "probe":
                raise RuntimeError("probe failed")
            return {
                "loader": "loaded", "ready": "ready", "execute": "pending",
                "resources": [{
                    "kind": "iframe",
                    "url": "https://www.google.com/recaptcha/enterprise/anchor",
                }],
            }

        async def krisp_signup_wire_snapshot(self):
            calls.append(("wire_snapshot",))
            return {
                "hook_ready": True,
                "observation_state": (
                    "page_api_observed" if wire_observed else "not_observed"
                ),
                "events": ([{
                    "method": "POST", "url": API_SIGNUP_URLS[0], "source": "fetch",
                    "transport_state": "started", "status": 0,
                }] if wire_observed else []),
            }

        async def close(self):
            calls.append(("close",))

    async def launch(*, headless):
        calls.append(("launch", headless))
        return Driver()

    monkeypatch.setattr("core.foundry.driver_native.GhostNativeDriver.launch", launch)


def test_probe_is_one_use_signed_and_never_submits(monkeypatch, tmp_path):
    envelope, calls = _setup(monkeypatch, tmp_path)
    _driver(monkeypatch, calls)
    req = KrispStageRecaptchaProbeRequest(
        envelope_id=envelope.envelope_id, site_key=SITE_KEY,
    )
    result = asyncio.run(krisp_stage_recaptcha_probe_endpoint(req, _=True))
    assert result["state"] == "completed"
    assert result["account_attempt_reserved"] is False
    assert result["signup_page_api_observation"] == "not_observed"
    assert result["result"] == {
        "loader": "loaded", "ready": "ready", "execute": "timed_out",
        "resources": [{
            "kind": "iframe", "origin": "https://www.google.com",
            "path": "/recaptcha/enterprise/anchor",
        }],
    }
    assert calls.index(("admit", ORIGIN)) < calls.index(("launch", False))
    assert calls.index(("admit", API_ORIGIN)) < calls.index(("launch", False))
    assert ("navigate", SIGNUP_URL) in calls
    assert calls[-1] == ("close",)
    assert not any(call[0] in {"fill", "click"} for call in calls)
    assert SITE_KEY not in str(result)
    with pytest.raises(HTTPException) as refused:
        asyncio.run(krisp_stage_recaptcha_probe_endpoint(req, _=True))
    assert refused.value.detail == "krisp_stage_recaptcha_probe_budget_used"
    assert [call for call in calls if call[0] == "launch"] == [("launch", False)]


@pytest.mark.parametrize("change", [
    "missing_api_marker", "other_origin", "signup_binding", "wrong_workflow",
    "wrong_key", "wrong_identity",
])
def test_probe_refuses_changed_authority_before_native_launch(monkeypatch, tmp_path, change):
    envelope, calls = _setup(monkeypatch, tmp_path)
    _driver(monkeypatch, calls)
    if change == "missing_api_marker":
        envelope.authorization_basis = envelope.authorization_basis.replace(API_MARKER, "")
    elif change == "other_origin":
        envelope.authorized_origins.append("https://other.example.test")
    elif change == "signup_binding":
        envelope.signup_persona_ids_by_origin = {ORIGIN: ["a" * 32]}
    elif change == "wrong_workflow":
        envelope.allowed_workflows = ["krisp_staging_signup"]
    elif change == "wrong_key":
        envelope.authorization_basis = envelope.authorization_basis.replace(
            hashlib.sha256(SITE_KEY.encode()).hexdigest(), "c" * 64,
        )
    else:
        envelope.researcher_identity = "someone_else"
    save_envelope(envelope)
    with pytest.raises(HTTPException) as refused:
        asyncio.run(krisp_stage_recaptcha_probe_endpoint(
            KrispStageRecaptchaProbeRequest(
                envelope_id=envelope.envelope_id, site_key=SITE_KEY,
            ), _=True,
        ))
    assert refused.value.status_code == 409
    assert not any(call[0] == "launch" for call in calls)


@pytest.mark.parametrize("raw", [
    {"loader": "loaded", "ready": "ready", "execute": "resolved",
     "resources": [{"kind": "iframe", "url": "https://www.google.com/accounts"}]},
    {"loader": "loaded", "ready": "ready", "execute": "resolved",
     "resources": [{"kind": "iframe", "url": "https://google.com.evil/recaptcha/x"}]},
    {"loader": "loaded", "ready": "ready", "execute": "resolved",
     "resources": [{"kind": "iframe", "url": "https://www.google.com/recaptcha/x?token=secret"}]},
])
def test_probe_result_refuses_unreviewed_resource(raw):
    with pytest.raises(ValueError):
        _redacted_krisp_recaptcha_probe(raw)


@pytest.mark.parametrize("failure", ["restrict", "navigate", "probe"])
def test_probe_failure_stays_spent_and_closes(monkeypatch, tmp_path, failure):
    envelope, calls = _setup(monkeypatch, tmp_path)
    _driver(monkeypatch, calls, fail_at=failure)
    req = KrispStageRecaptchaProbeRequest(
        envelope_id=envelope.envelope_id, site_key=SITE_KEY,
    )
    with pytest.raises(HTTPException) as refused:
        asyncio.run(krisp_stage_recaptcha_probe_endpoint(req, _=True))
    assert refused.value.detail == "krisp_stage_recaptcha_probe_failed"
    assert calls[-1] == ("close",)
    with pytest.raises(HTTPException) as spent:
        asyncio.run(krisp_stage_recaptcha_probe_endpoint(req, _=True))
    assert spent.value.detail == "krisp_stage_recaptcha_probe_budget_used"


def test_probe_refuses_page_api_signup_observation(monkeypatch, tmp_path):
    envelope, calls = _setup(monkeypatch, tmp_path)
    _driver(monkeypatch, calls, wire_observed=True)
    with pytest.raises(HTTPException) as refused:
        asyncio.run(krisp_stage_recaptcha_probe_endpoint(
            KrispStageRecaptchaProbeRequest(
                envelope_id=envelope.envelope_id, site_key=SITE_KEY,
            ), _=True,
        ))
    assert refused.value.detail == "krisp_stage_recaptcha_probe_failed"
    assert calls[-1] == ("close",)


def test_probe_rechecks_persisted_envelope_before_navigation(monkeypatch, tmp_path):
    envelope, calls = _setup(monkeypatch, tmp_path)

    def drift():
        envelope.authorized_origins.append("https://other.example.test")
        save_envelope(envelope)

    _driver(monkeypatch, calls, on_restrict=drift)
    with pytest.raises(HTTPException) as refused:
        asyncio.run(krisp_stage_recaptcha_probe_endpoint(
            KrispStageRecaptchaProbeRequest(
                envelope_id=envelope.envelope_id, site_key=SITE_KEY,
            ), _=True,
        ))
    assert refused.value.detail == "krisp_stage_recaptcha_probe_failed"
    assert not any(call[0] == "navigate" for call in calls)
    assert calls[-1] == ("close",)


def test_probe_rechecks_h1_api_marker_before_navigation(monkeypatch, tmp_path):
    envelope, calls = _setup(monkeypatch, tmp_path)
    _driver(monkeypatch, calls, on_restrict=lambda: calls.append(("h1_drift",)))
    with pytest.raises(HTTPException) as refused:
        asyncio.run(krisp_stage_recaptcha_probe_endpoint(
            KrispStageRecaptchaProbeRequest(
                envelope_id=envelope.envelope_id, site_key=SITE_KEY,
            ), _=True,
        ))
    assert refused.value.detail == "krisp_stage_recaptcha_probe_failed"
    assert not any(call[0] == "navigate" for call in calls)
    assert calls[-1] == ("close",)
