"""The Doppler owned workspace cleanup shape is owner bound and read only."""

from __future__ import annotations

import json
import hashlib
import os
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from starlette.responses import Response

from core.behavior.receipts import COMPLETED, redacted_receipt_context
from core.foundry.authorization import create_envelope
from core.server.routers import h1_doppler_workspace_cleanup as cleanup


ORIGIN = "https://dashboard.doppler.com"
OWNER_JOB = "a" * 32
PEER_JOB = "b" * 32
OWNER = "c" * 32
PEER = "d" * 32
OWNER_URL = ORIGIN + "/workplace/1234567890abcdef1234/getting-started"
PEER_URL = ORIGIN + "/workplace/abcdef12345678901234/getting-started"
CAPTURE_ID = "e" * 32
RECEIPT_ID = "behavioral-" + "f" * 64
MARKER = "h1_active_review_sha256:" + "1" * 64
REVIEW = "h1_doppler_workspace_cleanup_review:" + "2" * 64
REAUTH_FULL = (
    ORIGIN + "/login/reauth?hasGitHubAuth=true&hasGoogleAuth=false"
    "&isGitHubAuthRequired=false&isGoogleAuthRequired=false&usingSAML=false"
)


@pytest.fixture(autouse=True)
def _private_data_root(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("SENTINELFORGE_PERSONA_VAULT", raising=False)
    monkeypatch.delenv("SENTINELFORGE_AUTHZ_STORE", raising=False)
    (tmp_path / "personas").mkdir(mode=0o700)
    (tmp_path / "authorizations").mkdir(mode=0o700)
    return tmp_path


def _write_private(path, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(value, stream)


def _verified(job_id, persona_id, url):
    return {
        "job_id": job_id,
        "persona_id": persona_id,
        "native_session_id": "session-" + persona_id,
        "attempt_id": "3" * 32,
        "verified_account_record_id": "4" * 32,
        "verification_identity_url": url,
        "target_origin": ORIGIN,
        "target_handle": "doppler",
        "review_marker": MARKER,
    }


def _legacy_obligation(owner):
    return {
        "cleanup_requirement": "delete after pilot",
        "creation_observation": "native owned UI",
        "origin": ORIGIN,
        "owner_persona_id": owner["persona_id"],
        "plan": "Developer Plan Free",
        "program": "doppler",
        "state": "open",
        "workspace_name": "Owned Legacy",
        "workspace_path": "/workplace/1234567890abcdef1234",
    }


def _current_obligation(peer, setup):
    return {
        "version": 1,
        "job_id": peer["job_id"],
        "persona_id": peer["persona_id"],
        "attempt_id": peer["attempt_id"],
        "native_session_id": peer["native_session_id"],
        "review_marker": peer["review_marker"],
        "workspace_name": "Owned Current",
        "workspace_url": peer["verification_identity_url"],
        "cleanup_state": "open_created",
        "envelope_id": setup.envelope_id,
        "envelope_signature": setup.attestation_signature,
    }


def _setup_obligations(root):
    owner = _verified(OWNER_JOB, OWNER, OWNER_URL)
    peer = _verified(PEER_JOB, PEER, PEER_URL)
    setup = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=MARKER,
        allowed_workflows=["test_setup"], disclosure_attestation=True,
        max_accounts_per_service=0,
    )
    _write_private(root / "bob-owned-workspace-cleanup.json", _legacy_obligation(owner))
    _write_private(
        root / "h1_doppler_workspaces" / f"job-{PEER_JOB}.json",
        _current_obligation(peer, setup),
    )
    return owner, peer


def test_legacy_and_current_obligations_bind_verified_owner_and_own_url(_private_data_root):
    owner, peer = _setup_obligations(_private_data_root)
    assert cleanup._owned_obligation(OWNER_JOB, owner) == ("Owned Legacy", OWNER_URL)
    assert cleanup._owned_obligation(PEER_JOB, peer) == ("Owned Current", PEER_URL)
    changed = {**owner, "verification_identity_url": PEER_URL}
    with pytest.raises(ValueError, match="obligation unavailable"):
        cleanup._owned_obligation(OWNER_JOB, changed)
    changed = {**peer, "native_session_id": "other-session"}
    with pytest.raises(ValueError, match="obligation changed"):
        cleanup._owned_obligation(PEER_JOB, changed)


def test_completed_capture_requires_signed_pair_and_no_finding(monkeypatch, _private_data_root):
    owner, peer = _setup_obligations(_private_data_root)
    envelope = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=MARKER,
        allowed_workflows=["behavioral_object_authorization"],
        disclosure_attestation=True, max_accounts_per_service=0,
        h1_capture_urls_by_origin_and_persona={
            ORIGIN: {OWNER: OWNER_URL, PEER: PEER_URL},
        },
    )
    context = redacted_receipt_context(
        target_origin=ORIGIN, envelope_id=envelope.envelope_id,
        source_persona_id=OWNER, peer_persona_id=PEER,
    )
    outcome = {
        "status": "captured_no_proposal", "finding": None,
        "finding_authority": False, "finding_confirmed": False,
        "proposal_count": 0, "proposal_refs": [],
        "native_artifact_lineage": {"status": "analyzed", "candidate_count": 0},
        "capture_pair": {
            "source": {"records": 2, "limit_reached": False},
            "peer": {"records": 2, "limit_reached": False},
        },
    }
    receipt = SimpleNamespace(
        receipt_id=RECEIPT_ID, state=COMPLETED,
        context=context, outcome=outcome,
    )
    monkeypatch.setattr(
        cleanup, "BehavioralReceiptStore",
        lambda: SimpleNamespace(load=lambda _id: receipt),
    )
    assert cleanup._completed_capture(
        envelope.envelope_id, RECEIPT_ID, owner, peer,
    ) == envelope
    receipt.outcome = {**outcome, "finding_confirmed": True}
    with pytest.raises(ValueError, match="receipt changed"):
        cleanup._completed_capture(envelope.envelope_id, RECEIPT_ID, owner, peer)
    receipt.outcome = outcome
    changed = {**peer, "verification_identity_url": OWNER_URL}
    with pytest.raises(ValueError, match="authority changed"):
        cleanup._completed_capture(envelope.envelope_id, RECEIPT_ID, owner, changed)


def _review():
    current = SimpleNamespace(
        required_basis_marker=MARKER,
        admit=lambda _envelope: SimpleNamespace(
            allows=lambda url: url == ORIGIN + "/workplace/1234567890abcdef1234/settings"
        ),
    )
    return cleanup._Review(
        OWNER_JOB, OWNER, "session-" + OWNER, "Owned Legacy", OWNER_URL,
        ORIGIN + "/workplace/1234567890abcdef1234/settings",
        REVIEW, RECEIPT_ID, current, "owned_researcher",
    )


async def _async(value):
    return value


@pytest.mark.asyncio
async def test_recovered_setup_window_is_allowed_only_at_cleanup_entry(monkeypatch):
    recovered = replace(
        _review(), native_session_id="recovered-native",
        active_session_ref="h1_doppler_owned_session:" + "a" * 64,
    )
    binding = SimpleNamespace(
        session_id=recovered.native_session_id,
        current_url=cleanup._RECOVERED_MFA_SETUP_URL,
    )
    monkeypatch.setattr(cleanup, "persona_session_binding", lambda _id: _async(binding))
    await cleanup._exact_window(
        recovered, allow_settings=True, allow_recovered_setup=True,
    )
    with pytest.raises(ValueError, match="owner window changed"):
        await cleanup._exact_window(recovered, allow_settings=True)
    with pytest.raises(ValueError, match="owner window changed"):
        await cleanup._exact_window(
            replace(recovered, active_session_ref=None),
            allow_settings=True, allow_recovered_setup=True,
        )
    for changed_url in (
        ORIGIN + "/login/mfa/otp",
        ORIGIN + "/login/mfa/setup?code=private",
        ORIGIN + "/login/mfa/setup#private",
        "https://other.example/login/mfa/setup",
    ):
        binding.current_url = changed_url
        with pytest.raises(ValueError, match="owner window changed"):
            await cleanup._exact_window(
                recovered, allow_settings=True, allow_recovered_setup=True,
            )
    binding.current_url = cleanup._RECOVERED_MFA_SETUP_URL
    binding.session_id = "other-native"
    with pytest.raises(ValueError, match="owner window changed"):
        await cleanup._exact_window(
            recovered, allow_settings=True, allow_recovered_setup=True,
        )


@pytest.mark.parametrize("url,expected,variant", [
    (cleanup._RECOVERED_MFA_SETUP_URL, "mfa_setup", "mfa_setup"),
    (OWNER_URL, "owned_workspace", "owned_workspace"),
    (ORIGIN + "/workplace/1234567890abcdef1234/settings", "owned_settings", "owned_settings"),
    (ORIGIN + "/login?private=secret", "login", "login"),
    (ORIGIN + "/login/mfa/setup?private=secret", "other_same_origin", "mfa_setup"),
    (ORIGIN + "/login/mfa/setup#private", "other_same_origin", "mfa_setup"),
    (ORIGIN + "/login/mfa/email", "other_same_origin", "mfa_email"),
    (ORIGIN + "/login/mfa/otp", "other_same_origin", "mfa_otp"),
    ("https://other.example/private", "cross_origin", "other"),
])
def test_recovered_window_location_is_allowlisted_without_raw_url(url, expected, variant):
    assert cleanup._recovered_window_location(_review(), url) == expected
    assert cleanup._recovered_path_variant(_review(), url) == variant


@pytest.mark.parametrize("failure", [
    "none", "setup_query", "setup_fragment", "missing_recovery",
    "wrong_native", "driver_drift", "review_denied",
])
@pytest.mark.asyncio
async def test_recovered_window_state_reads_only_exact_bound_native_url(
    monkeypatch, failure,
):
    reviewed = replace(
        _review(), native_session_id="recovered-native",
        active_session_ref="h1_doppler_owned_session:" + "a" * 64,
    )
    current_url = cleanup._RECOVERED_MFA_SETUP_URL
    if failure == "setup_query":
        current_url += "?code=private-secret"
    if failure == "setup_fragment":
        current_url += "#private-secret"
    if failure == "driver_drift":
        driver_url = ORIGIN + "/login"
    else:
        driver_url = current_url
    calls = []
    async def current(_job, _req):
        calls.append("review")
        if failure == "review_denied":
            raise ValueError("recovered proof invalid")
        return reviewed
    async def binding(_persona):
        calls.append("binding")
        return SimpleNamespace(
            session_id="wrong-native" if failure == "wrong_native" else reviewed.native_session_id,
            current_url=current_url,
        )
    class Driver:
        async def current_url(self):
            calls.append("url")
            return driver_url
        async def navigate(self, _url):
            pytest.fail("window state must not navigate")
        async def screenshot(self):
            pytest.fail("window state must not screenshot")
        async def extract(self, *_args):
            pytest.fail("window state must not read fields")
    monkeypatch.setattr(cleanup, "_current_review", current)
    monkeypatch.setattr(cleanup, "persona_session_binding", binding)
    monkeypatch.setattr(cleanup.GhostNativeDriver, "from_pending_window",
                        lambda *_args: _async(Driver()))
    req = cleanup.WorkspaceCleanupReviewRequest(
        peer_job_id=PEER_JOB, capture_envelope_id=CAPTURE_ID,
        capture_receipt_id=RECEIPT_ID,
        active_session_ref=(None if failure == "missing_recovery"
                            else reviewed.active_session_ref),
    )
    response = Response()
    if failure in {"none", "setup_query", "setup_fragment"}:
        result = await cleanup.doppler_workspace_cleanup_recovered_window_state_endpoint(
            OWNER_JOB, req, response, True,
        )
        assert result == {
            "location": "mfa_setup" if failure == "none" else "other_same_origin",
            "path_variant": "mfa_setup",
            "query_present": failure == "setup_query",
            "fragment_present": failure == "setup_fragment",
            "url_sha256": hashlib.sha256(current_url.encode()).hexdigest(),
            "identity_proof_bound": True,
        }
        assert response.headers["Cache-Control"] == "no-store"
        assert current_url not in json.dumps(result)
        assert "private-secret" not in json.dumps(result)
        assert calls == ["review", "binding", "url", "binding", "url"]
    else:
        with pytest.raises(HTTPException) as stopped:
            await cleanup.doppler_workspace_cleanup_recovered_window_state_endpoint(
                OWNER_JOB, req, response, True,
            )
        assert stopped.value.status_code == 409
        assert response.headers["Cache-Control"] == "no-store"
        if failure == "missing_recovery":
            assert calls == []


def test_shape_envelope_requires_exact_signed_zero_account_authority():
    reviewed = _review()
    basis = f"{MARKER} {REVIEW} {RECEIPT_ID} {cleanup._FLOW_REF}"
    valid = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=basis,
        allowed_workflows=[cleanup._SHAPE_WORKFLOW_PREFIX + REVIEW],
        disclosure_attestation=True, max_accounts_per_service=0,
    )
    assert cleanup._shape_envelope(valid.envelope_id, reviewed) == valid
    extra_account = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=basis,
        allowed_workflows=[cleanup._SHAPE_WORKFLOW_PREFIX + REVIEW],
        disclosure_attestation=True, max_accounts_per_service=1,
    )
    with pytest.raises(ValueError, match="envelope invalid"):
        cleanup._shape_envelope(extra_account.envelope_id, reviewed)


def test_private_shape_store_recovers_matching_orphan_and_rejects_partial_png():
    reviewed = _review()
    controls = ({"visible": True, "tag": "button", "locator": []},)
    png = cleanup._PNG_SIGNATURE + b"private-png"
    shape_ref, path = cleanup._private_shape_store(reviewed, controls, png)
    metadata = path.with_suffix(".json")
    assert metadata.exists()
    metadata.unlink()
    assert cleanup._private_shape_store(reviewed, controls, png) == (shape_ref, path)
    assert metadata.exists()
    path.write_bytes(png[:9])
    with pytest.raises(ValueError, match="artifact changed"):
        cleanup._private_shape_store(reviewed, controls, png)


@pytest.mark.asyncio
async def test_review_binds_both_verified_owners_and_current_h1_marker(
    monkeypatch, _private_data_root,
):
    owner, peer = _setup_obligations(_private_data_root)
    job = SimpleNamespace(
        state=cleanup.SignupJobState.VERIFIED,
        h1_recovery=False, pending_window_id=None,
        persona_id=OWNER, native_session_id=owner["native_session_id"],
        verified_account_record_id=owner["verified_account_record_id"],
        h1_target_origin=ORIGIN, h1_target_handle="doppler",
    )
    captured = SimpleNamespace(
        researcher_identity="owned_researcher",
        attestation_signature="signature",
        authorization_basis=MARKER,
    )
    settings = ORIGIN + "/workplace/1234567890abcdef1234/settings"
    current = SimpleNamespace(
        target_url=settings, target_origin=ORIGIN,
        required_basis_marker=MARKER,
        program=SimpleNamespace(policy={}),
    )
    monkeypatch.setattr(
        cleanup, "load_verified_h1_receipt",
        lambda job_id: owner if job_id == OWNER_JOB else peer,
    )
    monkeypatch.setattr(cleanup, "get_orchestrator", lambda: SimpleNamespace(get_job=lambda _id: job))
    monkeypatch.setattr(cleanup, "_completed_capture", lambda *_args: captured)
    monkeypatch.setattr(cleanup, "HackerOneClient", lambda: SimpleNamespace(
        credential_username=lambda: "owned_researcher",
    ))
    monkeypatch.setattr(cleanup, "fetch_h1_active_snapshot", lambda *_args, **_kwargs: current)
    monkeypatch.setattr(cleanup, "required_per_request_header", lambda *_args, **_kwargs: None)
    request = cleanup.WorkspaceCleanupReviewRequest(
        peer_job_id=PEER_JOB, capture_envelope_id=CAPTURE_ID,
        capture_receipt_id=RECEIPT_ID,
    )
    reviewed = await cleanup._current_review(OWNER_JOB, request)
    assert reviewed.workspace_url == OWNER_URL
    assert reviewed.settings_url == settings
    assert reviewed.capture_receipt_id == RECEIPT_ID
    changed = await cleanup._current_review(OWNER_JOB, request.model_copy(update={
        "capture_receipt_id": "behavioral-" + "0" * 64,
    }))
    assert changed.review_ref != reviewed.review_ref
    current.required_basis_marker = "h1_active_review_sha256:" + "0" * 64
    with pytest.raises(ValueError, match="current H1 review changed"):
        await cleanup._current_review(OWNER_JOB, request)


@pytest.mark.asyncio
async def test_shape_reads_exact_retained_window_and_saves_private_screenshot(
    monkeypatch, _private_data_root,
):
    reviewed = _review()
    request = cleanup.WorkspaceCleanupShapeRequest(
        peer_job_id=PEER_JOB, capture_envelope_id=CAPTURE_ID,
        capture_receipt_id=RECEIPT_ID, envelope_id="5" * 32,
        review_ref=REVIEW,
    )
    async def current(_job, _req):
        return reviewed
    calls = []
    async def exact(_reviewed, *, allow_settings=False, allow_recovered_setup=False):
        calls.append(("bound", allow_settings, allow_recovered_setup))
    class Driver:
        async def current_url(self):
            return reviewed.workspace_url if calls.count("navigate") == 0 else reviewed.settings_url
        async def navigate(self, url):
            assert url == reviewed.settings_url
            calls.append("navigate")
        async def screenshot(self):
            calls.append("screenshot")
            return cleanup._PNG_SIGNATURE + b"private-png"
        def set_h1_research_username(self, username):
            assert username == "owned_researcher"
    async def from_pending_window(session, persona):
        assert (session, persona) == (reviewed.native_session_id, OWNER)
        return Driver()
    async def controls(_persona):
        assert _persona == OWNER
        return ({"visible": True, "tag": "button", "locator": []},)
    monkeypatch.setattr(cleanup, "_current_review", current)
    monkeypatch.setattr(cleanup, "_shape_envelope", lambda *_: object())
    monkeypatch.setattr(cleanup, "_exact_window", exact)
    monkeypatch.setattr(cleanup.GhostNativeDriver, "from_pending_window", from_pending_window)
    monkeypatch.setattr(cleanup, "_persona_interaction_controls", controls)
    response = await cleanup.shape_doppler_workspace_cleanup_endpoint(OWNER_JOB, request, True)
    path = response["private_screenshot_path"]
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert response["account_deletion_authorized"] is False
    assert response["target_mutation_sent"] is False
    assert calls == [
        ("bound", True, True), "navigate", ("bound", True, False),
        "screenshot", ("bound", True, False),
    ]


@pytest.mark.asyncio
async def test_shape_stops_before_navigation_if_owner_session_changed(monkeypatch, caplog):
    reviewed = _review()
    request = cleanup.WorkspaceCleanupShapeRequest(
        peer_job_id=PEER_JOB, capture_envelope_id=CAPTURE_ID,
        capture_receipt_id=RECEIPT_ID, envelope_id="5" * 32,
        review_ref=REVIEW,
    )
    async def current(_job, _req):
        return reviewed
    async def exact(_reviewed, *, allow_settings=False, allow_recovered_setup=False):
        raise ValueError("session changed")
    async def forbidden(*_args):
        raise AssertionError("native driver must not start")
    monkeypatch.setattr(cleanup, "_current_review", current)
    monkeypatch.setattr(cleanup, "_shape_envelope", lambda *_: object())
    monkeypatch.setattr(cleanup, "_exact_window", exact)
    monkeypatch.setattr(cleanup.GhostNativeDriver, "from_pending_window", forbidden)
    with pytest.raises(HTTPException) as exc:
        await cleanup.shape_doppler_workspace_cleanup_endpoint(OWNER_JOB, request, True)
    assert exc.value.status_code == 409
    assert "stage=owner_window_before error_type=ValueError" in caplog.text
    assert "session changed" not in caplog.text


@pytest.mark.asyncio
async def test_recovered_setup_review_and_shape_navigate_once_to_owned_settings(
    monkeypatch, _private_data_root,
):
    reviewed = replace(
        _review(), native_session_id="recovered-native",
        active_session_ref="h1_doppler_owned_session:" + "a" * 64,
    )
    state = {"url": cleanup._RECOVERED_MFA_SETUP_URL}
    calls = []
    async def current(_job, _req):
        return reviewed
    async def binding(_persona):
        assert _persona == OWNER
        return SimpleNamespace(
            session_id=reviewed.native_session_id,
            current_url=state["url"],
        )
    class Driver:
        def set_h1_research_username(self, username):
            assert username == reviewed.username
        async def current_url(self):
            return state["url"]
        async def navigate(self, url):
            assert url == reviewed.settings_url
            assert calls == ["shape_envelope"]
            calls.append("navigate")
            state["url"] = url
        async def screenshot(self):
            calls.append("screenshot")
            return cleanup._PNG_SIGNATURE + b"settings"
    monkeypatch.setattr(cleanup, "_current_review", current)
    monkeypatch.setattr(cleanup, "persona_session_binding", binding)
    monkeypatch.setattr(cleanup, "_shape_envelope", lambda *_args: (
        calls.append("shape_envelope") or object()
    ))
    monkeypatch.setattr(cleanup.GhostNativeDriver, "from_pending_window",
                        lambda *_args: _async(Driver()))
    monkeypatch.setattr(cleanup, "_persona_interaction_controls", lambda _id: _async((
        {"visible": True, "tag": "button", "locator": []},
    )))
    review_req = cleanup.WorkspaceCleanupReviewRequest(
        peer_job_id=PEER_JOB, capture_envelope_id=CAPTURE_ID,
        capture_receipt_id=RECEIPT_ID,
        active_session_ref=reviewed.active_session_ref,
    )
    review = await cleanup.review_doppler_workspace_cleanup_endpoint(
        OWNER_JOB, review_req, True,
    )
    assert review["review_ref"] == reviewed.review_ref
    assert calls == []
    shape_req = cleanup.WorkspaceCleanupShapeRequest(
        **review_req.model_dump(), envelope_id="5" * 32,
        review_ref=reviewed.review_ref,
    )
    result = await cleanup.shape_doppler_workspace_cleanup_endpoint(
        OWNER_JOB, shape_req, True,
    )
    assert result["target_mutation_sent"] is False
    assert calls == ["shape_envelope", "navigate", "screenshot"]
    assert state["url"] == reviewed.settings_url


@pytest.mark.asyncio
async def test_owner_window_mismatch_logs_only_fixed_location_class(monkeypatch, caplog):
    reviewed = _review()
    current_url = ORIGIN + "/login?email=private@example.test"
    async def binding(_persona):
        return SimpleNamespace(
            session_id=reviewed.native_session_id, current_url=current_url,
        )
    monkeypatch.setattr(cleanup, "persona_session_binding", binding)
    with pytest.raises(ValueError, match="owner window changed"):
        await cleanup._exact_window(reviewed, allow_settings=True)
    assert "location=login section=- session=match" in caplog.text
    assert "private@example.test" not in caplog.text
    assert "/login" not in caplog.text


def test_owner_window_classifies_only_validated_settings_child_slug():
    reviewed = _review()
    assert cleanup._window_location(
        reviewed, reviewed.settings_url + "/danger-zone",
    ) == ("own_settings_child", "danger-zone")
    assert cleanup._window_location(
        reviewed, reviewed.settings_url + "/123-secret",
    ) == ("workplace_other", "-")
    assert cleanup._window_location(
        reviewed, ORIGIN + "/login?email=private@example.test",
    ) == ("login", "-")


@pytest.mark.asyncio
async def test_window_path_diagnostic_strips_query_and_requires_verified_session(monkeypatch):
    verified = _verified(OWNER_JOB, OWNER, OWNER_URL)
    job = SimpleNamespace(
        state=cleanup.SignupJobState.VERIFIED,
        h1_recovery=False, pending_window_id=None,
        persona_id=OWNER, native_session_id=verified["native_session_id"],
        verified_account_record_id=verified["verified_account_record_id"],
    )
    binding_value = SimpleNamespace(
        session_id=verified["native_session_id"],
        current_url=ORIGIN + "/workplace/1234567890abcdef1234/settings/general?private=secret#hidden",
    )
    async def binding(_persona):
        return binding_value
    monkeypatch.setattr(cleanup, "load_verified_h1_receipt", lambda _id: verified)
    monkeypatch.setattr(cleanup, "get_orchestrator", lambda: SimpleNamespace(get_job=lambda _id: job))
    monkeypatch.setattr(cleanup, "persona_session_binding", binding)
    response = Response()
    result = await cleanup.doppler_workspace_cleanup_window_path_endpoint(
        OWNER_JOB, response, True,
    )
    assert result["path"] == "/workplace/1234567890abcdef1234/settings/general"
    assert result["query_keys"] == ["private"]
    assert result["fragment_present"] is True
    assert result["exact_reauth_url_match"] is False
    assert "secret" not in str(result)
    assert result["target_traffic_sent"] is False
    assert response.headers["Cache-Control"] == "no-store"
    binding_value.session_id = "changed-session"
    with pytest.raises(HTTPException) as exc:
        await cleanup.doppler_workspace_cleanup_window_path_endpoint(
            OWNER_JOB, Response(), True,
        )
    assert exc.value.status_code == 409
    binding_value.session_id = verified["native_session_id"]
    binding_value.current_url = "https://unrelated.example/login"
    with pytest.raises(HTTPException) as exc:
        await cleanup.doppler_workspace_cleanup_window_path_endpoint(
            OWNER_JOB, Response(), True,
        )
    assert exc.value.status_code == 409


def _reauth_review():
    owned = _review()
    current = SimpleNamespace(
        required_basis_marker=MARKER,
        admit=lambda _envelope: SimpleNamespace(
            allows=lambda url: url in {REAUTH_FULL, cleanup._REAUTH_URL},
        ),
    )
    return cleanup._ReauthReview(
        owned, "h1_doppler_reauth_review:" + "6" * 64, current,
        REAUTH_FULL, cleanup.stable_hash("h1_doppler_reauth_url", REAUTH_FULL),
    )


def _reauth_controls(*, filled=False):
    return (
        {
            "tag": "input", "input_type": "password", "visible": True,
            "disabled": False, "form_method": "post", "destination": "same_origin",
            "sensitive_form": True, "submitter": False,
        },
        {
            "tag": "button", "input_type": "", "visible": True,
            "disabled": not filled, "form_method": "post", "destination": "same_origin",
            "sensitive_form": True, "submitter": True,
        },
    )


def _reauth_descriptor():
    return {
        "heading": "Please reauthenticate", "method": "post",
        "action": "/login/reauth", "input_name": "password",
        "input_type": "password", "button_text": "Reauthenticate",
        "button_type": "submit",
    }


def test_reauth_form_shape_and_saved_screenshot_binding():
    reviewed = _reauth_review()
    controls = _reauth_controls()
    cleanup._password_form_controls(controls, filled=False)
    shape_ref, path = cleanup._private_reauth_shape_store(
        reviewed, controls, cleanup._PNG_SIGNATURE + b"reauth-shape",
    )
    assert cleanup._saved_reauth_shape(reviewed, shape_ref) == controls
    path.write_bytes(cleanup._PNG_SIGNATURE + b"tampered")
    with pytest.raises(ValueError, match="screenshot changed"):
        cleanup._saved_reauth_shape(reviewed, shape_ref)
    with pytest.raises(ValueError, match="password form changed"):
        cleanup._password_form_controls(_reauth_controls(filled=True), filled=False)


def test_reauth_form_descriptor_and_action_contract():
    reviewed = _reauth_review()
    descriptor = _reauth_descriptor()
    assert cleanup._reauth_form_eligible(descriptor)
    assert cleanup._reauth_form_ref(
        reviewed, "h1_doppler_reauth_shape:" + "7" * 64, descriptor,
    ).startswith("h1_doppler_reauth_form:")
    assert not cleanup._reauth_form_eligible({**descriptor, "action": "/other"})
    assert not cleanup._reauth_form_eligible({**descriptor, "input_name": "other"})


def test_reauth_action_envelope_requires_shape_form_url_and_zero_account():
    reviewed = _reauth_review()
    shape_ref = "h1_doppler_reauth_shape:" + "7" * 64
    form_ref = "h1_doppler_reauth_form:" + "8" * 64
    basis = " ".join((
        MARKER, REVIEW, reviewed.review_ref, reviewed.reauth_url_ref,
        shape_ref, form_ref, RECEIPT_ID, cleanup._REAUTH_ACTION_FLOW_REF,
    ))
    valid = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=basis,
        allowed_workflows=[cleanup._REAUTH_ACTION_WORKFLOW_PREFIX + form_ref],
        disclosure_attestation=True, max_accounts_per_service=0,
    )
    assert cleanup._reauth_action_envelope(valid.envelope_id, reviewed, shape_ref, form_ref) == valid
    wrong = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=basis.replace(shape_ref, ""),
        allowed_workflows=[cleanup._REAUTH_ACTION_WORKFLOW_PREFIX + form_ref],
        disclosure_attestation=True, max_accounts_per_service=0,
    )
    with pytest.raises(ValueError, match="envelope invalid"):
        cleanup._reauth_action_envelope(wrong.envelope_id, reviewed, shape_ref, form_ref)


def test_reauth_vault_password_requires_private_persona_file(monkeypatch, _private_data_root):
    reviewed = _reauth_review()
    path = _private_data_root / "personas" / f"persona-{OWNER}.json"
    _write_private(path, {"persona_id": OWNER, "password": "private-password"})
    monkeypatch.setattr(cleanup, "PersonaVault", lambda: SimpleNamespace(
        get_persona=lambda _id: SimpleNamespace(
            persona_id=OWNER, password="private-password",
        ),
    ))
    assert cleanup._vault_password(reviewed) == "private-password"
    path.chmod(0o644)
    with pytest.raises(ValueError, match="not private"):
        cleanup._vault_password(reviewed)


def test_reauth_claim_is_private_one_shot_and_contains_no_password():
    reviewed = _reauth_review()
    envelope = SimpleNamespace(envelope_id="9" * 32, attestation_signature="signed")
    cleanup._claim_reauth_once(reviewed, "shape-ref", "form-ref", envelope)
    path = cleanup._vault_dir().parent / "h1_doppler_reauth_claims" / f"job-{OWNER_JOB}.json"
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert "password" not in path.read_text().lower()
    with pytest.raises(FileExistsError):
        cleanup._claim_reauth_once(reviewed, "shape-ref", "form-ref", envelope)


def test_saved_settings_shape_binds_private_png_and_owner():
    reviewed = _review()
    controls = ({"visible": True, "tag": "button", "locator": []},)
    shape_ref, path = cleanup._private_shape_store(
        reviewed, controls, cleanup._PNG_SIGNATURE + b"settings-png",
    )
    assert cleanup._saved_settings_shape(reviewed, shape_ref) == controls
    changed_owner = cleanup._Review(
        reviewed.job_id, "9" * 32, reviewed.native_session_id,
        reviewed.workspace_name, reviewed.workspace_url,
        reviewed.settings_url, reviewed.review_ref,
        reviewed.capture_receipt_id, reviewed.current, reviewed.username,
    )
    with pytest.raises(ValueError, match="saved shape changed"):
        cleanup._saved_settings_shape(changed_owner, shape_ref)
    path.write_bytes(cleanup._PNG_SIGNATURE + b"tampered")
    with pytest.raises(ValueError, match="screenshot changed"):
        cleanup._saved_settings_shape(reviewed, shape_ref)


def test_modal_shape_envelope_requires_exact_signed_zero_account_authority():
    reviewed = _review()
    shape_ref = "h1_doppler_workspace_cleanup_shape:" + "a" * 64
    basis = " ".join((
        MARKER, reviewed.review_ref, shape_ref,
        cleanup._MODAL_FLOW_REF, reviewed.capture_receipt_id,
    ))
    valid = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=basis,
        allowed_workflows=[cleanup._MODAL_WORKFLOW_PREFIX + shape_ref],
        disclosure_attestation=True, max_accounts_per_service=0,
    )
    assert cleanup._modal_envelope(valid.envelope_id, reviewed, shape_ref) == valid
    wrong = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=basis,
        allowed_workflows=[cleanup._MODAL_WORKFLOW_PREFIX + shape_ref],
        disclosure_attestation=True, max_accounts_per_service=1,
    )
    with pytest.raises(ValueError, match="envelope invalid"):
        cleanup._modal_envelope(wrong.envelope_id, reviewed, shape_ref)


def _settings_opener_control():
    return {
        "tag": "button", "visible": True, "disabled": False,
        "form_method": "none", "destination": "none",
        "submitter": False, "sensitive_form": False,
        "scripted_handler": False, "locator_truncated": True,
        "locator": [
            {"tag": "div", "sibling_index": 1},
            {"tag": "main", "sibling_index": 2},
            {"tag": "button", "sibling_index": 1},
        ],
    }


def _continue_control(*, sibling_index=2):
    return {
        "tag": "button", "visible": True, "disabled": False,
        "form_method": "none", "destination": "none",
        "submitter": False, "sensitive_form": False,
        "scripted_handler": False, "locator_truncated": False,
        "locator": [
            {"tag": "html", "sibling_index": 1},
            {"tag": "body", "sibling_index": 2},
            {"tag": "div", "sibling_index": 5},
            {"tag": "button", "sibling_index": sibling_index},
        ],
    }


def test_saved_modal_shape_binds_private_png_and_exact_opener():
    reviewed = _review()
    settings_controls = (_settings_opener_control(),)
    settings_shape_ref, _ = cleanup._private_shape_store(
        reviewed, settings_controls, cleanup._PNG_SIGNATURE + b"settings",
    )
    modal_controls = settings_controls + (_continue_control(),)
    css = cleanup._unique_main_opener_css(settings_controls, 0)
    modal_shape_ref, path = cleanup._private_modal_shape_store(
        reviewed, settings_shape_ref, modal_controls,
        cleanup._PNG_SIGNATURE + b"modal", 0, css, "button",
    )
    assert cleanup._saved_modal_shape(
        reviewed, settings_shape_ref, modal_shape_ref, settings_controls,
    ) == modal_controls
    path.write_bytes(cleanup._PNG_SIGNATURE + b"tampered")
    with pytest.raises(ValueError, match="screenshot changed"):
        cleanup._saved_modal_shape(
            reviewed, settings_shape_ref, modal_shape_ref, settings_controls,
        )


@pytest.mark.asyncio
async def test_continue_requires_unique_full_root_button_and_exact_type():
    control = _continue_control()
    class Driver:
        def __init__(self, button_type="button", text="Continue"):
            self.button_type = button_type
            self.text = text
        async def extract(self, selector, mode):
            assert selector["by"] == "css"
            assert selector["value"].startswith("html:nth-child(1) > body:nth-child(2)")
            return self.text if mode == "text" else self.button_type
    index, css, control_type = await cleanup._reviewed_continue_button(
        Driver(), (control,),
    )
    assert index == 0 and css.endswith("button:nth-child(2)")
    assert control_type == "button"
    with pytest.raises(ValueError, match="explicit button"):
        await cleanup._reviewed_continue_button(Driver(button_type="submit"), (control,))
    with pytest.raises(ValueError, match="not unique"):
        await cleanup._reviewed_continue_button(Driver(text="Other"), (control,))
    with pytest.raises(ValueError, match="locator not unique"):
        await cleanup._reviewed_continue_button(Driver(), (control, control))


def test_advance_envelope_and_private_one_shot_claim():
    reviewed = _review()
    modal_shape_ref = "h1_doppler_workspace_cleanup_modal_shape:" + "a" * 64
    identity_ref = "h1_verified_identity_recheck_result:" + "b" * 64
    advance_ref = "h1_doppler_workspace_cleanup_advance_review:" + "c" * 64
    basis = " ".join((
        MARKER, REVIEW, RECEIPT_ID, modal_shape_ref, identity_ref,
        advance_ref, cleanup._ADVANCE_FLOW_REF,
    ))
    valid = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=basis,
        allowed_workflows=[cleanup._ADVANCE_WORKFLOW_PREFIX + advance_ref],
        disclosure_attestation=True, max_accounts_per_service=0,
    )
    assert cleanup._advance_envelope(
        valid.envelope_id, reviewed, advance_ref, modal_shape_ref, identity_ref,
    ) == valid
    cleanup._claim_advance_once(
        reviewed, modal_shape_ref, identity_ref, advance_ref, valid,
    )
    path = (
        cleanup._vault_dir().parent / "h1_doppler_workspace_advance_claims"
        / f"job-{OWNER_JOB}.json"
    )
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert json.loads(path.read_text())["state"] == "continue_click_may_have_dispatched"
    with pytest.raises(FileExistsError):
        cleanup._claim_advance_once(
            reviewed, modal_shape_ref, identity_ref, advance_ref, valid,
        )
    wrong = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=basis,
        allowed_workflows=[cleanup._ADVANCE_WORKFLOW_PREFIX + advance_ref],
        disclosure_attestation=True, max_accounts_per_service=1,
    )
    with pytest.raises(ValueError, match="envelope invalid"):
        cleanup._advance_envelope(
            wrong.envelope_id, reviewed, advance_ref, modal_shape_ref, identity_ref,
        )


def test_advance_requires_private_current_identity_result(monkeypatch):
    reviewed = _review()
    identity_review_ref = "h1_verified_identity_recheck:" + "d" * 64
    envelope = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN],
        authorization_basis=f"{MARKER} {identity_review_ref}",
        allowed_workflows=["h1_verified_identity_recheck_v1:" + identity_review_ref],
        disclosure_attestation=True, max_accounts_per_service=0,
    )
    monkeypatch.setattr(cleanup, "load_verified_h1_receipt", lambda _job: {
        "persona_id": OWNER,
        "native_session_id": reviewed.native_session_id,
        "verified_account_record_id": "4" * 32,
    })
    result = {
        "version": 1, "state": "verified",
        "proof_kind": "current_own_user_identity",
        "reauth_completion_proven": False,
        "job_id": OWNER_JOB, "verified_account_record_id": "4" * 32,
        "review_ref": identity_review_ref, "review_marker": MARKER,
        "envelope_id": envelope.envelope_id,
        "envelope_signature": envelope.attestation_signature,
        "native_session_id": reviewed.native_session_id,
        "anonymous_control": "xhr_json_login",
        "authenticated_status": 200,
        "identity_body_hash": "body-hash",
        "identity_provenance_root": "provenance-root",
        "identity_capsule_id": "capsule-id",
        "identity_capsule_sha256": "capsule-sha",
    }
    path = (
        cleanup._vault_dir().parent / "h1_verified_identity_rechecks"
        / f"result-{envelope.envelope_id}.json"
    )
    _write_private(path, result)
    assert cleanup._identity_recheck_result(reviewed, envelope.envelope_id).startswith(
        "h1_verified_identity_recheck_result:",
    )
    result["verified_account_record_id"] = "5" * 32
    path.write_text(json.dumps(result))
    with pytest.raises(ValueError, match="identity proof changed"):
        cleanup._identity_recheck_result(reviewed, envelope.envelope_id)


@pytest.mark.asyncio
async def test_modal_opener_requires_non_submit_control_and_exact_text_type():
    control = {
        "tag": "button", "visible": True, "disabled": False,
        "form_method": "none", "destination": "none",
        "submitter": False, "sensitive_form": False,
        "scripted_handler": False,
        "locator": [{"tag": "div", "sibling_index": 1},
                    {"tag": "main", "sibling_index": 2},
                    {"tag": "button", "sibling_index": 1}],
        "locator_truncated": True,
    }
    class Driver:
        def __init__(self, button_type="button", button_text="Delete Workplace"):
            self.button_type = button_type
            self.button_text = button_text
        async def extract(self, _selector, mode):
            return self.button_text if mode == "text" else self.button_type
    index, selector, control_type = await cleanup._reviewed_delete_opener(
        Driver(), (control,),
    )
    assert index == 0 and selector == "main:nth-child(2) > button:nth-child(1)"
    assert control_type == "button"
    with pytest.raises(ValueError, match="explicit button"):
        await cleanup._reviewed_delete_opener(Driver(button_type="submit"), (control,))
    with pytest.raises(cleanup._OpenerEvidenceError, match="exact_text_unavailable"):
        await cleanup._reviewed_delete_opener(Driver(button_text="Other"), (control,))
    with pytest.raises(cleanup._OpenerEvidenceError, match="control_changed"):
        await cleanup._reviewed_delete_opener(Driver(), ({**control, "form_method": "post"},))
    with pytest.raises(cleanup._OpenerEvidenceError, match="main_suffix_not_unique"):
        await cleanup._reviewed_delete_opener(Driver(), (control, control))


@pytest.mark.asyncio
async def test_modal_opener_review_observes_type_without_click(monkeypatch, caplog):
    reviewed = _review()
    shape_ref = "h1_doppler_workspace_cleanup_shape:" + "a" * 64
    request = cleanup.WorkspaceCleanupOpenerReviewRequest(
        peer_job_id=PEER_JOB, capture_envelope_id=CAPTURE_ID,
        capture_receipt_id=RECEIPT_ID, review_ref=reviewed.review_ref,
        settings_shape_ref=shape_ref,
    )
    controls = ({
        "tag": "button", "visible": True, "disabled": False,
        "form_method": "none", "destination": "none",
        "submitter": False, "sensitive_form": False,
        "scripted_handler": False, "locator_truncated": True,
        "locator": [
            {"tag": "div", "sibling_index": 1},
            {"tag": "main", "sibling_index": 2},
            {"tag": "button", "sibling_index": 2},
        ],
    },)
    calls = []
    state = {"text": "Delete Workplace"}

    async def current(_job_id, _request):
        return reviewed

    async def exact(_reviewed):
        calls.append("bound")

    async def live_controls(_persona):
        return controls

    class Driver:
        async def current_url(self):
            return reviewed.settings_url

        async def extract(self, _selector, mode):
            return state["text"] if mode == "text" else "button"

        async def click(self, _selector):
            calls.append("click")

    async def adopt(_session, _persona):
        return Driver()

    monkeypatch.setattr(cleanup, "_current_review", current)
    monkeypatch.setattr(cleanup, "_saved_settings_shape", lambda *_args: controls)
    monkeypatch.setattr(cleanup, "_exact_settings_window", exact)
    monkeypatch.setattr(cleanup, "_persona_interaction_controls", live_controls)
    monkeypatch.setattr(cleanup.GhostNativeDriver, "from_pending_window", adopt)
    result = await cleanup.review_doppler_workspace_delete_opener_endpoint(
        OWNER_JOB, request, True,
    )
    assert result["opener_control_index"] == 0
    assert result["opener_eligible"] is True
    assert result["opener_type"] == "button"
    assert result["opener_selector_kind"] == "unique_saved_main_suffix"
    assert result["target_mutation_sent"] is False
    assert calls == ["bound", "bound"]
    state["text"] = "Other"
    with pytest.raises(HTTPException) as exc:
        await cleanup.review_doppler_workspace_delete_opener_endpoint(
            OWNER_JOB, request, True,
        )
    assert exc.value.status_code == 409
    assert "opener_code=exact_text_unavailable" in caplog.text
    assert "Other" not in caplog.text
    assert "click" not in calls


def test_modal_claim_is_private_and_prevents_duplicate_opener():
    reviewed = _review()
    envelope = SimpleNamespace(envelope_id="9" * 32, attestation_signature="signed")
    shape_ref = "h1_doppler_workspace_cleanup_shape:" + "a" * 64
    cleanup._claim_modal_shape_once(reviewed, shape_ref, envelope)
    path = cleanup._vault_dir().parent / "h1_doppler_workspace_modal_claims" / f"job-{OWNER_JOB}.json"
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert json.loads(path.read_text())["state"] == "opener_click_may_have_dispatched"
    with pytest.raises(FileExistsError):
        cleanup._claim_modal_shape_once(reviewed, shape_ref, envelope)


def test_modal_retry_requires_signed_spent_claim_and_new_private_shape():
    reviewed = replace(
        _review(), active_session_ref="h1_doppler_owned_session:" + "a" * 64,
    )
    controls = (_settings_opener_control(),)
    old_shape_ref, _ = cleanup._private_shape_store(
        reviewed, controls, cleanup._PNG_SIGNATURE + b"before-scroll",
    )
    new_shape_ref, _ = cleanup._private_shape_store(
        reviewed, controls, cleanup._PNG_SIGNATURE + b"after-scroll",
    )
    original_marker = "h1_active_review_sha256:" + "9" * 64
    original = create_envelope(
        researcher_identity=reviewed.username, target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=" ".join((
            original_marker, reviewed.review_ref, old_shape_ref,
            cleanup._MODAL_FLOW_REF, reviewed.capture_receipt_id,
        )),
        allowed_workflows=[cleanup._MODAL_WORKFLOW_PREFIX + old_shape_ref],
        disclosure_attestation=True, max_accounts_per_service=0,
    )
    cleanup._claim_modal_shape_once(reviewed, old_shape_ref, original)
    claim_ref, saved = cleanup._prior_modal_claim(reviewed, new_shape_ref)
    assert claim_ref.startswith("h1_doppler_workspace_spent_modal_claim:")
    assert saved == controls
    with pytest.raises(ValueError, match="prior modal claim changed"):
        cleanup._prior_modal_claim(reviewed, old_shape_ref)
    changed_shape_ref, _ = cleanup._private_shape_store(
        reviewed, controls + (_continue_control(),),
        cleanup._PNG_SIGNATURE + b"changed-controls",
    )
    with pytest.raises(ValueError, match="post-scroll settings controls changed"):
        cleanup._prior_modal_claim(reviewed, changed_shape_ref)
    claim_path = cleanup._session_claim_path(
        cleanup._vault_dir().parent / "h1_doppler_workspace_modal_claims", reviewed,
    )
    claim = json.loads(claim_path.read_text())
    claim["envelope_signature"] = "tampered"
    claim_path.write_text(json.dumps(claim))
    with pytest.raises(ValueError, match="prior modal authority changed"):
        cleanup._prior_modal_claim(reviewed, new_shape_ref)


def test_modal_retry_envelope_binds_current_scope_and_claim():
    reviewed = replace(
        _review(), active_session_ref="h1_doppler_owned_session:" + "a" * 64,
    )
    shape_ref = "h1_doppler_workspace_cleanup_shape:" + "a" * 64
    prior_ref = "h1_doppler_workspace_spent_modal_claim:" + "b" * 64
    identity_ref = "h1_doppler_owned_session_proof:" + "c" * 64
    retry_ref = "h1_doppler_workspace_cleanup_modal_retry_review:" + "d" * 64
    basis = " ".join((
        MARKER, REVIEW, RECEIPT_ID, shape_ref, prior_ref, identity_ref, retry_ref,
    ))
    valid = create_envelope(
        researcher_identity=reviewed.username, target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=basis,
        allowed_workflows=[cleanup._MODAL_RETRY_WORKFLOW_PREFIX + retry_ref],
        disclosure_attestation=True, max_accounts_per_service=0,
    )
    assert cleanup._modal_retry_envelope(
        valid.envelope_id, reviewed, shape_ref, prior_ref, identity_ref, retry_ref,
    ) == valid
    wrong = create_envelope(
        researcher_identity=reviewed.username, target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=basis.replace(prior_ref, ""),
        allowed_workflows=[cleanup._MODAL_RETRY_WORKFLOW_PREFIX + retry_ref],
        disclosure_attestation=True, max_accounts_per_service=0,
    )
    with pytest.raises(ValueError, match="envelope invalid"):
        cleanup._modal_retry_envelope(
            wrong.envelope_id, reviewed, shape_ref, prior_ref, identity_ref, retry_ref,
        )


@pytest.mark.asyncio
async def test_reauth_window_accepts_only_exact_boolean_query_set(monkeypatch):
    owned = _review()
    value = SimpleNamespace(
        session_id=owned.native_session_id, current_url=REAUTH_FULL,
    )
    async def binding(_persona):
        return value
    monkeypatch.setattr(cleanup, "persona_session_binding", binding)
    assert await cleanup._validated_reauth_window(owned) == REAUTH_FULL
    for changed in (
        REAUTH_FULL + "&extra=false",
        REAUTH_FULL.replace("hasGoogleAuth=false", "hasGoogleAuth=true&hasGoogleAuth=false"),
        REAUTH_FULL.replace("usingSAML=false", "usingSAML=%66alse"),
        REAUTH_FULL.replace("usingSAML=false", "usingSAML=unknown"),
        REAUTH_FULL + "#fragment",
    ):
        value.current_url = changed
        with pytest.raises(ValueError):
            await cleanup._validated_reauth_window(owned)
    value.current_url = REAUTH_FULL
    value.session_id = "changed-session"
    with pytest.raises(ValueError, match="owner window changed"):
        await cleanup._validated_reauth_window(owned)


@pytest.mark.asyncio
async def test_reauth_review_requires_current_scope_and_same_marker(monkeypatch):
    owned = _review()
    async def current_review(_job_id, _req):
        return owned
    current = SimpleNamespace(
        target_url=REAUTH_FULL,
        target_origin=ORIGIN,
        required_basis_marker=MARKER,
        program=SimpleNamespace(policy={}),
    )
    monkeypatch.setattr(cleanup, "_current_review", current_review)
    async def reauth_window(_owned):
        return REAUTH_FULL
    monkeypatch.setattr(cleanup, "_validated_reauth_window", reauth_window)
    monkeypatch.setattr(cleanup, "HackerOneClient", lambda: SimpleNamespace(
        credential_username=lambda: owned.username,
    ))
    monkeypatch.setattr(cleanup, "fetch_h1_active_snapshot", lambda *_args, **_kw: current)
    monkeypatch.setattr(cleanup, "required_per_request_header", lambda *_args, **_kw: None)
    request = cleanup.WorkspaceCleanupReviewRequest(
        peer_job_id=PEER_JOB, capture_envelope_id=CAPTURE_ID,
        capture_receipt_id=RECEIPT_ID,
    )
    reviewed = await cleanup._reauth_review(OWNER_JOB, request)
    assert reviewed.owned is owned
    assert reviewed.review_ref.startswith("h1_doppler_reauth_review:")
    current.required_basis_marker = "h1_active_review_sha256:" + "0" * 64
    with pytest.raises(ValueError, match="current H1 review changed"):
        await cleanup._reauth_review(OWNER_JOB, request)


def test_reauth_shape_envelope_requires_exact_signed_zero_account_authority():
    reviewed = _reauth_review()
    basis = (
        f"{MARKER} {reviewed.review_ref} {REVIEW} "
        f"{RECEIPT_ID} {reviewed.reauth_url_ref} {cleanup._REAUTH_FLOW_REF}"
    )
    valid = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=basis,
        allowed_workflows=[cleanup._REAUTH_WORKFLOW_PREFIX + reviewed.review_ref],
        disclosure_attestation=True, max_accounts_per_service=0,
    )
    assert cleanup._reauth_envelope(valid.envelope_id, reviewed) == valid
    wrong = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=basis,
        allowed_workflows=[cleanup._REAUTH_WORKFLOW_PREFIX + reviewed.review_ref],
        disclosure_attestation=True, max_accounts_per_service=1,
    )
    with pytest.raises(ValueError, match="envelope invalid"):
        cleanup._reauth_envelope(wrong.envelope_id, reviewed)


@pytest.mark.asyncio
async def test_reauth_shape_reads_only_exact_retained_page(monkeypatch):
    reviewed = _reauth_review()
    request = cleanup.DopplerReauthShapeRequest(
        peer_job_id=PEER_JOB, capture_envelope_id=CAPTURE_ID,
        capture_receipt_id=RECEIPT_ID, envelope_id="5" * 32,
        review_ref=reviewed.review_ref,
    )
    calls = []
    async def current(_job_id, _req):
        return reviewed
    async def exact(_reviewed):
        calls.append("bound")
    class Driver:
        async def current_url(self):
            calls.append("url")
            return REAUTH_FULL
        async def screenshot(self):
            calls.append("screenshot")
            return cleanup._PNG_SIGNATURE + b"private-reauth-png"
    async def from_pending_window(session, persona):
        assert (session, persona) == (reviewed.owned.native_session_id, OWNER)
        calls.append("adopt")
        return Driver()
    async def controls(persona):
        assert persona == OWNER
        calls.append("controls")
        return ({"visible": True, "tag": "input", "locator": []},)
    monkeypatch.setattr(cleanup, "_reauth_review", current)
    monkeypatch.setattr(cleanup, "_reauth_envelope", lambda *_: object())
    monkeypatch.setattr(cleanup, "_exact_reauth_window", exact)
    monkeypatch.setattr(cleanup.GhostNativeDriver, "from_pending_window", from_pending_window)
    monkeypatch.setattr(cleanup, "_persona_interaction_controls", controls)
    response = await cleanup.shape_doppler_reauth_endpoint(OWNER_JOB, request, True)
    assert response["credential_entry_authorized"] is False
    assert response["target_mutation_sent"] is False
    assert os.stat(response["private_screenshot_path"]).st_mode & 0o777 == 0o600
    assert calls == ["bound", "adopt", "url", "controls", "screenshot", "bound"]


@pytest.mark.asyncio
async def test_reauth_review_logs_only_bounded_failure_stage(monkeypatch, caplog):
    reviewed = _reauth_review()
    request = cleanup.WorkspaceCleanupReviewRequest(
        peer_job_id=PEER_JOB, capture_envelope_id=CAPTURE_ID,
        capture_receipt_id=RECEIPT_ID,
    )
    async def current(_job_id, _req):
        return reviewed
    async def changed(_reviewed):
        raise ValueError("private query value")
    monkeypatch.setattr(cleanup, "_reauth_review", current)
    monkeypatch.setattr(cleanup, "_exact_reauth_window", changed)
    with pytest.raises(HTTPException) as exc:
        await cleanup.review_doppler_reauth_shape_endpoint(OWNER_JOB, request, True)
    assert exc.value.status_code == 409
    assert "stage=owner_window error_type=ValueError" in caplog.text
    assert "private query value" not in caplog.text


def _mock_reauth_action(monkeypatch, *, post_allowed=True, duplicate_claim=False):
    reviewed = _reauth_review()
    shape_ref = "h1_doppler_reauth_shape:" + "7" * 64
    descriptor = _reauth_descriptor()
    form_ref = cleanup._reauth_form_ref(reviewed, shape_ref, descriptor)
    request = cleanup.DopplerReauthOnceRequest(
        peer_job_id=PEER_JOB, capture_envelope_id=CAPTURE_ID,
        capture_receipt_id=RECEIPT_ID, envelope_id="9" * 32,
        review_ref=reviewed.review_ref, shape_ref=shape_ref,
        form_ref=form_ref,
    )
    calls = []
    state = {"filled": False, "clicked": False}
    async def current(_job_id, _req):
        return reviewed
    async def exact(_reviewed):
        calls.append("bound")
    async def owned_exact(_reviewed, *, allow_settings=False):
        calls.append("owned_bound")
    async def controls(_persona):
        return _reauth_controls(filled=state["filled"])
    async def form(_driver):
        return descriptor
    async def admission(_reviewed, _envelope):
        calls.append("post_scope")
        return SimpleNamespace(allows=lambda url: url in {
            reviewed.owned.settings_url, cleanup._REAUTH_URL,
        })
    def claim(*_args):
        calls.append("claim")
        if duplicate_claim:
            raise FileExistsError("spent")
    class Driver:
        async def fill(self, _selector, value):
            assert value == "private-password"
            calls.append("fill")
            state["filled"] = True
        async def wait_for(self, _selector, _timeout):
            calls.append("ready")
        async def extract(self, _selector, _mode):
            return "Reauthenticate"
        async def current_url(self):
            return reviewed.owned.settings_url if state["clicked"] else reviewed.reauth_url
        async def click(self, _selector):
            calls.append("click")
            state["clicked"] = True
    async def adopt(_session, _persona):
        calls.append("adopt")
        return Driver()
    async def no_sleep(_seconds):
        return None
    monkeypatch.setattr(cleanup, "_reauth_review", current)
    monkeypatch.setattr(cleanup, "_saved_reauth_shape", lambda *_args: _reauth_controls())
    monkeypatch.setattr(cleanup, "_exact_reauth_window", exact)
    monkeypatch.setattr(cleanup, "_exact_window", owned_exact)
    monkeypatch.setattr(cleanup.GhostNativeDriver, "from_pending_window", adopt)
    monkeypatch.setattr(cleanup, "_persona_interaction_controls", controls)
    monkeypatch.setattr(cleanup, "_native_reauth_form", form)
    monkeypatch.setattr(cleanup, "_reauth_action_envelope", lambda *_args: SimpleNamespace())
    if post_allowed:
        monkeypatch.setattr(cleanup, "_current_reauth_post_admission", admission)
    else:
        monkeypatch.setattr(cleanup, "HackerOneClient", lambda: SimpleNamespace(
            credential_username=lambda: reviewed.owned.username,
        ))
        monkeypatch.setattr(cleanup, "required_per_request_header", lambda *_a, **_kw: None)
        def bare_denied(*_args, **_kwargs):
            calls.append("post_scope")
            return SimpleNamespace(
                target_url=cleanup._REAUTH_URL,
                target_origin=ORIGIN,
                required_basis_marker=MARKER,
                program=SimpleNamespace(policy={}),
                admit=lambda _envelope: SimpleNamespace(
                    allows=lambda url: url == REAUTH_FULL,
                ),
            )
        monkeypatch.setattr(cleanup, "fetch_h1_active_snapshot", bare_denied)
    monkeypatch.setattr(cleanup, "_vault_password", lambda _reviewed: "private-password")
    monkeypatch.setattr(cleanup, "_claim_reauth_once", claim)
    monkeypatch.setattr(cleanup.asyncio, "sleep", no_sleep)
    return request, calls


@pytest.mark.asyncio
async def test_reauth_once_claims_before_password_and_click_and_does_not_claim_identity(monkeypatch):
    request, calls = _mock_reauth_action(monkeypatch)
    result = await cleanup.reauthenticate_doppler_owned_workspace_once_endpoint(
        OWNER_JOB, request, True,
    )
    assert calls.count("click") == 1
    assert calls.index("post_scope") < calls.index("claim") < calls.index("fill") < calls.index("click")
    assert result["status"] == "submit_dispatched_identity_unverified"
    assert result["account_identity_reverified"] is False
    assert result["cleanup_authorized"] is False
    assert "private-password" not in str(result)


@pytest.mark.asyncio
@pytest.mark.parametrize("post_allowed,duplicate_claim", [
    (False, False), (True, True),
])
async def test_reauth_once_stops_before_fill_on_scope_or_duplicate_claim(
    monkeypatch, post_allowed, duplicate_claim,
):
    request, calls = _mock_reauth_action(
        monkeypatch, post_allowed=post_allowed,
        duplicate_claim=duplicate_claim,
    )
    with pytest.raises(HTTPException) as exc:
        await cleanup.reauthenticate_doppler_owned_workspace_once_endpoint(
            OWNER_JOB, request, True,
        )
    assert exc.value.status_code == 409
    assert "fill" not in calls
    assert "click" not in calls
    assert ("claim" in calls) is post_allowed


def _mock_modal_shape(
    monkeypatch, *, duplicate_claim=False, rerender_after_claim=False,
    scroll_failure=False, rerender_after_scroll=False,
):
    reviewed = _review()
    shape_ref = "h1_doppler_workspace_cleanup_shape:" + "a" * 64
    request = cleanup.WorkspaceCleanupModalShapeRequest(
        peer_job_id=PEER_JOB, capture_envelope_id=CAPTURE_ID,
        capture_receipt_id=RECEIPT_ID, envelope_id="9" * 32,
        review_ref=reviewed.review_ref, settings_shape_ref=shape_ref,
    )
    before = ({"tag": "button", "visible": True},)
    after = before + ({"tag": "input", "visible": True, "disabled": False},)
    calls = []
    state = {"clicked": False, "claimed": False, "scrolled": False}
    async def current(_job_id, _req):
        return reviewed
    async def exact(_reviewed):
        calls.append("bound")
    async def controls(_persona):
        if rerender_after_scroll and state["scrolled"]:
            return before + ({"tag": "button", "visible": True},)
        if rerender_after_claim and state["claimed"] and not state["clicked"]:
            return before + ({"tag": "button", "visible": True},)
        return after if state["clicked"] else before
    async def opener(_driver, _controls):
        calls.append("opener_review")
        return 0, "main:nth-child(2) > button:nth-child(1)", "button"
    def claim(*_args):
        calls.append("claim")
        if duplicate_claim:
            raise FileExistsError("already claimed")
        state["claimed"] = True
    class Driver:
        async def current_url(self):
            return reviewed.settings_url
        async def extract(self, selector, _mode):
            return selector["value"]
        async def scroll_into_view(self, selector):
            assert selector == {
                "by": "css", "value": "main:nth-child(2) > button:nth-child(1)",
            }
            calls.append("scroll")
            if scroll_failure:
                raise cleanup.DriverCommandError("not interactable")
            state["scrolled"] = True
        async def click(self, selector):
            assert selector == {
                "by": "css", "value": "main:nth-child(2) > button:nth-child(1)",
            }
            calls.append("click")
            state["clicked"] = True
        async def screenshot(self):
            calls.append("screenshot")
            return cleanup._PNG_SIGNATURE + b"modal-png"
    async def adopt(_session, _persona):
        calls.append("adopt")
        return Driver()
    monkeypatch.setattr(cleanup, "_current_review", current)
    monkeypatch.setattr(cleanup, "_saved_settings_shape", lambda *_args: before)
    monkeypatch.setattr(cleanup, "_modal_envelope", lambda *_args: SimpleNamespace(
        envelope_id="9" * 32, attestation_signature="signed",
    ))
    monkeypatch.setattr(cleanup, "_exact_settings_window", exact)
    monkeypatch.setattr(cleanup.GhostNativeDriver, "from_pending_window", adopt)
    monkeypatch.setattr(cleanup, "_persona_interaction_controls", controls)
    monkeypatch.setattr(cleanup, "_reviewed_delete_opener", opener)
    monkeypatch.setattr(cleanup, "_claim_modal_shape_once", claim)
    return request, calls


@pytest.mark.asyncio
async def test_modal_shape_claims_then_opens_only_dialog_and_saves_private_png(monkeypatch):
    request, calls = _mock_modal_shape(monkeypatch)
    result = await cleanup.shape_doppler_workspace_delete_modal_endpoint(
        OWNER_JOB, request, True,
    )
    assert calls.count("click") == 1
    assert calls.count("opener_review") == 3
    assert calls.index("opener_review") < calls.index("scroll") < calls.index("claim") < calls.index("click")
    assert result["opener_clicked_once"] is True
    assert result["final_confirmation_submitted"] is False
    assert result["workspace_deletion_confirmed"] is False
    assert os.stat(result["private_screenshot_path"]).st_mode & 0o777 == 0o600


@pytest.mark.asyncio
async def test_modal_shape_duplicate_claim_stops_before_opener_click(monkeypatch):
    request, calls = _mock_modal_shape(monkeypatch, duplicate_claim=True)
    with pytest.raises(HTTPException) as exc:
        await cleanup.shape_doppler_workspace_delete_modal_endpoint(
            OWNER_JOB, request, True,
        )
    assert exc.value.status_code == 409
    assert "claim" in calls
    assert "click" not in calls


@pytest.mark.asyncio
async def test_modal_shape_postclaim_rerender_stops_before_click(monkeypatch):
    request, calls = _mock_modal_shape(monkeypatch, rerender_after_claim=True)
    with pytest.raises(HTTPException) as exc:
        await cleanup.shape_doppler_workspace_delete_modal_endpoint(
            OWNER_JOB, request, True,
        )
    assert exc.value.status_code == 409
    assert "claim" in calls
    assert "click" not in calls


@pytest.mark.asyncio
@pytest.mark.parametrize("scroll_failure,rerender_after_scroll", [
    (True, False), (False, True),
])
async def test_modal_shape_scroll_must_succeed_before_spending_claim(
    monkeypatch, scroll_failure, rerender_after_scroll,
):
    request, calls = _mock_modal_shape(
        monkeypatch, scroll_failure=scroll_failure,
        rerender_after_scroll=rerender_after_scroll,
    )
    with pytest.raises(HTTPException) as exc:
        await cleanup.shape_doppler_workspace_delete_modal_endpoint(
            OWNER_JOB, request, True,
        )
    assert exc.value.status_code == 409
    assert "scroll" in calls
    assert "claim" not in calls
    assert "click" not in calls


def _mock_modal_retry(monkeypatch, *, rerender_before_click=False):
    reviewed = replace(
        _review(), active_session_ref="h1_doppler_owned_session:" + "a" * 64,
    )
    shape_ref = "h1_doppler_workspace_cleanup_shape:" + "b" * 64
    prior_ref = "h1_doppler_workspace_spent_modal_claim:" + "c" * 64
    identity_ref = "h1_doppler_owned_session_proof:" + "d" * 64
    retry_ref = "h1_doppler_workspace_cleanup_modal_retry_review:" + "e" * 64
    css = "main:nth-child(2) > button:nth-child(1)"
    before = (_settings_opener_control(),)
    after = before + ({"tag": "input", "visible": True, "disabled": False},)
    req = cleanup.WorkspaceCleanupModalRetryOnceRequest(
        peer_job_id=PEER_JOB, capture_envelope_id=CAPTURE_ID,
        capture_receipt_id=RECEIPT_ID, active_session_ref=reviewed.active_session_ref,
        review_ref=reviewed.review_ref, settings_shape_ref=shape_ref,
        identity_recheck_envelope_id="1" * 32,
        retry_review_ref=retry_ref, envelope_id="2" * 32,
    )
    calls = []
    state = {"clicked": False, "claimed": False}

    class Driver:
        async def current_url(self):
            return reviewed.settings_url

        async def click(self, selector):
            assert selector == {"by": "css", "value": css}
            calls.append("click")
            state["clicked"] = True

        async def screenshot(self):
            calls.append("screenshot")
            return cleanup._PNG_SIGNATURE + b"retry-modal"

    driver = Driver()

    async def context(_job_id, _req):
        calls.append("context")
        return (
            reviewed, before, prior_ref, identity_ref,
            0, css, driver, retry_ref,
        )

    async def controls(_persona):
        if rerender_before_click and state["claimed"] and not state["clicked"]:
            return after
        return after if state["clicked"] else before

    async def exact(_reviewed):
        calls.append("bound")

    async def opener(_driver, _controls):
        calls.append("opener_review")
        return 0, css, "button"

    claim = cleanup._claim_modal_retry_once

    def tracked_claim(*args):
        calls.append("claim")
        claim(*args)
        state["claimed"] = True

    monkeypatch.setattr(cleanup, "_modal_retry_context", context)
    monkeypatch.setattr(cleanup, "_modal_retry_envelope", lambda *_args: SimpleNamespace(
        envelope_id="2" * 32, attestation_signature="signed",
    ))
    monkeypatch.setattr(cleanup, "_claim_modal_retry_once", tracked_claim)
    monkeypatch.setattr(cleanup, "_persona_interaction_controls", controls)
    monkeypatch.setattr(cleanup, "_exact_settings_window", exact)
    monkeypatch.setattr(cleanup, "_reviewed_delete_opener", opener)
    return req, calls


@pytest.mark.asyncio
async def test_modal_retry_context_requires_exact_closed_owner_settings(monkeypatch):
    reviewed = replace(
        _review(), active_session_ref="h1_doppler_owned_session:" + "a" * 64,
    )
    req = cleanup.WorkspaceCleanupModalRetryReviewRequest(
        peer_job_id=PEER_JOB, capture_envelope_id=CAPTURE_ID,
        capture_receipt_id=RECEIPT_ID, active_session_ref=reviewed.active_session_ref,
        review_ref=reviewed.review_ref,
        settings_shape_ref="h1_doppler_workspace_cleanup_shape:" + "b" * 64,
        identity_recheck_envelope_id="1" * 32,
    )
    before = (_settings_opener_control(),)
    current_controls = {"value": before}

    class Driver:
        async def current_url(self):
            return reviewed.settings_url

        async def extract(self, selector, mode):
            if mode == "text":
                if selector["by"] == "css":
                    return cleanup._DELETE_OPENER_TEXT
                return selector["value"]
            return "button"

    async def current(_job_id, _req):
        return reviewed

    async def adopt(_session, _persona):
        return Driver()

    async def controls(_persona):
        return current_controls["value"]

    async def bound(_reviewed):
        return None

    monkeypatch.setattr(cleanup, "_current_review", current)
    monkeypatch.setattr(cleanup, "_prior_modal_claim", lambda *_args: (
        "h1_doppler_workspace_spent_modal_claim:" + "c" * 64, before,
    ))
    monkeypatch.setattr(cleanup, "_identity_recheck_result", lambda *_args: (
        "h1_doppler_owned_session_proof:" + "d" * 64
    ))
    monkeypatch.setattr(cleanup, "_exact_settings_window", bound)
    monkeypatch.setattr(cleanup.GhostNativeDriver, "from_pending_window", adopt)
    monkeypatch.setattr(cleanup, "_persona_interaction_controls", controls)
    context = await cleanup._modal_retry_context(OWNER_JOB, req)
    assert context[0] == reviewed
    assert context[1] == before
    assert context[4:6] == (0, "main:nth-child(2) > button:nth-child(1)")
    current_controls["value"] = before + ({"tag": "input", "visible": True},)
    with pytest.raises(ValueError, match="settings page changed"):
        await cleanup._modal_retry_context(OWNER_JOB, req)


@pytest.mark.asyncio
async def test_modal_retry_review_only_exposes_signed_non_submit_flow(monkeypatch):
    req, calls = _mock_modal_retry(monkeypatch)
    result = await cleanup.review_doppler_workspace_modal_retry_endpoint(
        OWNER_JOB, req, True,
    )
    assert result["retry_workflow"] == cleanup._MODAL_RETRY_WORKFLOW_PREFIX + req.retry_review_ref
    assert result["prior_click_outcome_ambiguous"] is True
    assert result["target_mutation_sent"] is False
    assert result["final_confirmation_authorized"] is False
    assert calls == ["context"]


@pytest.mark.asyncio
async def test_modal_retry_claims_once_before_opening_only_dialog(monkeypatch):
    req, calls = _mock_modal_retry(monkeypatch)
    result = await cleanup.retry_doppler_workspace_delete_modal_once_endpoint(
        OWNER_JOB, req, True,
    )
    assert calls.count("click") == 1
    assert calls.index("claim") < calls.index("opener_review") < calls.index("click")
    assert result["opener_retry_clicked_once"] is True
    assert result["final_confirmation_submitted"] is False
    assert result["workspace_deletion_confirmed"] is False
    assert os.stat(result["private_screenshot_path"]).st_mode & 0o777 == 0o600
    with pytest.raises(HTTPException) as exc:
        await cleanup.retry_doppler_workspace_delete_modal_once_endpoint(
            OWNER_JOB, req, True,
        )
    assert exc.value.status_code == 409
    assert calls.count("click") == 1


@pytest.mark.asyncio
async def test_modal_retry_stops_if_modal_or_controls_appear_after_claim(monkeypatch):
    req, calls = _mock_modal_retry(monkeypatch, rerender_before_click=True)
    with pytest.raises(HTTPException) as exc:
        await cleanup.retry_doppler_workspace_delete_modal_once_endpoint(
            OWNER_JOB, req, True,
        )
    assert exc.value.status_code == 409
    assert "claim" in calls
    assert "click" not in calls


def _mock_advance(monkeypatch, *, duplicate_claim=False, rerender_after_claim=False):
    reviewed = _review()
    modal_shape_ref = "h1_doppler_workspace_cleanup_modal_shape:" + "a" * 64
    settings_shape_ref = "h1_doppler_workspace_cleanup_shape:" + "b" * 64
    identity_ref = "h1_verified_identity_recheck_result:" + "c" * 64
    advance_ref = "h1_doppler_workspace_cleanup_advance_review:" + "d" * 64
    request = cleanup.WorkspaceCleanupAdvanceOnceRequest(
        peer_job_id=PEER_JOB, capture_envelope_id=CAPTURE_ID,
        capture_receipt_id=RECEIPT_ID, review_ref=reviewed.review_ref,
        settings_shape_ref=settings_shape_ref, modal_shape_ref=modal_shape_ref,
        identity_recheck_envelope_id="1" * 32,
        advance_review_ref=advance_ref, envelope_id="9" * 32,
    )
    before = ({"tag": "button", "visible": True},)
    after = before + ({"tag": "input", "visible": True},)
    css = "html:nth-child(1) > body:nth-child(2) > button:nth-child(2)"
    calls = []
    state = {"claimed": False, "clicked": False}

    class Driver:
        async def current_url(self):
            return reviewed.settings_url

        async def click(self, selector):
            assert selector == {"by": "css", "value": css}
            calls.append("click")
            state["clicked"] = True

        async def screenshot(self):
            calls.append("screenshot")
            return cleanup._PNG_SIGNATURE + b"advanced-png"

    driver = Driver()

    async def context(_job_id, _request):
        calls.append("review")
        return reviewed, before, identity_ref, driver, 0, css, advance_ref

    async def controls(_persona):
        if rerender_after_claim and state["claimed"] and not state["clicked"]:
            return before + ({"tag": "button", "visible": True},)
        return after if state["clicked"] else before

    async def exact(_reviewed):
        calls.append("bound")

    async def continue_button(_driver, _controls):
        calls.append("continue_review")
        return 0, css, "button"

    async def settled(_reviewed, _driver):
        calls.append("settle")
        return after, cleanup._PNG_SIGNATURE + b"advanced-png"

    def claim(*_args):
        calls.append("claim")
        if duplicate_claim:
            raise FileExistsError("already claimed")
        state["claimed"] = True

    monkeypatch.setattr(cleanup, "_advance_context", context)
    monkeypatch.setattr(cleanup, "_advance_envelope", lambda *_args: SimpleNamespace(
        envelope_id="9" * 32, attestation_signature="signed",
    ))
    monkeypatch.setattr(cleanup, "_exact_settings_window", exact)
    monkeypatch.setattr(cleanup, "_persona_interaction_controls", controls)
    monkeypatch.setattr(cleanup, "_reviewed_continue_button", continue_button)
    monkeypatch.setattr(cleanup, "_settled_final_form_observation", settled)
    monkeypatch.setattr(cleanup, "_claim_advance_once", claim)
    return request, calls


@pytest.mark.asyncio
async def test_advance_context_binds_saved_modal_identity_and_live_controls(monkeypatch):
    reviewed = _review()
    settings_shape_ref = "h1_doppler_workspace_cleanup_shape:" + "a" * 64
    modal_shape_ref = "h1_doppler_workspace_cleanup_modal_shape:" + "b" * 64
    identity_ref = "h1_verified_identity_recheck_result:" + "c" * 64
    request = cleanup.WorkspaceCleanupAdvanceReviewRequest(
        peer_job_id=PEER_JOB, capture_envelope_id=CAPTURE_ID,
        capture_receipt_id=RECEIPT_ID, review_ref=reviewed.review_ref,
        settings_shape_ref=settings_shape_ref, modal_shape_ref=modal_shape_ref,
        identity_recheck_envelope_id="1" * 32,
    )
    settings_controls = (_settings_opener_control(),)
    modal_controls = settings_controls + (_continue_control(),)
    calls = []
    state = {"controls": modal_controls}

    async def current(_job, _request):
        calls.append("current")
        return reviewed

    async def bound(_reviewed):
        calls.append("bound")

    async def controls(_persona):
        return state["controls"]

    class Driver:
        async def current_url(self):
            return reviewed.settings_url

        async def extract(self, _selector, _mode):
            return reviewed.workspace_name

    async def adopt(_session, _persona):
        return Driver()

    async def continue_button(_driver, _controls):
        calls.append("continue")
        return 1, "html:nth-child(1) > body:nth-child(2) > button:nth-child(2)", "button"

    monkeypatch.setattr(cleanup, "_current_review", current)
    monkeypatch.setattr(cleanup, "_saved_settings_shape", lambda *_args: settings_controls)
    monkeypatch.setattr(cleanup, "_saved_modal_shape", lambda *_args: modal_controls)
    monkeypatch.setattr(cleanup, "_identity_recheck_result", lambda *_args: identity_ref)
    monkeypatch.setattr(cleanup, "_exact_settings_window", bound)
    monkeypatch.setattr(cleanup.GhostNativeDriver, "from_pending_window", adopt)
    monkeypatch.setattr(cleanup, "_persona_interaction_controls", controls)
    monkeypatch.setattr(cleanup, "_reviewed_continue_button", continue_button)
    result = await cleanup._advance_context(OWNER_JOB, request)
    assert result[0] == reviewed
    assert result[1] == modal_controls
    assert result[2] == identity_ref
    assert result[4] == 1
    assert result[6].startswith("h1_doppler_workspace_cleanup_advance_review:")
    assert calls == ["current", "bound", "continue", "bound"]
    state["controls"] = settings_controls
    with pytest.raises(ValueError, match="modal controls changed"):
        await cleanup._advance_context(OWNER_JOB, request)


@pytest.mark.asyncio
async def test_advance_review_reads_button_without_click(monkeypatch):
    request, calls = _mock_advance(monkeypatch)
    result = await cleanup.review_doppler_workspace_continue_endpoint(
        OWNER_JOB, request, True,
    )
    assert result["continue_control_index"] == 0
    assert result["continue_type"] == "button"
    assert result["target_mutation_sent"] is False
    assert calls == ["review"]


@pytest.mark.asyncio
async def test_advance_once_claims_then_clicks_only_continue_and_saves_png(monkeypatch):
    request, calls = _mock_advance(monkeypatch)
    result = await cleanup.advance_doppler_workspace_delete_dialog_once_endpoint(
        OWNER_JOB, request, True,
    )
    assert calls.count("click") == 1
    assert calls.index("claim") < calls.index("continue_review") < calls.index("click")
    assert calls.index("click") < calls.index("settle")
    assert result["continue_clicked_once"] is True
    assert result["control_shape_changed"] is True
    assert result["final_confirmation_submitted"] is False
    assert result["workspace_deletion_confirmed"] is False
    assert os.stat(result["private_screenshot_path"]).st_mode & 0o777 == 0o600


@pytest.mark.asyncio
@pytest.mark.parametrize("duplicate_claim,rerender_after_claim", [
    (True, False), (False, True),
])
async def test_advance_once_stops_before_click_on_claim_or_rerender(
    monkeypatch, duplicate_claim, rerender_after_claim,
):
    request, calls = _mock_advance(
        monkeypatch, duplicate_claim=duplicate_claim,
        rerender_after_claim=rerender_after_claim,
    )
    with pytest.raises(HTTPException) as exc:
        await cleanup.advance_doppler_workspace_delete_dialog_once_endpoint(
            OWNER_JOB, request, True,
        )
    assert exc.value.status_code == 409
    assert "claim" in calls
    assert "click" not in calls


@pytest.mark.asyncio
async def test_advance_once_logs_only_fixed_settle_reason(monkeypatch, caplog):
    req, calls = _mock_advance(monkeypatch)

    async def unsettled(_reviewed, _driver):
        raise cleanup._FinalFormSettleError("descriptor_mismatch", "name_type")

    monkeypatch.setattr(cleanup, "_settled_final_form_observation", unsettled)
    with pytest.raises(HTTPException) as exc:
        await cleanup.advance_doppler_workspace_delete_dialog_once_endpoint(
            OWNER_JOB, req, True,
        )
    assert exc.value.status_code == 409
    assert calls.count("click") == 1
    assert "stage=settle_final_form" in caplog.text
    assert "reason=descriptor_mismatch" in caplog.text
    assert "last=name_type" in caplog.text
    assert "Owned Legacy" not in caplog.text


@pytest.mark.asyncio
async def test_advance_settle_reads_spent_continue_and_stores_usable_final_shape(monkeypatch):
    reviewed = _final_reviewed()
    identity_ref = "h1_doppler_owned_session_proof:" + "6" * 64
    modal_controls = (_continue_control(),)
    css = cleanup._full_root_button_css(modal_controls[0])
    req = _final_request().model_copy(update={
        "advance_review_ref": cleanup._advance_review_ref(
            reviewed, _final_request().settings_shape_ref,
            _final_request().modal_shape_ref, identity_ref, 0, css,
        ),
    })
    original_ref, _ = cleanup._private_advance_shape_store(
        reviewed, req.modal_shape_ref, identity_ref, req.advance_review_ref,
        modal_controls, cleanup._PNG_SIGNATURE + b"prerender", 0, css,
    )
    req = req.model_copy(update={"advance_shape_ref": original_ref})
    calls = []

    async def current(_job_id, _req):
        return reviewed

    async def bound(_reviewed):
        calls.append("bound")

    class Driver:
        pass

    async def adopt(_session, _persona):
        return Driver()

    async def settled(_reviewed, _driver):
        calls.append("settled")
        return _final_controls(), cleanup._PNG_SIGNATURE + b"settled-form"

    monkeypatch.setattr(cleanup, "_current_review", current)
    monkeypatch.setattr(cleanup, "_saved_settings_shape", lambda *_args: modal_controls)
    monkeypatch.setattr(cleanup, "_saved_modal_shape", lambda *_args: modal_controls)
    monkeypatch.setattr(cleanup, "_identity_recheck_result", lambda *_args: identity_ref)
    monkeypatch.setattr(cleanup, "_advance_claim_lineage", lambda *_args: {
        "continue_index": 0, "continue_css": css,
    })
    monkeypatch.setattr(cleanup, "_exact_settings_window", bound)
    monkeypatch.setattr(cleanup.GhostNativeDriver, "from_pending_window", adopt)
    monkeypatch.setattr(cleanup, "_settled_final_form_observation", settled)
    result = await cleanup.settle_doppler_workspace_final_form_endpoint(
        OWNER_JOB, req, True,
    )
    assert calls == ["bound", "settled"]
    assert result["continue_clicked_again"] is False
    assert result["final_confirmation_submitted"] is False
    assert result["advance_shape_ref"] != original_ref
    final_req = req.model_copy(update={"advance_shape_ref": result["advance_shape_ref"]})
    assert cleanup._saved_advance_shape(
        reviewed, final_req, modal_controls, identity_ref,
    ) == _final_controls()


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["claim", "original_controls"])
async def test_advance_settle_refuses_unbound_or_already_changed_shape(
    monkeypatch, failure,
):
    req = _final_request()
    reviewed = _final_reviewed()
    modal_controls = (_continue_control(),)
    calls = []

    async def current(_job_id, _req):
        return reviewed

    def lineage(*_args):
        calls.append("claim")
        raise ValueError("spent claim changed")

    monkeypatch.setattr(cleanup, "_current_review", current)
    monkeypatch.setattr(cleanup, "_saved_settings_shape", lambda *_args: modal_controls)
    monkeypatch.setattr(cleanup, "_saved_modal_shape", lambda *_args: modal_controls)
    monkeypatch.setattr(cleanup, "_identity_recheck_result", lambda *_args: "identity")
    monkeypatch.setattr(cleanup, "_saved_advance_shape", lambda *_args: (
        modal_controls if failure == "claim" else _final_controls()
    ))
    monkeypatch.setattr(cleanup, "_advance_claim_lineage", lineage)
    with pytest.raises(HTTPException) as exc:
        await cleanup.settle_doppler_workspace_final_form_endpoint(
            OWNER_JOB, req, True,
        )
    assert exc.value.status_code == 409
    assert calls == (["claim"] if failure == "claim" else [])


def _final_controls(*, filled=False):
    def control(tag, input_type, index, *, disabled=False, submitter=False):
        return {
            "tag": tag, "input_type": input_type, "visible": True,
            "disabled": disabled, "submitter": submitter,
            "form_method": "post", "destination": "same_origin",
            "sensitive_form": False, "scripted_handler": False,
            "locator_truncated": True,
            "locator": [
                {"tag": "body", "sibling_index": 2},
                {"tag": "form", "sibling_index": 1},
                {"tag": "div", "sibling_index": index},
                {"tag": tag, "sibling_index": 1},
            ],
        }
    return (
        control("input", "text", 1),
        control("textarea", "", 2),
        control("input", "checkbox", 3),
        control("button", "", 4),
        control("button", "", 5, disabled=not filled, submitter=True),
    )


def _final_reviewed():
    return replace(
        _review(), active_session_ref="h1_doppler_owned_session:" + "a" * 64,
    )


def _final_request(*, stage="review"):
    fields = {
        "peer_job_id": PEER_JOB, "capture_envelope_id": CAPTURE_ID,
        "capture_receipt_id": RECEIPT_ID, "active_session_ref":
        "h1_doppler_owned_session:" + "a" * 64,
        "review_ref": REVIEW,
        "settings_shape_ref": "h1_doppler_workspace_cleanup_shape:" + "b" * 64,
        "modal_shape_ref": "h1_doppler_workspace_cleanup_modal_shape:" + "c" * 64,
        "identity_recheck_envelope_id": "1" * 32,
        "advance_review_ref": "h1_doppler_workspace_cleanup_advance_review:" + "d" * 64,
        "envelope_id": "2" * 32,
        "advance_shape_ref": "h1_doppler_workspace_cleanup_advance_shape:" + "e" * 64,
    }
    if stage == "review":
        return cleanup.WorkspaceCleanupFinalReviewRequest(**fields)
    fields.update({
        "form_ref": "h1_doppler_workspace_cleanup_final_form:" + "f" * 64,
        "fill_envelope_id": "3" * 32,
    })
    if stage == "fill":
        return cleanup.WorkspaceCleanupFinalFillRequest(**fields)
    fields.update({
        "fill_ref": "h1_doppler_workspace_cleanup_final_fill:" + "4" * 64,
        "delete_envelope_id": "5" * 32,
        "approved_workspace_name": "Owned Legacy",
        "confirm_permanent_workspace_deletion": True,
        "confirm_account_must_remain": True,
    })
    return cleanup.WorkspaceCleanupFinalDeleteRequest(**fields)


def test_final_form_selectors_bind_one_contiguous_form_and_disabled_submit():
    controls = _final_controls()
    selectors = cleanup._final_form_selectors(controls, filled=False)
    assert selectors["name"].startswith(cleanup._FINAL_FORM + " > div:nth-child(1)")
    assert selectors["submit"].endswith("button:nth-child(1)")
    with pytest.raises(ValueError, match="control changed"):
        cleanup._final_form_selectors(_final_controls(filled=True), filled=False)
    with pytest.raises(ValueError, match="textarea changed"):
        cleanup._final_form_selectors(controls + (controls[1],), filled=False)
    changed = list(controls)
    changed[0] = {**changed[0], "input_type": "password"}
    with pytest.raises(ValueError, match="control changed"):
        cleanup._final_form_selectors(tuple(changed), filled=False)
    changed = list(controls)
    changed[2] = {**changed[2], "destination": "external_origin"}
    with pytest.raises(ValueError, match="control changed"):
        cleanup._final_form_selectors(tuple(changed), filled=False)


@pytest.mark.asyncio
async def test_final_form_descriptor_requires_positive_unchecked_checkbox():
    reviewed = _final_reviewed()
    selectors = cleanup._final_form_selectors(_final_controls(), filled=False)
    fields = {
        (cleanup._FINAL_FORM, "attr:method"): "post",
        (cleanup._FINAL_FORM, "attr:action"): "",
        (selectors["name"], "attr:type"): "text",
        (selectors["name"], "attr:placeholder"): reviewed.workspace_name,
        (selectors["reason"], "attr:placeholder"): "I no longer need Doppler.",
        (selectors["account_checkbox"] + ":not(:checked)", "attr:type"): "checkbox",
        (selectors["cancel"], "text"): "Cancel",
        (selectors["submit"], "text"): "Delete Workplace",
    }
    class Driver:
        async def extract(self, selector, mode):
            return fields.get((selector["value"], mode), "")
    descriptor, action = await cleanup._native_final_form(Driver(), reviewed, selectors)
    assert descriptor["method"] == "post"
    assert action == reviewed.settings_url
    fields[(selectors["account_checkbox"] + ":not(:checked)", "attr:type")] = ""
    with pytest.raises(cleanup._FinalFormDescriptorError, match="descriptor changed") as exc:
        await cleanup._native_final_form(Driver(), reviewed, selectors)
    assert exc.value.code == "checkbox_unchecked"
    fields[(selectors["account_checkbox"] + ":not(:checked)", "attr:type")] = "checkbox"
    fields[(selectors["name"], "attr:type")] = ""
    descriptor, _ = await cleanup._native_final_form(Driver(), reviewed, selectors)
    assert descriptor["name_type"] == ""
    for unexpected_type in ("password", "search"):
        fields[(selectors["name"], "attr:type")] = unexpected_type
        with pytest.raises(cleanup._FinalFormDescriptorError) as exc:
            await cleanup._native_final_form(Driver(), reviewed, selectors)
        assert exc.value.code == "name_type"
    fields[(selectors["name"], "attr:type")] = "text"
    fields[(cleanup._FINAL_FORM, "attr:action")] = "/account/delete"
    with pytest.raises(cleanup._FinalFormDescriptorError, match="action changed") as exc:
        await cleanup._native_final_form(Driver(), reviewed, selectors)
    assert exc.value.code == "action_url"


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [
    None, "checked", "screenshot_drift", "wrong_url", "catalog_cap", "timeout",
])
async def test_settled_final_form_requires_stable_controls_unchecked_box_and_url(
    monkeypatch, failure,
):
    reviewed = _final_reviewed()
    final_controls = _final_controls()
    selectors = cleanup._final_form_selectors(final_controls, filled=False)
    fields = {
        (cleanup._FINAL_FORM, "attr:method"): "post",
        (cleanup._FINAL_FORM, "attr:action"): "",
        (selectors["name"], "attr:type"): "text",
        (selectors["name"], "attr:placeholder"): reviewed.workspace_name,
        (selectors["reason"], "attr:placeholder"): "I no longer need Doppler.",
        (selectors["account_checkbox"] + ":not(:checked)", "attr:type"):
            "" if failure == "checked" else "checkbox",
        (selectors["cancel"], "text"): "Cancel",
        (selectors["submit"], "text"): "Delete Workplace",
    }
    calls = []
    state = {"controls": 0}

    async def controls(_persona):
        state["controls"] += 1
        calls.append("controls")
        if failure == "timeout":
            raise TimeoutError
        if failure == "catalog_cap":
            return final_controls + tuple({"tag": "button"} for _ in range(251))
        if state["controls"] == 1:
            return (_continue_control(),)
        if failure == "screenshot_drift" and state["controls"] >= 4:
            return final_controls + ({"tag": "button", "visible": True},)
        return final_controls

    async def bound(_reviewed):
        calls.append("bound")

    async def no_sleep(_seconds):
        return None

    class Driver:
        async def current_url(self):
            return reviewed.settings_url if failure != "wrong_url" else ORIGIN + "/login"

        async def extract(self, selector, mode):
            return fields.get((selector["value"], mode), "")

        async def screenshot(self):
            calls.append("screenshot")
            return cleanup._PNG_SIGNATURE + b"final-form"

    monkeypatch.setattr(cleanup, "_exact_settings_window", bound)
    monkeypatch.setattr(cleanup, "_persona_interaction_controls", controls)
    monkeypatch.setattr(cleanup.asyncio, "sleep", no_sleep)
    if failure is None:
        observed, png = await cleanup._settled_final_form_observation(
            reviewed, Driver(),
        )
        assert observed == final_controls
        assert png == cleanup._PNG_SIGNATURE + b"final-form"
        assert calls.count("controls") == 4
        assert calls.count("screenshot") == 1
    else:
        with pytest.raises(cleanup._FinalFormSettleError) as exc:
            await cleanup._settled_final_form_observation(reviewed, Driver())
        assert exc.value.code == {
            "checked": "descriptor_mismatch",
            "screenshot_drift": "catalog_changed_after_capture",
            "wrong_url": "url_changed",
            "catalog_cap": "catalog_capped",
            "timeout": "observation_timeout",
        }[failure]
        if failure == "checked":
            assert exc.value.last_code == "checkbox_unchecked"
        assert calls.count("screenshot") == (
            1 if failure in {"checked", "screenshot_drift"} else 0
        )


def test_final_envelope_requires_exact_zero_account_authority():
    reviewed = _final_reviewed()
    req = _final_request()
    identity_ref = "h1_doppler_owned_session_proof:" + "6" * 64
    form_ref = "h1_doppler_workspace_cleanup_final_form:" + "f" * 64
    basis = " ".join((
        MARKER, REVIEW, RECEIPT_ID, req.settings_shape_ref,
        req.modal_shape_ref, req.advance_review_ref, req.advance_shape_ref,
        identity_ref, form_ref, cleanup._FINAL_FILL_FLOW_REF,
    ))
    valid = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=basis,
        allowed_workflows=[cleanup._FINAL_FILL_WORKFLOW_PREFIX + form_ref],
        disclosure_attestation=True, max_accounts_per_service=0,
    )
    assert cleanup._final_envelope(
        valid.envelope_id, reviewed, req, identity_ref, form_ref,
    ) == valid
    wrong = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=basis,
        allowed_workflows=[cleanup._FINAL_FILL_WORKFLOW_PREFIX + form_ref],
        disclosure_attestation=True, max_accounts_per_service=1,
    )
    with pytest.raises(ValueError, match="envelope invalid"):
        cleanup._final_envelope(wrong.envelope_id, reviewed, req, identity_ref, form_ref)


def test_final_claim_is_private_one_use_and_contains_no_form_values():
    reviewed = _final_reviewed()
    req = _final_request(stage="fill")
    envelope = SimpleNamespace(envelope_id="3" * 32, attestation_signature="signed")
    cleanup._claim_final_once(
        reviewed, stage="fill", req=req, form_ref=req.form_ref,
        envelope=envelope,
    )
    root = cleanup._vault_dir().parent / "h1_doppler_workspace_final_fill_claims"
    path = cleanup._session_claim_path(root, reviewed)
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert "Owned Legacy" not in path.read_text()
    assert cleanup._FINAL_REASON not in path.read_text()
    with pytest.raises(FileExistsError):
        cleanup._claim_final_once(
            reviewed, stage="fill", req=req, form_ref=req.form_ref,
            envelope=envelope,
        )


def test_final_delete_claim_spends_owned_workspace_across_recovered_sessions():
    reviewed = _final_reviewed()
    req = _final_request(stage="delete")
    envelope = SimpleNamespace(envelope_id="5" * 32, attestation_signature="signed")
    cleanup._claim_final_once(
        reviewed, stage="delete", req=req, form_ref=req.form_ref,
        fill_ref=req.fill_ref, envelope=envelope,
    )
    root = cleanup._vault_dir().parent / "h1_doppler_workspace_final_delete_claims"
    paths = list(root.glob("*.json"))
    assert len(paths) == 1
    assert paths[0].name == f"job-{OWNER_JOB}-workspace-1234567890abcdef1234.json"
    assert os.stat(paths[0]).st_mode & 0o777 == 0o600
    second_session = "h1_doppler_owned_session:" + "b" * 64
    recovered_again = replace(
        reviewed, native_session_id="new-native-session",
        active_session_ref=second_session,
    )
    second_req = req.model_copy(update={"active_session_ref": second_session})
    with pytest.raises(FileExistsError):
        cleanup._claim_final_once(
            recovered_again, stage="delete", req=second_req,
            form_ref=second_req.form_ref, fill_ref=second_req.fill_ref,
            envelope=envelope,
        )
    assert len(list(root.glob("*.json"))) == 1


def test_saved_final_form_shape_binds_continue_identity_and_private_png():
    reviewed = _final_reviewed()
    req = _final_request()
    identity_ref = "h1_doppler_owned_session_proof:" + "6" * 64
    modal_controls = (_continue_control(),)
    css = cleanup._full_root_button_css(modal_controls[0])
    advance_ref = cleanup._advance_review_ref(
        reviewed, req.settings_shape_ref, req.modal_shape_ref,
        identity_ref, 0, css,
    )
    req = req.model_copy(update={"advance_review_ref": advance_ref})
    controls = _final_controls()
    shape_ref, png_path = cleanup._private_advance_shape_store(
        reviewed, req.modal_shape_ref, identity_ref, advance_ref,
        controls, cleanup._PNG_SIGNATURE + b"final-form", 0, css,
    )
    req = req.model_copy(update={"advance_shape_ref": shape_ref})
    assert cleanup._saved_advance_shape(
        reviewed, req, modal_controls, identity_ref,
    ) == controls
    png_path.write_bytes(cleanup._PNG_SIGNATURE + b"tampered")
    with pytest.raises(ValueError, match="screenshot changed"):
        cleanup._saved_advance_shape(reviewed, req, modal_controls, identity_ref)


def test_advance_settle_lineage_requires_signed_spent_continue_claim():
    reviewed = _final_reviewed()
    req = _final_request()
    identity_ref = "h1_doppler_owned_session_proof:" + "6" * 64
    modal_controls = (_continue_control(),)
    css = cleanup._full_root_button_css(modal_controls[0])
    advance_ref = cleanup._advance_review_ref(
        reviewed, req.settings_shape_ref, req.modal_shape_ref,
        identity_ref, 0, css,
    )
    envelope = create_envelope(
        researcher_identity=reviewed.username, target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=" ".join((
            MARKER, REVIEW, RECEIPT_ID, cleanup._ADVANCE_FLOW_REF,
            req.modal_shape_ref, identity_ref, advance_ref,
        )),
        allowed_workflows=[cleanup._ADVANCE_WORKFLOW_PREFIX + advance_ref],
        disclosure_attestation=True, max_accounts_per_service=0,
    )
    shape_ref, _ = cleanup._private_advance_shape_store(
        reviewed, req.modal_shape_ref, identity_ref, advance_ref,
        modal_controls, cleanup._PNG_SIGNATURE + b"prerender", 0, css,
    )
    req = req.model_copy(update={
        "advance_review_ref": advance_ref,
        "advance_shape_ref": shape_ref,
        "envelope_id": envelope.envelope_id,
    })
    cleanup._claim_advance_once(
        reviewed, req.modal_shape_ref, identity_ref, advance_ref, envelope,
    )
    assert cleanup._advance_claim_lineage(
        reviewed, req, identity_ref,
    )["continue_css"] == css
    claim_path = cleanup._session_claim_path(
        cleanup._vault_dir().parent / "h1_doppler_workspace_advance_claims",
        reviewed,
    )
    claim = json.loads(claim_path.read_text())
    claim["envelope_signature"] = "tampered"
    claim_path.write_text(json.dumps(claim))
    with pytest.raises(ValueError, match="Continue lineage changed"):
        cleanup._advance_claim_lineage(reviewed, req, identity_ref)


def test_saved_filled_form_rejects_tampered_screenshot():
    reviewed = _final_reviewed()
    req = _final_request(stage="delete")
    identity_ref = "h1_doppler_owned_session_proof:" + "6" * 64
    action = reviewed.settings_url
    fill_req = cleanup.WorkspaceCleanupFinalFillRequest.model_validate(
        req.model_dump(exclude={
            "fill_ref", "delete_envelope_id", "approved_workspace_name",
            "confirm_permanent_workspace_deletion", "confirm_account_must_remain",
        }),
    )
    basis = " ".join((
        MARKER, REVIEW, RECEIPT_ID, req.settings_shape_ref,
        req.modal_shape_ref, req.advance_review_ref, req.advance_shape_ref,
        identity_ref, req.form_ref, cleanup._FINAL_FILL_FLOW_REF,
    ))
    envelope = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN], authorization_basis=basis,
        allowed_workflows=[cleanup._FINAL_FILL_WORKFLOW_PREFIX + req.form_ref],
        disclosure_attestation=True, max_accounts_per_service=0,
    )
    fill_req = fill_req.model_copy(update={"fill_envelope_id": envelope.envelope_id})
    req = req.model_copy(update={"fill_envelope_id": envelope.envelope_id})
    cleanup._claim_final_once(
        reviewed, stage="fill", req=fill_req, form_ref=req.form_ref,
        envelope=envelope,
    )
    fill_ref, png_path = cleanup._private_final_fill_store(
        reviewed, fill_req, identity_ref, action,
        _final_controls(filled=True), cleanup._PNG_SIGNATURE + b"filled",
    )
    req = req.model_copy(update={"fill_ref": fill_ref})
    assert cleanup._saved_final_fill(
        reviewed, req, identity_ref, action,
    ) == _final_controls(filled=True)
    png_path.write_bytes(cleanup._PNG_SIGNATURE + b"tampered")
    with pytest.raises(ValueError, match="screenshot changed"):
        cleanup._saved_final_fill(reviewed, req, identity_ref, action)


def _mock_final_flow(
    monkeypatch, tmp_path, *, stage, denied=False,
    duplicate_claim=False, changed_after_claim=False,
):
    reviewed = _final_reviewed()
    request = _final_request(stage=stage)
    before = _final_controls()
    after = _final_controls(filled=True)
    selectors = cleanup._final_form_selectors(before, filled=False)
    descriptor = {"method": "post"}
    action = reviewed.settings_url
    form_ref = "h1_doppler_workspace_cleanup_final_form:" + "f" * 64
    identity_ref = "h1_doppler_owned_session_proof:" + "6" * 64
    calls = []
    state = {"filled": False, "claimed": False}

    class Driver:
        async def fill(self, selector, value):
            calls.append("fill")
            assert value in {reviewed.workspace_name, cleanup._FINAL_REASON}
            if value == cleanup._FINAL_REASON:
                state["filled"] = True
        async def wait_for(self, _selector, _timeout):
            calls.append("ready")
        async def extract(self, selector, mode):
            if mode == "value":
                if changed_after_claim and state["claimed"]:
                    return "changed"
                return reviewed.workspace_name if selector["value"] == selectors["name"] else cleanup._FINAL_REASON
            return ""
        async def current_url(self):
            return reviewed.settings_url
        async def click(self, _selector):
            calls.append("click")
        async def screenshot(self):
            calls.append("screenshot")
            return cleanup._PNG_SIGNATURE + b"final"

    driver = Driver()
    async def context(_job_id, _request):
        calls.append("context")
        return reviewed, before, identity_ref, driver, selectors, descriptor, action, form_ref
    async def controls(_persona):
        return after if state["filled"] or stage == "delete" else before
    async def native_form(_driver, _reviewed, _selectors):
        calls.append("checkbox_checked")
        return descriptor, action
    async def exact(_reviewed):
        calls.append("bound")
    async def admission(_reviewed, _action, _envelope):
        calls.append("scope")
        if denied:
            raise ValueError("out of scope")
    def claim(*_args, **_kwargs):
        calls.append("claim")
        if duplicate_claim:
            raise FileExistsError("spent")
        state["claimed"] = True
    def fill_store(*_args):
        calls.append("store")
        return "h1_doppler_workspace_cleanup_final_fill:" + "4" * 64, Path(tmp_path / "filled.png")
    monkeypatch.setattr(cleanup, "_final_context", context)
    monkeypatch.setattr(cleanup, "_persona_interaction_controls", controls)
    monkeypatch.setattr(cleanup, "_native_final_form", native_form)
    monkeypatch.setattr(cleanup, "_exact_settings_window", exact)
    monkeypatch.setattr(cleanup, "_final_envelope", lambda *_args, **_kw: SimpleNamespace(
        envelope_id="3" * 32, attestation_signature="signed",
    ))
    monkeypatch.setattr(cleanup, "_current_final_action_admission", admission)
    monkeypatch.setattr(cleanup, "_claim_final_once", claim)
    monkeypatch.setattr(cleanup, "_private_final_fill_store", fill_store)
    monkeypatch.setattr(cleanup, "_saved_final_fill", lambda *_args: after)
    return request, calls


@pytest.mark.asyncio
async def test_final_fill_claims_before_fields_and_never_clicks(monkeypatch, tmp_path):
    req, calls = _mock_final_flow(monkeypatch, tmp_path, stage="fill")
    result = await cleanup.fill_doppler_final_workspace_form_once_endpoint(
        OWNER_JOB, req, True,
    )
    assert calls.index("scope") < calls.index("claim") < calls.index("fill")
    assert calls.count("fill") == 2 and "click" not in calls
    assert result["final_confirmation_submitted"] is False
    assert result["workspace_cleanup_closed"] is False


@pytest.mark.asyncio
async def test_final_fill_scope_denial_stops_before_any_field(monkeypatch, tmp_path):
    req, calls = _mock_final_flow(monkeypatch, tmp_path, stage="fill", denied=True)
    with pytest.raises(HTTPException) as exc:
        await cleanup.fill_doppler_final_workspace_form_once_endpoint(OWNER_JOB, req, True)
    assert exc.value.status_code == 409
    assert "claim" not in calls and "fill" not in calls and "click" not in calls


@pytest.mark.asyncio
async def test_final_delete_requires_explicit_name_and_approval_before_click(monkeypatch, tmp_path):
    req, calls = _mock_final_flow(monkeypatch, tmp_path, stage="delete")
    changed = req.model_copy(update={"confirm_permanent_workspace_deletion": False})
    with pytest.raises(HTTPException) as exc:
        await cleanup.delete_doppler_owned_workspace_once_endpoint(OWNER_JOB, changed, True)
    assert exc.value.status_code == 409 and "click" not in calls
    changed = req.model_copy(update={"approved_workspace_name": "Other Workplace"})
    with pytest.raises(HTTPException):
        await cleanup.delete_doppler_owned_workspace_once_endpoint(OWNER_JOB, changed, True)
    assert "claim" not in calls
    result = await cleanup.delete_doppler_owned_workspace_once_endpoint(OWNER_JOB, req, True)
    assert calls.index("scope") < calls.index("claim") < calls.index("click")
    assert calls.count("click") == 1
    assert result["state"] == "submitted_verification_pending"
    assert result["workspace_deletion_confirmed"] is False
    assert result["workspace_cleanup_closed"] is False
    assert result["account_deletion_requested"] is False


@pytest.mark.asyncio
async def test_final_delete_checked_account_box_stops_before_click(monkeypatch, tmp_path):
    req, calls = _mock_final_flow(monkeypatch, tmp_path, stage="delete")
    async def checked(*_args):
        raise ValueError("checkbox checked")
    monkeypatch.setattr(cleanup, "_native_final_form", checked)
    with pytest.raises(HTTPException) as exc:
        await cleanup.delete_doppler_owned_workspace_once_endpoint(OWNER_JOB, req, True)
    assert exc.value.status_code == 409 and "click" not in calls


@pytest.mark.asyncio
@pytest.mark.parametrize("duplicate_claim,changed_after_claim", [
    (True, False), (False, True),
])
async def test_final_delete_stops_before_click_on_spent_claim_or_value_change(
    monkeypatch, tmp_path, duplicate_claim, changed_after_claim,
):
    req, calls = _mock_final_flow(
        monkeypatch, tmp_path, stage="delete",
        duplicate_claim=duplicate_claim,
        changed_after_claim=changed_after_claim,
    )
    with pytest.raises(HTTPException) as exc:
        await cleanup.delete_doppler_owned_workspace_once_endpoint(OWNER_JOB, req, True)
    assert exc.value.status_code == 409
    assert "claim" in calls and "click" not in calls
