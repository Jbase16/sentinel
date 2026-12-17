"""Focused contracts for post-restart owned Doppler session recovery."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import replace
from datetime import datetime, timezone
from types import SimpleNamespace
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi import HTTPException

from core.server.routers import h1_doppler_owned_session_recovery as recovery
from core.server.routers import h1_doppler_workspace_cleanup as cleanup


JOB = "1" * 32
PERSONA = "2" * 32
PENDING = "3" * 32
SESSION = "h1_doppler_owned_session:" + "4" * 64
SHAPE = "h1_doppler_login_shape:" + "5" * 64
MARKER = "h1-current-review:" + "6" * 64
NEW_MARKER = "h1-current-review:" + "f" * 64
URL = "https://dashboard.doppler.com/workplace/1234567890abcdef1234/getting-started"


@pytest.fixture
def private_root(tmp_path, monkeypatch):
    personas = tmp_path / "personas"
    personas.mkdir(mode=0o700)
    monkeypatch.setattr(recovery, "_vault_dir", lambda: personas)
    return tmp_path / "h1_doppler_owned_session_recovery"


def _context():
    admitted = SimpleNamespace(allows=lambda url: url in {recovery._LOGIN_URL, URL})
    snapshot = SimpleNamespace(
        required_basis_marker=MARKER, review_digest="digest",
        admit=lambda _envelope: admitted,
    )
    return recovery._Context(
        receipt={
            "job_id": JOB, "persona_id": PERSONA,
            "verified_account_record_id": "7" * 32,
            "verification_identity_url": URL,
            "review_marker": MARKER,
        },
        persona=SimpleNamespace(email="owned@example.test", password="synthetic-password"),
        username="researcher", login=snapshot, identity=snapshot,
        review_ref="h1_doppler_owned_session_review:" + "8" * 64,
    )


def _envelope(context, workflow):
    return SimpleNamespace(
        signature_is_valid=lambda: True,
        researcher_identity=context.username,
        target_handle="doppler", authorized_origins=[recovery._ORIGIN],
        allowed_workflows=[workflow], max_accounts_per_service=0,
        provisioned_persona_ids_by_origin={}, signup_persona_ids_by_origin={},
        signup_recipe_ids_by_origin={}, signup_recipe_ids_by_origin_and_persona={},
        h1_capture_urls_by_origin_and_persona={},
        authorization_basis=f"{context.review_ref} {MARKER} {SESSION} {SHAPE}",
        attestation_signature="signed", envelope_id="9" * 32,
        authorize_action=lambda **_kw: None,
    )


def _pending(context):
    return {
        "version": 2, "session_ref": SESSION, "job_id": JOB,
        "persona_id": PERSONA, "pending_window_id": PENDING,
        "native_session_id": "native-new", "review_ref": context.review_ref,
        "review_marker": MARKER, "start_envelope_id": "9" * 32,
        "start_envelope_signature": "signed", "started_at": 100.0,
        "challenge_resource_profile": recovery.RECAPTCHA_V3_SIGNUP_PROFILE,
        "challenge_page_url": recovery._LOGIN_URL,
        "recaptcha_script_present": True,
        "recaptcha_execute_present": True,
    }


def _abandon_context(private_root, monkeypatch):
    context = _context()
    pending = {**_pending(context), "started_at": time.time() - 1}
    recovery._write_once(recovery._pending_path(SESSION), pending, max_bytes=8192)
    monkeypatch.setattr(recovery, "_context", lambda _job: context)
    monkeypatch.setattr(recovery, "_pending", lambda _ref: (pending, context))

    def envelope(envelope_id, _context, workflow, *basis):
        assert workflow in {
            recovery._ABANDON_PREFIX + SESSION,
            recovery._START_PREFIX + context.review_ref,
        }
        assert basis == ((SESSION,) if workflow.startswith(recovery._ABANDON_PREFIX) else ())
        return SimpleNamespace(
            envelope_id=envelope_id, attestation_signature="signed-" + envelope_id,
        )

    monkeypatch.setattr(recovery, "_envelope", envelope)
    request = recovery.RecoveryAbandonRequest(
        session_ref=SESSION, envelope_id="a" * 32,
    )
    return pending, context, request


def test_start_envelope_requires_zero_accounts_and_exact_workflow(monkeypatch):
    context = _context()
    envelope = _envelope(context, recovery._START_PREFIX + context.review_ref)
    monkeypatch.setattr(recovery, "get_envelope", lambda _id: envelope)
    assert recovery._envelope(
        envelope.envelope_id, context,
        recovery._START_PREFIX + context.review_ref,
    ) is envelope
    with pytest.raises(ValueError, match="envelope invalid"):
        recovery._envelope(
            envelope.envelope_id, context,
            recovery._EMAIL_STAGE_PREFIX + "h1_doppler_login_form:" + "a" * 64,
        )
    envelope.max_accounts_per_service = 1
    with pytest.raises(ValueError, match="envelope invalid"):
        recovery._envelope(
            envelope.envelope_id, context,
            recovery._START_PREFIX + context.review_ref,
        )


@pytest.mark.parametrize("current_marker,mandatory_header,current_username,accepted", [
    (MARKER, False, "researcher", True),
    (NEW_MARKER, False, "researcher", True),
    (NEW_MARKER, True, "researcher", False),
    (NEW_MARKER, False, "different-researcher", False),
])
def test_review_reuses_verified_account_only_under_current_scope(
    monkeypatch, current_marker, mandatory_header, current_username, accepted,
):
    verified = {
        "job_id": JOB, "persona_id": PERSONA,
        "target_handle": "doppler", "target_origin": recovery._ORIGIN,
        "verification_auth_mode": "doppler_hydration_cookie",
        "verification_email_pointer": recovery._POINTER,
        "verification_identity_url": URL,
        "verified_account_record_id": "7" * 32,
        "identity_capsule_sha256": "historical-sha",
        "review_marker": MARKER,
        "envelope_id": "e" * 32,
    }
    monkeypatch.setattr(recovery, "load_verified_h1_receipt", lambda _job: verified)
    monkeypatch.setattr(recovery, "get_envelope", lambda _id: SimpleNamespace(
        signature_is_valid=lambda: True, researcher_identity="researcher",
    ))
    monkeypatch.setattr(cleanup, "_owned_obligation", lambda *_args: ("Owned Test", URL))
    monkeypatch.setattr(recovery, "PersonaVault", lambda: SimpleNamespace(
        get_persona=lambda _id: SimpleNamespace(email="owned@example.test"),
    ))
    monkeypatch.setattr(recovery, "HackerOneClient", lambda: SimpleNamespace(
        credential_username=lambda: current_username,
    ))
    monkeypatch.setattr(recovery, "required_per_request_header", lambda *_args, **_kw: (
        "X-Required" if mandatory_header else None
    ))
    monkeypatch.setattr(recovery, "fetch_h1_active_snapshot", lambda _client, *, handle, target_url: SimpleNamespace(
        target_origin=recovery._ORIGIN, target_url=target_url,
        review_digest="digest", required_basis_marker=current_marker,
        program=SimpleNamespace(policy={}),
    ))
    if accepted:
        assert recovery._context(JOB).review_ref.startswith(
            "h1_doppler_owned_session_review:",
        )
    else:
        with pytest.raises(ValueError, match=(
            "researcher identity changed" if current_username != "researcher"
            else "current H1 admission changed"
        )):
            recovery._context(JOB)


@pytest.mark.asyncio
async def test_start_retains_only_pending_window_and_no_signup(private_root, monkeypatch):
    context = _context()
    monkeypatch.setattr(recovery, "_context", lambda _job: context)
    monkeypatch.setattr(recovery, "_envelope", lambda *_args: _envelope(
        context, recovery._START_PREFIX + context.review_ref,
    ))
    async def missing(_persona):
        raise recovery.PersonaWindowUnavailable("missing")
    monkeypatch.setattr(recovery, "persona_session_binding", missing)
    calls = []

    class Driver:
        session_id = "native-new"
        async def restrict_to_origins(self, origins, *, lockdown_mode,
                                      challenge_resource_profile, challenge_page_url):
            calls.append(("restrict", origins, lockdown_mode,
                          challenge_resource_profile, challenge_page_url))
        def set_h1_research_username(self, username):
            calls.append(("researcher", username))
        async def navigate(self, url):
            calls.append(("navigate", url))
        async def current_url(self):
            return recovery._LOGIN_URL
        async def h1_signup_readiness_snapshot(self, page_url):
            calls.append(("readiness", page_url))
            return {"form_count": 1, "input_count": 4,
                    "recaptcha_script_present": True,
                    "recaptcha_execute_present": True}
        async def retain_for_persona(self, persona_id, *, pending_verification):
            calls.append(("retain", persona_id, pending_verification))
        async def close(self):
            calls.append(("close",))

    async def launch(**_kwargs):
        return Driver()
    monkeypatch.setattr(recovery.GhostNativeDriver, "launch", launch)
    req = recovery.RecoveryStartRequest(
        review_ref=context.review_ref, envelope_id="9" * 32,
    )
    result = await recovery.start_doppler_owned_session_recovery(JOB, req, True)
    assert result["state"] == "pending_identity"
    assert result["account_created"] is False
    assert calls[0] == (
        "restrict", [recovery._ORIGIN], True,
        recovery.RECAPTCHA_V3_SIGNUP_PROFILE, recovery._LOGIN_URL,
    )
    assert calls[2] == ("navigate", recovery._LOGIN_URL)
    assert calls[3] == ("readiness", recovery._LOGIN_URL)
    assert calls[4][0] == "retain" and calls[4][2] is True
    assert (private_root / f"pending-{result['session_ref'].split(':', 1)[1]}.json").exists()
    assert (private_root / f"pending-{result['session_ref'].split(':', 1)[1]}.json").stat().st_mode & 0o777 == 0o600
    persisted = json.loads((private_root / f"pending-{result['session_ref'].split(':', 1)[1]}.json").read_text())
    assert persisted["version"] == 2
    assert persisted["challenge_page_url"] == recovery._LOGIN_URL
    assert persisted["recaptcha_execute_present"] is True
    assert recovery._pending(result["session_ref"])[0] == persisted
    assert (private_root / f"start-claim-{'9' * 32}.json").exists()
    with pytest.raises(HTTPException) as exc:
        await recovery.start_doppler_owned_session_recovery(JOB, req, True)
    assert exc.value.status_code == 409
    assert [call for call in calls if call[0] == "navigate"] == [
        ("navigate", recovery._LOGIN_URL),
    ]


@pytest.mark.parametrize("raw,ready", [
    ({"form_count": 1, "input_count": 4,
      "recaptcha_script_present": True, "recaptcha_execute_present": True}, True),
    ({"form_count": 1, "input_count": 4,
      "recaptcha_script_present": True, "recaptcha_execute_present": False}, False),
    ({"form_count": 0, "input_count": 0,
      "recaptcha_script_present": False, "recaptcha_execute_present": False}, False),
])
def test_login_recaptcha_readiness_requires_executable_challenge(raw, ready):
    assert recovery._login_recaptcha_ready(raw) is ready
    with pytest.raises(ValueError, match="readiness result invalid"):
        recovery._login_recaptcha_ready({**raw, "recaptcha_execute_present": "yes"})


@pytest.mark.asyncio
async def test_start_refuses_unready_recaptcha_before_retaining_window(
    private_root, monkeypatch,
):
    context = _context()
    monkeypatch.setattr(recovery, "_context", lambda _job: context)
    monkeypatch.setattr(recovery, "_envelope", lambda *_args: _envelope(
        context, recovery._START_PREFIX + context.review_ref,
    ))
    async def missing(_persona):
        raise recovery.PersonaWindowUnavailable("missing")
    monkeypatch.setattr(recovery, "persona_session_binding", missing)
    monkeypatch.setattr(recovery.asyncio, "sleep", lambda _seconds: _async(None))
    calls = []

    class Driver:
        session_id = "native-new"
        async def restrict_to_origins(self, origins, **kwargs):
            calls.append(("restrict", origins, kwargs))
        def set_h1_research_username(self, username):
            calls.append(("researcher", username))
        async def navigate(self, url):
            calls.append(("navigate", url))
        async def current_url(self):
            return recovery._LOGIN_URL
        async def h1_signup_readiness_snapshot(self, page_url):
            calls.append(("readiness", page_url))
            return {"form_count": 1, "input_count": 4,
                    "recaptcha_script_present": True,
                    "recaptcha_execute_present": False}
        async def retain_for_persona(self, *_args, **_kwargs):
            calls.append(("retain",))
        async def close(self):
            calls.append(("close",))

    monkeypatch.setattr(recovery.GhostNativeDriver, "launch", lambda **_kw: _async(Driver()))
    request = recovery.RecoveryStartRequest(
        review_ref=context.review_ref, envelope_id="9" * 32,
    )
    with pytest.raises(HTTPException) as stopped:
        await recovery.start_doppler_owned_session_recovery(JOB, request, True)
    assert stopped.value.status_code == 409
    assert [call for call in calls if call[0] == "readiness"] == [
        ("readiness", recovery._LOGIN_URL),
    ] * 10
    assert ("retain",) not in calls
    assert ("close",) in calls
    assert (private_root / f"start-claim-{'9' * 32}.json").exists()
    assert not list(private_root.glob("pending-*.json"))


@pytest.mark.asyncio
async def test_abandon_pending_closes_exact_window_once_and_retires(
    private_root, monkeypatch,
):
    pending, context, request = _abandon_context(private_root, monkeypatch)
    calls = []

    async def close(pending_id, session_id):
        calls.append((pending_id, session_id))

    async def forbidden_binding(_id):
        pytest.fail("retiring session must not be used for login")

    monkeypatch.setattr(recovery, "close_pending_persona_window", close)
    monkeypatch.setattr(recovery, "persona_session_binding", forbidden_binding)
    result = await recovery.abandon_doppler_owned_session_recovery(JOB, request, True)
    assert result == {
        "session_ref": SESSION, "state": "retired",
        "native_window_closed": True, "target_mutation_sent": False,
    }
    assert calls == [(PENDING, "native-new")]
    claim = recovery._abandon_claim(SESSION, pending, context)
    retired = recovery._retired(SESSION, claim)
    assert retired["evidence"] == "native_ack"
    assert recovery._abandon_claim_path(SESSION).stat().st_mode & 0o777 == 0o600
    assert recovery._retired_path(SESSION).stat().st_mode & 0o777 == 0o600
    assert await recovery.abandon_doppler_owned_session_recovery(JOB, request, True) == result
    assert calls == [(PENDING, "native-new")]
    with pytest.raises(ValueError, match="retiring"):
        await recovery._bound_pending(SESSION)


@pytest.mark.asyncio
@pytest.mark.parametrize("guard", ["wrong_job", "proof", "active", "envelope"])
async def test_abandon_pending_refuses_changed_authority_or_proved_session(
    private_root, monkeypatch, guard,
):
    _, _, request = _abandon_context(private_root, monkeypatch)
    async def forbidden_close(*_args):
        pytest.fail("refused retirement must not close a window")
    monkeypatch.setattr(recovery, "close_pending_persona_window", forbidden_close)
    if guard == "proof":
        recovery._write_once(recovery._proof_path(SESSION), {"exists": True})
    elif guard == "active":
        recovery._write_once(recovery._active_path(SESSION), {"exists": True})
    elif guard == "envelope":
        monkeypatch.setattr(recovery, "_envelope", lambda *_a: (_ for _ in ()).throw(
            ValueError("reviewed workflow changed")
        ))
    job_id = "f" * 32 if guard == "wrong_job" else JOB
    with pytest.raises(HTTPException) as stopped:
        await recovery.abandon_doppler_owned_session_recovery(job_id, request, True)
    assert stopped.value.status_code == 409
    assert not recovery._abandon_claim_path(SESSION).exists()


@pytest.mark.asyncio
async def test_abandon_unknown_outcome_blocks_start_until_exact_absence_reconciled(
    private_root, monkeypatch,
):
    _, context, request = _abandon_context(private_root, monkeypatch)
    calls = []

    async def uncertain_close(pending_id, session_id):
        calls.append((pending_id, session_id))
        raise recovery.DriverUnavailable("native close result unknown")

    async def missing(_id):
        raise recovery.PersonaWindowUnavailable("missing")

    async def forbidden_launch(**_kwargs):
        pytest.fail("unresolved close must block new navigation")

    monkeypatch.setattr(recovery, "close_pending_persona_window", uncertain_close)
    monkeypatch.setattr(recovery, "persona_session_binding", missing)
    monkeypatch.setattr(recovery.GhostNativeDriver, "launch", forbidden_launch)
    with pytest.raises(HTTPException) as stopped:
        await recovery.abandon_doppler_owned_session_recovery(JOB, request, True)
    assert stopped.value.status_code == 409
    assert recovery._abandon_claim_path(SESSION).exists()
    assert not recovery._retired_path(SESSION).exists()

    start = recovery.RecoveryStartRequest(
        review_ref=context.review_ref, envelope_id="b" * 32,
    )
    with pytest.raises(HTTPException) as blocked:
        await recovery.start_doppler_owned_session_recovery(JOB, start, True)
    assert blocked.value.detail == "h1_doppler_owned_session_start_unavailable"

    async def still_present(_ids):
        return None
    monkeypatch.setattr(recovery, "validate_persona_windows", still_present)
    with pytest.raises(HTTPException) as still_blocked:
        await recovery.abandon_doppler_owned_session_recovery(JOB, request, True)
    assert still_blocked.value.status_code == 409
    assert not recovery._retired_path(SESSION).exists()

    async def absent(ids):
        assert ids == (PENDING,)
        raise recovery.PersonaWindowUnavailable(
            "Node execution failed: No registered window for persona '" + PENDING + "'"
        )
    monkeypatch.setattr(recovery, "validate_persona_windows", absent)
    result = await recovery.abandon_doppler_owned_session_recovery(JOB, request, True)
    assert result["state"] == "retired"
    assert calls == [(PENDING, "native-new")]
    claim = recovery._abandon_claim(SESSION, _pending(context), context)
    assert recovery._retired(SESSION, claim)["evidence"] == "native_registry_absent"

    async def launch_after_retirement(**_kwargs):
        calls.append("new_launch_reached")
        raise RuntimeError("test stops before navigation")
    monkeypatch.setattr(recovery.GhostNativeDriver, "launch", launch_after_retirement)
    with pytest.raises(HTTPException) as new_start:
        await recovery.start_doppler_owned_session_recovery(JOB, start, True)
    assert new_start.value.detail == "h1_doppler_owned_session_window_unavailable"
    assert calls[-1] == "new_launch_reached"


@pytest.mark.asyncio
async def test_abandon_retry_rejects_different_envelope_and_ambiguous_absence(
    private_root, monkeypatch,
):
    _, _, request = _abandon_context(private_root, monkeypatch)
    async def uncertain_close(*_args):
        raise recovery.DriverUnavailable("unknown")
    monkeypatch.setattr(recovery, "close_pending_persona_window", uncertain_close)
    with pytest.raises(HTTPException):
        await recovery.abandon_doppler_owned_session_recovery(JOB, request, True)

    changed = recovery.RecoveryAbandonRequest(
        session_ref=SESSION, envelope_id="b" * 32,
    )
    with pytest.raises(HTTPException) as denied:
        await recovery.abandon_doppler_owned_session_recovery(JOB, changed, True)
    assert denied.value.status_code == 409

    async def ambiguous(_ids):
        raise recovery.PersonaWindowUnavailable("native bridge rejected status")
    monkeypatch.setattr(recovery, "validate_persona_windows", ambiguous)
    with pytest.raises(HTTPException) as unresolved:
        await recovery.abandon_doppler_owned_session_recovery(JOB, request, True)
    assert unresolved.value.status_code == 409
    assert not recovery._retired_path(SESSION).exists()


def test_legacy_unprofiled_pending_receipt_cannot_resume(private_root):
    pending = _pending(_context())
    pending["version"] = 1
    for key in (
        "challenge_resource_profile", "challenge_page_url",
        "recaptcha_script_present", "recaptcha_execute_present",
    ):
        pending.pop(key)
    recovery._write_once(recovery._pending_path(SESSION), pending, max_bytes=8192)
    with pytest.raises(ValueError, match="pending receipt invalid"):
        recovery._pending(SESSION)


def test_saved_login_shape_rejects_tampered_private_png(private_root):
    fields = {
        "session_ref": SESSION, "review_ref": _context().review_ref,
        "native_session_id": "native-new", "pending_window_id": PENDING,
        "url_path": "/login", "controls": [{"tag": "input", "visible": True}],
        "screenshot_sha256": hashlib.sha256(recovery._PNG_SIGNATURE + b"image").hexdigest(),
    }
    shape_ref = recovery.stable_hash("h1_doppler_login_shape", fields)
    metadata = {"version": 1, "shape_ref": shape_ref, **fields}
    path = recovery._shape_path(shape_ref)
    recovery._write_once(path, metadata)
    recovery._write_once(path.with_suffix(".png"), recovery._PNG_SIGNATURE + b"image")
    assert recovery._saved_shape(SESSION, shape_ref) == metadata
    path.with_suffix(".png").write_bytes(recovery._PNG_SIGNATURE + b"changed")
    with pytest.raises(ValueError, match="screenshot changed"):
        recovery._saved_shape(SESSION, shape_ref)


@pytest.mark.asyncio
async def test_shape_completes_matching_orphan_png_after_interrupted_metadata_write(
    private_root, monkeypatch,
):
    context = _context()
    pending = _pending(context)
    png = recovery._PNG_SIGNATURE + b"visible-login"
    controls = ({"tag": "input", "visible": True},)
    monkeypatch.setattr(recovery, "_bound_pending", lambda _ref: _async((pending, context)))
    monkeypatch.setattr(recovery, "_persona_interaction_controls", lambda _id: _async(controls))

    class Driver:
        async def current_url(self):
            return recovery._LOGIN_URL
        async def screenshot(self):
            return png

    monkeypatch.setattr(
        recovery.GhostNativeDriver, "from_pending_window",
        lambda *_args: _async(Driver()),
    )
    original_write = recovery._write_once

    def interrupted_write(path, value, **kwargs):
        if path.name.startswith("shape-") and path.suffix == ".json":
            raise OSError("interrupted metadata write")
        return original_write(path, value, **kwargs)

    monkeypatch.setattr(recovery, "_write_once", interrupted_write)
    request = recovery.RecoverySessionRequest(session_ref=SESSION)
    with pytest.raises(HTTPException) as interrupted:
        await recovery.shape_doppler_owned_session_login(JOB, request, True)
    assert interrupted.value.status_code == 409
    assert len(list(private_root.glob("shape-*.png"))) == 1
    assert not list(private_root.glob("shape-*.json"))

    monkeypatch.setattr(recovery, "_write_once", original_write)
    result = await recovery.shape_doppler_owned_session_login(JOB, request, True)
    assert result["shape_ref"].startswith("h1_doppler_login_shape:")
    assert recovery._saved_shape(SESSION, result["shape_ref"])["screenshot_sha256"] == (
        hashlib.sha256(png).hexdigest()
    )
    assert (await recovery.shape_doppler_owned_session_login(
        JOB, request, True,
    ))["shape_ref"] == result["shape_ref"]

    private_root.joinpath(
        f"shape-{result['shape_ref'].split(':', 1)[1]}.png",
    ).write_bytes(recovery._PNG_SIGNATURE + b"altered")
    with pytest.raises(HTTPException) as mismatch:
        await recovery.shape_doppler_owned_session_login(JOB, request, True)
    assert mismatch.value.detail == "h1_doppler_owned_session_shape_restart_required"


def _login_controls(*, filled=False, challenge=False):
    destination = "interaction_destination:" + "a" * 64
    ordinary = {"tag": "button", "input_type": "", "submitter": False,
                "destination": "none", "destination_ref": None,
                "visible": True, "disabled": False, "form_method": "none",
                "sensitive_form": False}
    form = {"destination": "same_origin", "destination_ref": destination,
            "form_method": "post", "sensitive_form": True}
    controls = (
        ordinary,
        ordinary,
        {**form, "tag": "input", "input_type": "email", "visible": True,
         "disabled": False, "submitter": False},
        {**form, "tag": "input", "input_type": "password", "visible": False,
         "disabled": True, "submitter": False},
        {**form, "tag": "button", "input_type": "", "visible": True,
         "disabled": not filled, "submitter": True},
        {"tag": "a", "role": "link", "input_type": "", "submitter": False,
         "destination": "same_origin", "destination_ref": "other",
         "visible": True, "disabled": False, "form_method": "none",
         "sensitive_form": False},
    )
    if not challenge:
        return controls
    return controls + ({
        "tag": "textarea", "input_type": "", "role": "",
        "visible": False, "disabled": False, "form_method": "none",
        "destination": "none", "sensitive_form": False,
        "content_editable": False, "scripted_handler": False,
        "submitter": False, "download": False,
        "locator_truncated": False,
        "locator": [{"tag": tag, "sibling_index": 1} for tag in (
            "html", "body", "div", "div", "textarea",
        )],
    },)


def _login_descriptor():
    return {"method": "post", "action": "/login", "email_name": "email",
            "email_type": "email", "button_text": "Log in", "button_type": "submit"}


def _password_controls():
    controls = list(_login_controls(filled=True, challenge=True))
    controls[3] = {**controls[3], "visible": True, "disabled": False}
    controls.insert(6, {**controls[5], "destination_ref": "forgot"})
    return tuple(controls)


def _password_descriptor():
    return {**_login_descriptor(), "password_name": "password",
            "password_type": "password"}


def _mfa_controls(*, filled=False):
    destination = "interaction_destination:" + "a" * 64
    return (
        {"tag": "input", "input_type": "text", "visible": True,
         "disabled": False, "form_method": "post", "destination": "same_origin",
         "destination_ref": destination, "submitter": False,
         "locator_truncated": False},
        {"tag": "button", "visible": True, "disabled": not filled,
         "form_method": "post", "destination": "same_origin",
         "destination_ref": destination, "submitter": True,
         "locator_truncated": False},
        _login_controls(challenge=True)[6],
    )


def _mfa_descriptor():
    return {"method": "post", "action": "/login/mfa/email",
            "code_name": "code", "code_type": "",
            "button_text": "Submit Code", "button_type": "submit"}


def _saved_mfa_fixture(context, pending):
    stage_ref = "h1_doppler_password_stage_evidence:" + "a" * 64
    png = recovery._PNG_SIGNATURE + b"mfa-before-code"
    metadata = {
        "version": 1, "job_id": JOB, "session_ref": SESSION,
        "password_stage_ref": stage_ref,
        "native_session_id": pending["native_session_id"],
        "review_ref": context.review_ref,
        "url_path": "/login/mfa/email",
        "url_sha256": hashlib.sha256(recovery._MFA_URL.encode()).hexdigest(),
        "controls": list(_mfa_controls()),
        "screenshot_sha256": hashlib.sha256(png).hexdigest(),
        "identity_verified": False,
    }
    state_ref = recovery.stable_hash("h1_doppler_post_password_state", metadata)
    path = recovery._post_password_state_path(state_ref)
    recovery._write_once(path, metadata)
    recovery._write_once(path.with_suffix(".png"), png, max_bytes=4 * 1024 * 1024)
    return state_ref, stage_ref, path


def test_login_control_catalog_requires_unique_email_and_submitter():
    assert recovery._email_form_controls(_login_controls(), filled=False) == (2, 3, 4)
    assert recovery._email_form_controls(_login_controls(filled=True), filled=True) == (2, 3, 4)
    assert recovery._email_form_controls(
        _login_controls(challenge=True), filled=False,
    ) == (2, 3, 4)
    assert recovery._email_form_controls(
        _login_controls(filled=True, challenge=True), filled=True,
    ) == (2, 3, 4)
    duplicate = list(_login_controls())
    duplicate[0] = {**duplicate[2]}
    with pytest.raises(ValueError, match="selectors are not unique"):
        recovery._email_form_controls(tuple(duplicate), filled=False)
    wrong_destination = list(_login_controls())
    wrong_destination[4] = {**wrong_destination[4], "destination_ref": "other"}
    with pytest.raises(ValueError, match="email-first form changed"):
        recovery._email_form_controls(tuple(wrong_destination), filled=False)
    extra_visible = list(_login_controls(challenge=True))
    extra_visible[6] = {**extra_visible[6], "visible": True}
    with pytest.raises(ValueError, match="challenge control changed"):
        recovery._email_form_controls(tuple(extra_visible), filled=False)
    extra_in_form = list(_login_controls(challenge=True))
    extra_in_form[6] = {**extra_in_form[6], "form_method": "post"}
    with pytest.raises(ValueError, match="challenge control changed"):
        recovery._email_form_controls(tuple(extra_in_form), filled=False)
    extra_button = list(_login_controls(challenge=True))
    extra_button[6] = {**extra_button[6], "tag": "button"}
    with pytest.raises(ValueError, match="challenge control changed"):
        recovery._email_form_controls(tuple(extra_button), filled=False)


@pytest.mark.parametrize("challenge", [False, True])
@pytest.mark.asyncio
async def test_login_form_review_binds_saved_live_controls_and_exact_attributes(
    private_root, monkeypatch, challenge,
):
    context = _context()
    pending = _pending(context)
    controls = _login_controls(challenge=challenge)
    monkeypatch.setattr(recovery, "_bound_pending", lambda _ref: _async((pending, context)))
    monkeypatch.setattr(recovery, "_saved_shape", lambda *_args: {
        "controls": list(controls), "review_ref": context.review_ref,
        "native_session_id": "native-new", "pending_window_id": PENDING,
    })
    monkeypatch.setattr(recovery, "_persona_interaction_controls", lambda _id: _async(controls))

    class Driver:
        async def current_url(self):
            return recovery._LOGIN_URL
        async def wait_for(self, selector, timeout):
            assert selector["value"] == recovery._LOGIN_EMAIL and timeout == 5.0
        async def extract(self, selector, mode):
            mapping = {
                (recovery._LOGIN_FORM, "attr:method"): "post",
                (recovery._LOGIN_FORM, "attr:action"): "",
                (recovery._LOGIN_EMAIL, "attr:name"): "email",
                (recovery._LOGIN_EMAIL, "attr:type"): "email",
                (recovery._LOGIN_BUTTON, "text"): "Log in",
                (recovery._LOGIN_BUTTON, "attr:type"): "",
            }
            return mapping[(selector["value"], mode)]

    monkeypatch.setattr(
        recovery.GhostNativeDriver, "from_pending_window",
        lambda *_args: _async(Driver()),
    )
    request = recovery.RecoveryLoginFormReviewRequest(
        session_ref=SESSION, shape_ref=SHAPE,
    )
    result = await recovery.review_doppler_owned_login_form(JOB, request, True)
    assert result["form_eligible"] is True
    assert result["action_attribute"] == ""
    assert result["button_type"] == ""
    assert result["action_workflow"] == recovery._EMAIL_STAGE_PREFIX + result["form_ref"]
    assert result["credential_entry_authorized"] is False

    monkeypatch.setattr(recovery, "_persona_interaction_controls", lambda _id: _async(
        _login_controls(filled=True, challenge=challenge),
    ))
    with pytest.raises(HTTPException) as changed:
        await recovery.review_doppler_owned_login_form(JOB, request, True)
    assert changed.value.status_code == 409


@pytest.mark.parametrize("failure", [
    "none", "readback", "filled_controls", "review_drift", "submitter_drift",
])
@pytest.mark.parametrize("challenge", [False, True])
@pytest.mark.asyncio
async def test_email_stage_once_claims_before_fill_and_clicks_only_reviewed_submitter(
    private_root, monkeypatch, failure, challenge,
):
    context = _context()
    pending = _pending(context)
    controls = _login_controls(challenge=challenge)
    filled_controls = _login_controls(filled=True, challenge=challenge)
    descriptor = _login_descriptor()
    form_ref = recovery._login_form_ref(SESSION, context.review_ref, SHAPE, descriptor)
    admitted = SimpleNamespace(allows=lambda url: url in {
        recovery._LOGIN_URL, recovery._ORIGIN + "/login/password",
    })
    context.login.admit = lambda _envelope: admitted
    monkeypatch.setattr(recovery, "_bound_pending", lambda _ref: _async((pending, context)))
    monkeypatch.setattr(recovery, "_saved_shape", lambda *_args: {
        "controls": list(controls), "review_ref": context.review_ref,
        "native_session_id": "native-new", "pending_window_id": PENDING,
    })
    monkeypatch.setattr(recovery, "_native_login_form", lambda _driver: _async(descriptor))
    monkeypatch.setattr(recovery, "_envelope", lambda *_args: SimpleNamespace(
        attestation_signature="signed", envelope_id="9" * 32,
    ))
    monkeypatch.setattr(recovery, "_PACERS", {"doppler": SimpleNamespace(
        before_request=lambda: _async(None),
    )})
    calls = []

    class Driver:
        filled = False
        clicked = False
        async def current_url(self):
            return (recovery._ORIGIN + "/login/password") if self.clicked else recovery._LOGIN_URL
        async def fill(self, selector, value):
            assert recovery._email_stage_claim_path(SESSION).exists()
            assert selector["value"] == recovery._LOGIN_EMAIL
            assert value == context.persona.email
            calls.append("fill")
            self.filled = True
        async def extract(self, selector, mode):
            if selector["value"] == recovery._LOGIN_BUTTON and mode == "text":
                return "Sign up" if failure == "submitter_drift" else descriptor["button_text"]
            assert selector["value"] == recovery._LOGIN_EMAIL and mode == "value"
            return "wrong@example.test" if failure == "readback" else context.persona.email
        async def wait_for(self, selector, timeout):
            assert selector["value"] == recovery._LOGIN_BUTTON + ":not(:disabled)"
            assert timeout == 5.0
        async def click(self, selector):
            assert selector["value"] == recovery._LOGIN_BUTTON + ":not(:disabled)"
            calls.append("click")
            self.clicked = True
        async def screenshot(self):
            return recovery._PNG_SIGNATURE + b"password-stage"

    driver = Driver()
    monkeypatch.setattr(
        recovery.GhostNativeDriver, "from_pending_window",
        lambda *_args: _async(driver),
    )

    def live_controls(_id):
        if driver.clicked:
            return _async(({"tag": "input", "input_type": "password", "visible": True},))
        if driver.filled:
            return _async(controls if failure == "filled_controls" else filled_controls)
        return _async(controls)

    monkeypatch.setattr(recovery, "_persona_interaction_controls", live_controls)
    monkeypatch.setattr(recovery, "_context", lambda _job: (
        replace(context, review_ref="changed") if failure == "review_drift" else context
    ))
    async def binding(_id):
        return SimpleNamespace(session_id="native-new", current_url=await driver.current_url())
    monkeypatch.setattr(recovery, "persona_session_binding", binding)
    request = recovery.RecoveryEmailStageRequest(
        session_ref=SESSION, shape_ref=SHAPE, form_ref=form_ref,
        envelope_id="9" * 32,
    )
    if failure == "none":
        result = await recovery.advance_doppler_owned_login_email_once(JOB, request, True)
        assert result["state"] == "email_stage_dispatched_identity_unverified"
        assert result["next_url_path"] == "/login/password"
        assert result["password_fill_or_submit_sent"] is False
        assert calls == ["fill", "click"]
        metadata = json.loads(recovery._email_stage_observation_path(SESSION).read_text())
        assert metadata["identity_verified"] is False
        assert context.persona.email not in json.dumps(metadata)
    else:
        with pytest.raises(HTTPException) as stopped:
            await recovery.advance_doppler_owned_login_email_once(JOB, request, True)
        assert stopped.value.status_code == 409
        assert calls == ["fill"]
    assert recovery._email_stage_claim_path(SESSION).exists()
    with pytest.raises(HTTPException) as repeated:
        await recovery.advance_doppler_owned_login_email_once(
            JOB, request.model_copy(update={"envelope_id": "a" * 32}), True,
        )
    assert repeated.value.status_code == 409
    assert calls.count("click") == (1 if failure == "none" else 0)


def test_password_stage_requires_exact_eight_control_form():
    recovery._password_form_controls(_password_controls())
    hidden = list(_password_controls())
    hidden[3] = {**hidden[3], "visible": False}
    with pytest.raises(ValueError, match="password-stage form changed"):
        recovery._password_form_controls(tuple(hidden))
    extra_form_link = list(_password_controls())
    extra_form_link[6] = {**extra_form_link[6], "form_method": "post"}
    with pytest.raises(ValueError, match="password-stage form changed"):
        recovery._password_form_controls(tuple(extra_form_link))
    challenge_inside_form = list(_password_controls())
    challenge_inside_form[7] = {**challenge_inside_form[7], "form_method": "post"}
    with pytest.raises(ValueError, match="password-stage controls changed"):
        recovery._password_form_controls(tuple(challenge_inside_form))
    duplicate_email = list(_password_controls())
    duplicate_email[0] = {**duplicate_email[2]}
    with pytest.raises(ValueError, match="password-stage form changed"):
        recovery._password_form_controls(tuple(duplicate_email))


def test_password_review_requires_linked_email_claim_and_private_observation(
    private_root, monkeypatch,
):
    context = _context()
    pending = _pending(context)
    initial = {
        "controls": list(_login_controls(challenge=True)),
        "review_ref": context.review_ref,
        "native_session_id": "native-new",
        "pending_window_id": PENDING,
    }
    monkeypatch.setattr(recovery, "_saved_shape", lambda *_args: initial)
    monkeypatch.setattr(recovery, "_envelope", lambda *_args: SimpleNamespace(
        attestation_signature="signed",
    ))
    claim = {
        "version": 1, "job_id": JOB, "session_ref": SESSION,
        "shape_ref": SHAPE,
        "form_ref": "h1_doppler_login_form:" + "6" * 64,
        "native_session_id": "native-new", "envelope_id": "9" * 32,
        "envelope_signature": "signed",
        "state": "email_fill_or_submit_may_have_dispatched",
        "created_at": 120.0,
    }
    observed = {
        "version": 1, **{key: claim[key] for key in (
            "job_id", "session_ref", "shape_ref", "form_ref",
            "native_session_id", "envelope_id", "envelope_signature",
        )},
        "review_ref": context.review_ref,
        "url_path": "/login",
        "url_sha256": hashlib.sha256(recovery._LOGIN_URL.encode()).hexdigest(),
        "controls": list(_login_controls(challenge=True)),
        "screenshot_sha256": hashlib.sha256(
            recovery._PNG_SIGNATURE + b"email-loading",
        ).hexdigest(),
        "transition_observed": True, "identity_verified": False,
        "observed_at": 121.0,
    }
    recovery._write_once(recovery._email_stage_claim_path(SESSION), claim, max_bytes=8192)
    observation_path = recovery._email_stage_observation_path(SESSION)
    recovery._write_once(observation_path, observed)
    recovery._write_once(
        observation_path.with_suffix(".png"),
        recovery._PNG_SIGNATURE + b"email-loading",
        max_bytes=4 * 1024 * 1024,
    )
    ref, loaded = recovery._email_stage_evidence(SESSION, pending, context)
    assert ref.startswith("h1_doppler_email_stage_evidence:")
    assert loaded == observed
    observation_path.write_text(json.dumps({
        **observed, "envelope_signature": "changed",
    }))
    with pytest.raises(ValueError, match="observation changed"):
        recovery._email_stage_evidence(SESSION, pending, context)
    observation_path.write_text(json.dumps(observed))
    observation_path.with_suffix(".png").write_bytes(
        recovery._PNG_SIGNATURE + b"tampered",
    )
    with pytest.raises(ValueError, match="screenshot changed"):
        recovery._email_stage_evidence(SESSION, pending, context)


@pytest.mark.asyncio
async def test_password_form_review_is_read_only_and_never_extracts_password_value(
    private_root, monkeypatch,
):
    context = _context()
    pending = _pending(context)
    controls = _password_controls()
    stage_ref = "h1_doppler_email_stage_evidence:" + "e" * 64
    monkeypatch.setattr(recovery, "_bound_pending", lambda _ref: _async((pending, context)))
    monkeypatch.setattr(recovery, "_email_stage_evidence", lambda *_args: (stage_ref, {}))
    monkeypatch.setattr(recovery, "_saved_shape", lambda *_args: {
        "controls": list(controls), "review_ref": context.review_ref,
        "native_session_id": "native-new", "pending_window_id": PENDING,
        "url_path": "/login",
    })
    monkeypatch.setattr(recovery, "_persona_interaction_controls", lambda _id: _async(controls))
    extracted = []

    class Driver:
        async def current_url(self):
            return recovery._LOGIN_URL
        async def wait_for(self, selector, timeout):
            assert selector["value"] in {recovery._LOGIN_EMAIL, recovery._LOGIN_PASSWORD}
            assert timeout == 5.0
        async def extract(self, selector, mode):
            extracted.append((selector["value"], mode))
            mapping = {
                (recovery._LOGIN_EMAIL, "value"): context.persona.email,
                (recovery._LOGIN_FORM, "attr:method"): "post",
                (recovery._LOGIN_FORM, "attr:action"): "/login",
                (recovery._LOGIN_EMAIL, "attr:name"): "email",
                (recovery._LOGIN_EMAIL, "attr:type"): "email",
                (recovery._LOGIN_BUTTON, "text"): "Log in",
                (recovery._LOGIN_BUTTON, "attr:type"): "submit",
                (recovery._LOGIN_PASSWORD, "attr:name"): "password",
                (recovery._LOGIN_PASSWORD, "attr:type"): "password",
            }
            return mapping[(selector["value"], mode)]

    monkeypatch.setattr(
        recovery.GhostNativeDriver, "from_pending_window",
        lambda *_args: _async(Driver()),
    )
    request = recovery.RecoveryPasswordFormReviewRequest(
        session_ref=SESSION, shape_ref=SHAPE,
    )
    result = await recovery.review_doppler_owned_login_password_form(JOB, request, True)
    assert result["form_eligible"] is True
    assert result["email_stage_ref"] == stage_ref
    assert result["action_workflow"] == recovery._PASSWORD_STAGE_PREFIX + result["form_ref"]
    assert result["identity_verified"] is False
    assert (recovery._LOGIN_PASSWORD, "value") not in extracted
    assert "synthetic-password" not in json.dumps(result)

    monkeypatch.setattr(recovery, "_persona_interaction_controls", lambda _id: _async(
        _login_controls(filled=True, challenge=True),
    ))
    with pytest.raises(HTTPException) as changed:
        await recovery.review_doppler_owned_login_password_form(JOB, request, True)
    assert changed.value.status_code == 409


@pytest.mark.parametrize("failure", [
    "none", "email_mismatch", "form_change", "stage_ref_mismatch", "controls_changed",
    "review_drift", "submitter_changed",
])
@pytest.mark.asyncio
async def test_password_stage_claims_once_and_does_not_disclose_password(
    private_root, monkeypatch, failure,
):
    context = _context()
    pending = _pending(context)
    controls = _password_controls()
    stage_ref = "h1_doppler_email_stage_evidence:" + "e" * 64
    descriptor = _password_descriptor()
    form_ref = recovery._password_form_ref(
        SESSION, context.review_ref, SHAPE, stage_ref, descriptor,
    )
    context.login.admit = lambda _envelope: SimpleNamespace(allows=lambda url: url in {
        recovery._LOGIN_URL, recovery._ORIGIN + "/login/mfa/email",
    })
    monkeypatch.setattr(recovery, "_bound_pending", lambda _ref: _async((pending, context)))
    monkeypatch.setattr(recovery, "_email_stage_evidence", lambda *_args: (stage_ref, {}))
    monkeypatch.setattr(recovery, "_saved_shape", lambda *_args: {
        "controls": list(controls), "review_ref": context.review_ref,
        "native_session_id": "native-new", "pending_window_id": PENDING,
        "url_path": "/login",
    })
    monkeypatch.setattr(recovery, "_native_password_form", lambda _driver: _async(
        {**descriptor, "action": "/other"} if failure == "form_change" else descriptor,
    ))
    monkeypatch.setattr(recovery, "_envelope", lambda *_args: SimpleNamespace(
        attestation_signature="signed", envelope_id="9" * 32,
    ))
    monkeypatch.setattr(recovery, "_PACERS", {"doppler": SimpleNamespace(
        before_request=lambda: _async(None),
    )})
    calls = []

    class Driver:
        clicked = False
        filled = False
        async def current_url(self):
            return (recovery._ORIGIN + "/login/mfa/email") if self.clicked else recovery._LOGIN_URL
        async def extract(self, selector, mode):
            if selector["value"] == recovery._LOGIN_EMAIL and mode == "value":
                return "wrong@example.test" if failure == "email_mismatch" else context.persona.email
            if selector["value"] == recovery._LOGIN_BUTTON and mode == "text":
                return "Other" if failure == "submitter_changed" else descriptor["button_text"]
            pytest.fail("password value or unexpected field extracted")
        async def fill(self, selector, value):
            assert recovery._password_stage_claim_path(SESSION).exists()
            assert selector["value"] == recovery._LOGIN_PASSWORD
            assert value == context.persona.password
            calls.append("fill")
            self.filled = True
        async def wait_for(self, selector, timeout):
            assert selector["value"] == recovery._LOGIN_BUTTON + ":not(:disabled)"
            assert timeout == 5.0
        async def click(self, selector):
            assert selector["value"] == recovery._LOGIN_BUTTON + ":not(:disabled)"
            calls.append("click")
            self.clicked = True
        async def screenshot(self):
            return recovery._PNG_SIGNATURE + b"after-password"

    driver = Driver()
    monkeypatch.setattr(
        recovery.GhostNativeDriver, "from_pending_window",
        lambda *_args: _async(driver),
    )
    def live_controls(_id):
        if driver.clicked:
            return _async(({"tag": "input", "input_type": "text"},))
        if driver.filled and failure == "controls_changed":
            altered = list(controls)
            altered[4] = {**altered[4], "disabled": True}
            return _async(tuple(altered))
        return _async(controls)
    monkeypatch.setattr(recovery, "_persona_interaction_controls", live_controls)
    monkeypatch.setattr(recovery, "_context", lambda _job: (
        replace(context, review_ref="changed") if failure == "review_drift" else context
    ))
    async def binding(_id):
        return SimpleNamespace(session_id="native-new", current_url=await driver.current_url())
    monkeypatch.setattr(recovery, "persona_session_binding", binding)
    request = recovery.RecoveryPasswordStageRequest(
        session_ref=SESSION, shape_ref=SHAPE,
        email_stage_ref=(
            "h1_doppler_email_stage_evidence:" + "f" * 64
            if failure == "stage_ref_mismatch" else stage_ref
        ),
        form_ref=form_ref, envelope_id="9" * 32,
    )
    if failure == "none":
        result = await recovery.advance_doppler_owned_login_password_once(
            JOB, request, True,
        )
        assert result["state"] == "password_stage_dispatched_identity_unverified"
        assert result["identity_verified"] is False
        assert result["next_url_path"] == "/login/mfa/email"
        assert calls == ["fill", "click"]
        observed = json.loads(recovery._password_stage_observation_path(SESSION).read_text())
        assert observed["identity_verified"] is False
        assert context.persona.password not in json.dumps(observed)
        assert context.persona.email not in json.dumps(observed)
    else:
        with pytest.raises(HTTPException) as stopped:
            await recovery.advance_doppler_owned_login_password_once(JOB, request, True)
        assert stopped.value.status_code == 409
        assert "click" not in calls
    if failure in {"none", "controls_changed", "review_drift", "submitter_changed"}:
        assert recovery._password_stage_claim_path(SESSION).exists()
        with pytest.raises(HTTPException) as repeated:
            await recovery.advance_doppler_owned_login_password_once(
                JOB, request.model_copy(update={"envelope_id": "a" * 32}), True,
            )
        assert repeated.value.status_code == 409
        assert calls.count("click") == (1 if failure == "none" else 0)
    else:
        assert not recovery._password_stage_claim_path(SESSION).exists()


def test_post_password_evidence_requires_signed_spent_stage_and_private_capture(
    private_root, monkeypatch,
):
    context = _context()
    pending = _pending(context)
    email_ref = "h1_doppler_email_stage_evidence:" + "e" * 64
    form_ref = "h1_doppler_password_form:" + "f" * 64
    monkeypatch.setattr(recovery, "_email_stage_evidence", lambda *_args: (
        email_ref, {"observed_at": time.time() - 3},
    ))
    monkeypatch.setattr(recovery, "_envelope", lambda *_args: SimpleNamespace(
        attestation_signature="signed",
    ))
    monkeypatch.setattr(recovery, "_saved_shape", lambda *_args: {
        "controls": list(_password_controls()),
        "review_ref": context.review_ref,
        "native_session_id": pending["native_session_id"],
        "pending_window_id": PENDING,
        "url_path": "/login",
    })
    claim = {
        "version": 1, "job_id": JOB, "session_ref": SESSION,
        "shape_ref": SHAPE, "email_stage_ref": email_ref,
        "form_ref": form_ref, "native_session_id": "native-new",
        "envelope_id": "9" * 32, "envelope_signature": "signed",
        "state": "password_fill_or_submit_may_have_dispatched",
        "created_at": time.time() - 2,
    }
    screenshot = recovery._PNG_SIGNATURE + b"post-password"
    observed = {
        "version": 1, **{key: claim[key] for key in (
            "job_id", "session_ref", "shape_ref", "email_stage_ref", "form_ref",
            "native_session_id", "envelope_id", "envelope_signature",
        )},
        "review_ref": context.review_ref,
        "url_path": "/login",
        "url_sha256": hashlib.sha256(recovery._LOGIN_URL.encode()).hexdigest(),
        "controls": [{"tag": "input", "input_type": "password"}],
        "screenshot_sha256": hashlib.sha256(screenshot).hexdigest(),
        "transition_observed": False, "identity_verified": False,
        "observed_at": time.time() - 1,
    }
    claim_path = recovery._password_stage_claim_path(SESSION)
    observed_path = recovery._password_stage_observation_path(SESSION)
    recovery._write_once(claim_path, claim, max_bytes=8192)
    recovery._write_once(observed_path, observed)
    recovery._write_once(observed_path.with_suffix(".png"), screenshot,
                         max_bytes=4 * 1024 * 1024)
    ref, _ = recovery._password_stage_evidence(SESSION, pending, context)
    assert ref.startswith("h1_doppler_password_stage_evidence:")
    claim_path.write_text(json.dumps({**claim, "envelope_signature": "changed"}))
    with pytest.raises(ValueError, match="authority changed"):
        recovery._password_stage_evidence(SESSION, pending, context)
    claim_path.write_text(json.dumps(claim))
    observed_path.with_suffix(".png").write_bytes(recovery._PNG_SIGNATURE + b"changed")
    with pytest.raises(ValueError, match="screenshot changed"):
        recovery._password_stage_evidence(SESSION, pending, context)


@pytest.mark.parametrize("failure", [
    "none", "missing_stage", "proof_exists", "wrong_job", "cross_origin",
    "scope_denied", "wrong_window", "page_changed",
])
@pytest.mark.asyncio
async def test_post_password_state_is_passive_and_bound_to_pending_owner(
    private_root, monkeypatch, failure,
):
    context = _context()
    pending = _pending(context)
    stage_ref = "h1_doppler_password_stage_evidence:" + "a" * 64
    envelope = _envelope(context, recovery._PASSWORD_STAGE_PREFIX + "x")
    calls = []
    monkeypatch.setattr(recovery, "_bound_pending", lambda _ref: _async((pending, context)))
    def stage(*_args):
        calls.append("stage")
        if failure == "missing_stage":
            raise FileNotFoundError("no spent password observation")
        return stage_ref, envelope
    monkeypatch.setattr(recovery, "_password_stage_evidence", stage)
    if failure == "proof_exists":
        recovery._write_once(recovery._proof_path(SESSION), {"exists": True})
    current_url = recovery._ORIGIN + "/other" if failure == "scope_denied" else URL
    if failure == "cross_origin":
        current_url = "https://other.example.test/"

    class Driver:
        async def current_url(self):
            calls.append("url")
            if failure == "page_changed" and calls.count("url") > 1:
                return recovery._LOGIN_URL
            return current_url
        async def screenshot(self):
            calls.append("screenshot")
            return recovery._PNG_SIGNATURE + b"current-page"

    monkeypatch.setattr(
        recovery.GhostNativeDriver, "from_pending_window",
        lambda *_args: _async(Driver()),
    )
    async def binding(_id):
        calls.append("binding")
        return SimpleNamespace(
            session_id=("other-native" if failure == "wrong_window" else "native-new"),
            current_url=current_url,
        )
    monkeypatch.setattr(recovery, "persona_session_binding", binding)
    monkeypatch.setattr(recovery, "_persona_interaction_controls", lambda _id: _async((
        {"tag": "button", "submitter": False},
    )))
    req = recovery.RecoverySessionRequest(session_ref=SESSION)
    if failure == "none":
        result = await recovery.observe_doppler_post_password_state(JOB, req, True)
        assert result["path_category"] == "owned_workspace"
        assert result["control_count"] == 1
        assert result["identity_verified"] is False
        assert result["state_ref"].startswith("h1_doppler_post_password_state:")
        assert "owned@example.test" not in json.dumps(result)
        assert "synthetic-password" not in json.dumps(result)
        state_path = recovery._post_password_state_path(result["state_ref"])
        assert state_path.exists()
        assert recovery.stable_hash(
            "h1_doppler_post_password_state", json.loads(state_path.read_text()),
        ) == result["state_ref"]
        screenshot_path = state_path.with_suffix(".png")
        assert screenshot_path.exists()
        assert screenshot_path.stat().st_mode & 0o777 == 0o600
        assert result["screenshot_sha256"] == hashlib.sha256(screenshot_path.read_bytes()).hexdigest()
        assert (await recovery.observe_doppler_post_password_state(JOB, req, True)) == result
    else:
        with pytest.raises(HTTPException) as stopped:
            await recovery.observe_doppler_post_password_state(
                "0" * 32 if failure == "wrong_job" else JOB, req, True,
            )
        assert stopped.value.status_code == 409
        assert not list(private_root.glob("post-password-state-*.json"))
    assert "fill" not in calls and "click" not in calls


@pytest.mark.asyncio
async def test_mounted_post_password_state_hands_ref_to_mfa_review(
    private_root, monkeypatch,
):
    from core.server.api import app

    context = _context()
    context.login.admit = lambda _envelope: SimpleNamespace(
        allows=lambda url: url in {recovery._LOGIN_URL, recovery._MFA_URL, URL},
    )
    pending = _pending(context)
    stage_ref = "h1_doppler_password_stage_evidence:" + "a" * 64
    envelope = _envelope(context, recovery._PASSWORD_STAGE_PREFIX + "x")
    monkeypatch.setattr(
        recovery, "_bound_pending", lambda _ref: _async((pending, context)),
    )
    monkeypatch.setattr(
        recovery, "_password_stage_evidence", lambda *_args: (stage_ref, envelope),
    )
    png = recovery._PNG_SIGNATURE + b"mfa-before-code"

    class Driver:
        async def current_url(self):
            return recovery._MFA_URL

        async def screenshot(self):
            return png

    monkeypatch.setattr(
        recovery.GhostNativeDriver, "from_pending_window",
        lambda *_args: _async(Driver()),
    )
    monkeypatch.setattr(
        recovery, "persona_session_binding", lambda _id: _async(SimpleNamespace(
            session_id=pending["native_session_id"], current_url=recovery._MFA_URL,
        )),
    )
    monkeypatch.setattr(
        recovery, "_persona_interaction_controls", lambda _id: _async(_mfa_controls()),
    )
    monkeypatch.setattr(
        recovery, "_native_mfa_email_form", lambda _driver: _async(_mfa_descriptor()),
    )
    monkeypatch.setitem(app.dependency_overrides, recovery.verify_sensitive_token, lambda: True)
    prefix = f"/v1/foundry/signup/{JOB}/doppler-owned-session-recovery"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://sentinel.test",
    ) as client:
        observed = await client.post(
            prefix + "/post-password-state", json={"session_ref": SESSION},
        )
        assert observed.status_code == 200
        state_ref = observed.json()["state_ref"]
        assert recovery._post_password_state_path(state_ref).exists()

        reviewed = await client.post(
            prefix + "/mfa-email-form-review",
            json={"session_ref": SESSION, "state_ref": state_ref},
        )
        assert reviewed.status_code == 200
        assert reviewed.json()["state_ref"] == state_ref
        assert reviewed.json()["password_stage_ref"] == stage_ref
        assert reviewed.json()["form_eligible"] is True

        changed = await client.post(
            prefix + "/mfa-email-form-review",
            json={
                "session_ref": SESSION,
                "state_ref": "h1_doppler_post_password_state:" + "0" * 64,
            },
        )
        assert changed.status_code == 409
        assert changed.json()["detail"] == "h1_doppler_mfa_email_form_unavailable"

        wrong_job = await client.post(
            prefix.replace(JOB, "0" * 32) + "/post-password-state",
            json={"session_ref": SESSION},
        )
        assert wrong_job.status_code == 409
        assert "state_ref" not in wrong_job.json()


def test_mfa_saved_state_requires_exact_controls_and_private_capture(
    private_root,
):
    context = _context()
    pending = _pending(context)
    state_ref, stage_ref, path = _saved_mfa_fixture(context, pending)
    assert recovery._saved_mfa_state(
        SESSION, state_ref, stage_ref, pending, context,
    )["url_path"] == "/login/mfa/email"
    assert recovery._mfa_email_form_eligible(_mfa_descriptor())
    assert recovery._mfa_email_form_eligible({
        **_mfa_descriptor(), "code_type": "text",
    })
    assert not recovery._mfa_email_form_eligible({
        **_mfa_descriptor(), "code_type": "password",
    })
    with pytest.raises(ValueError, match="MFA email form changed"):
        recovery._mfa_email_controls(tuple((
            {**_mfa_controls()[0], "destination": "other_origin"},
            *_mfa_controls()[1:],
        )), filled=False)
    path.with_suffix(".png").write_bytes(recovery._PNG_SIGNATURE + b"tampered")
    with pytest.raises(ValueError, match="screenshot changed"):
        recovery._saved_mfa_state(
            SESSION, state_ref, stage_ref, pending, context,
        )


@pytest.mark.asyncio
async def test_mfa_form_review_is_read_only_and_binds_exact_native_page(
    private_root, monkeypatch,
):
    context = _context()
    pending = _pending(context)
    state_ref, stage_ref, _ = _saved_mfa_fixture(context, pending)
    envelope = _envelope(context, recovery._PASSWORD_STAGE_PREFIX + "x")
    context.login.admit = lambda _envelope: SimpleNamespace(allows=lambda url: (
        url == recovery._MFA_URL
    ))
    monkeypatch.setattr(recovery, "_bound_pending", lambda _ref: _async((pending, context)))
    monkeypatch.setattr(recovery, "_password_stage_evidence", lambda *_args: (
        stage_ref, envelope,
    ))
    monkeypatch.setattr(recovery, "_persona_interaction_controls", lambda _id: _async(
        _mfa_controls(),
    ))
    monkeypatch.setattr(recovery, "persona_session_binding", lambda _id: _async(
        SimpleNamespace(session_id="native-new", current_url=recovery._MFA_URL),
    ))
    extracted = []

    class Driver:
        async def current_url(self):
            return recovery._MFA_URL
        async def wait_for(self, selector, timeout):
            assert selector["value"] == recovery._MFA_CODE and timeout == 5.0
        async def extract(self, selector, mode):
            extracted.append((selector["value"], mode))
            descriptor = _mfa_descriptor()
            mapping = {
                (recovery._MFA_FORM, "attr:method"): descriptor["method"],
                (recovery._MFA_FORM, "attr:action"): descriptor["action"],
                (recovery._MFA_CODE, "attr:name"): descriptor["code_name"],
                (recovery._MFA_CODE, "attr:type"): descriptor["code_type"],
                (recovery._MFA_BUTTON, "text"): descriptor["button_text"],
                (recovery._MFA_BUTTON, "attr:type"): descriptor["button_type"],
            }
            return mapping[(selector["value"], mode)]

    monkeypatch.setattr(recovery.GhostNativeDriver, "from_pending_window",
                        lambda *_args: _async(Driver()))
    req = recovery.RecoveryMfaFormReviewRequest(session_ref=SESSION, state_ref=state_ref)
    result = await recovery.review_doppler_owned_mfa_email_form(JOB, req, True)
    assert result["form_eligible"] is True
    assert result["password_stage_ref"] == stage_ref
    assert result["action_workflow"] == recovery._MFA_STAGE_PREFIX + result["form_ref"]
    assert result["identity_verified"] is False
    assert (recovery._MFA_CODE, "value") not in extracted
    assert not recovery._mfa_stage_claim_path(SESSION).exists()


@pytest.mark.parametrize("failure", [
    "none", "bad_code", "wrong_recipient", "expired_mail", "old_mail",
    "changed_form", "wrong_window", "scope_denied", "changed_controls",
])
@pytest.mark.asyncio
async def test_mfa_code_is_one_use_and_never_saved_or_screenshotted(
    private_root, monkeypatch, failure,
):
    context = _context()
    pending = _pending(context)
    state_ref, stage_ref, _ = _saved_mfa_fixture(context, pending)
    descriptor = _mfa_descriptor()
    form_ref = recovery._mfa_email_form_ref(
        SESSION, context.review_ref, state_ref, stage_ref, descriptor,
    )
    envelope = _envelope(context, recovery._MFA_STAGE_PREFIX + form_ref)
    context.login.admit = lambda _envelope: SimpleNamespace(allows=lambda url: (
        failure != "scope_denied" and url in {recovery._MFA_URL, URL}
    ))
    monkeypatch.setattr(recovery, "_bound_pending", lambda _ref: _async((pending, context)))
    monkeypatch.setattr(recovery, "_password_stage_evidence", lambda *_args: (
        stage_ref, envelope,
    ))
    monkeypatch.setattr(recovery, "_envelope", lambda *_args: envelope)
    monkeypatch.setattr(recovery, "_context", lambda _job: context)
    monkeypatch.setattr(recovery, "_PACERS", {"doppler": SimpleNamespace(
        before_request=lambda: _async(None),
    )})
    recovery._write_once(recovery._password_stage_claim_path(SESSION), {
        "created_at": time.time() - 120,
    }, max_bytes=8192)
    calls = []

    class Driver:
        clicked = False
        filled = False
        async def current_url(self):
            return URL if self.clicked else recovery._MFA_URL
        async def wait_for(self, selector, timeout):
            assert timeout == 5.0
            assert selector["value"] in {
                recovery._MFA_CODE,
                recovery._MFA_BUTTON + ":not(:disabled)",
            }
        async def extract(self, selector, mode):
            mapping = {
                (recovery._MFA_FORM, "attr:method"): descriptor["method"],
                (recovery._MFA_FORM, "attr:action"): (
                    "/other" if failure == "changed_form" else descriptor["action"]
                ),
                (recovery._MFA_CODE, "attr:name"): descriptor["code_name"],
                (recovery._MFA_CODE, "attr:type"): descriptor["code_type"],
                (recovery._MFA_BUTTON, "text"): descriptor["button_text"],
                (recovery._MFA_BUTTON, "attr:type"): descriptor["button_type"],
            }
            assert mode != "value"
            return mapping[(selector["value"], mode)]
        async def fill(self, selector, value):
            assert recovery._mfa_stage_claim_path(SESSION).exists()
            assert selector["value"] == recovery._MFA_CODE
            assert value == "Abc123_-XyZ789"
            calls.append("fill")
            self.filled = True
        async def click(self, selector):
            assert selector["value"] == recovery._MFA_BUTTON + ":not(:disabled)"
            calls.append("click")
            self.clicked = True
        async def screenshot(self):
            pytest.fail("entered code must not be screenshotted")

    driver = Driver()
    monkeypatch.setattr(recovery.GhostNativeDriver, "from_pending_window",
                        lambda *_args: _async(driver))
    async def binding(_id):
        return SimpleNamespace(
            session_id="wrong-native" if failure == "wrong_window" else "native-new",
            current_url=await driver.current_url(),
        )
    monkeypatch.setattr(recovery, "persona_session_binding", binding)
    def controls(_id):
        if driver.filled:
            live = list(_mfa_controls(filled=True))
            if failure == "changed_controls":
                live[0] = {**live[0], "destination": "other_origin"}
            return _async(tuple(live))
        return _async(_mfa_controls())
    monkeypatch.setattr(recovery, "_persona_interaction_controls", controls)
    received = time.time() - (3700 if failure == "expired_mail" else 60)
    if failure == "old_mail":
        received = time.time() - 180
    req = recovery.RecoveryMfaEmailStageRequest(
        session_ref=SESSION, state_ref=state_ref, form_ref=form_ref,
        envelope_id="9" * 32, source_message_id="a" * 16,
        source_received_at_utc=datetime.fromtimestamp(received, timezone.utc),
        recipient_sha256=("0" * 64 if failure == "wrong_recipient" else hashlib.sha256(
            context.persona.email.encode(),
        ).hexdigest()),
        code="wrong" if failure == "bad_code" else "Abc123_-XyZ789",
    )
    if failure == "none":
        result = await recovery.advance_doppler_owned_mfa_email_once(JOB, req, True)
        assert result["state"] == "mfa_email_stage_dispatched_identity_unverified"
        assert result["identity_verified"] is False
        assert result["path_category"] == "owned_workspace"
        assert calls == ["fill", "click"]
        claim = recovery._mfa_stage_claim_path(SESSION).read_text()
        observed = recovery._mfa_stage_observation_path(SESSION).read_text()
        assert "Abc123_-XyZ789" not in claim + observed
        assert "synthetic-password" not in claim + observed
        assert not recovery._mfa_stage_observation_path(SESSION).with_suffix(".png").exists()
        with pytest.raises(HTTPException) as repeated:
            await recovery.advance_doppler_owned_mfa_email_once(JOB, req, True)
        assert repeated.value.status_code == 409
        assert calls.count("click") == 1
    else:
        with pytest.raises(HTTPException) as stopped:
            await recovery.advance_doppler_owned_mfa_email_once(JOB, req, True)
        assert stopped.value.status_code == 409
        assert "click" not in calls


def test_post_mfa_evidence_requires_spent_claim_and_no_image(
    private_root, monkeypatch,
):
    context = _context()
    pending = _pending(context)
    state_ref, password_ref, _ = _saved_mfa_fixture(context, pending)
    monkeypatch.setattr(recovery, "_password_stage_evidence", lambda *_args: (
        password_ref, SimpleNamespace(attestation_signature="signed"),
    ))
    monkeypatch.setattr(recovery, "_envelope", lambda *_args: SimpleNamespace(
        attestation_signature="signed",
    ))
    created_at = time.time() - 5
    claim = {
        "version": 1, "job_id": JOB, "session_ref": SESSION,
        "state_ref": state_ref, "password_stage_ref": password_ref,
        "form_ref": "h1_doppler_mfa_email_form:" + "b" * 64,
        "native_session_id": "native-new", "review_ref": context.review_ref,
        "envelope_id": "9" * 32, "envelope_signature": "signed",
        "source_message_id": "a" * 16,
        "source_received_at_utc": created_at - 60,
        "recipient_sha256": hashlib.sha256(context.persona.email.encode()).hexdigest(),
        "state": "mfa_code_fill_or_submit_may_have_dispatched",
        "created_at": created_at,
    }
    observed = {
        "version": 1, **{key: claim[key] for key in (
            "job_id", "session_ref", "state_ref", "form_ref",
            "native_session_id", "review_ref", "envelope_id",
            "envelope_signature", "source_message_id",
        )},
        "url_path": "/login",
        "url_sha256": hashlib.sha256(recovery._LOGIN_URL.encode()).hexdigest(),
        "transition_observed": True, "identity_verified": False,
        "observed_at": time.time() - 4,
    }
    claim_path = recovery._mfa_stage_claim_path(SESSION)
    observation_path = recovery._mfa_stage_observation_path(SESSION)
    recovery._write_once(claim_path, claim, max_bytes=8192)
    recovery._write_once(observation_path, observed, max_bytes=8192)
    ref, _ = recovery._mfa_stage_evidence(SESSION, pending, context)
    assert ref.startswith("h1_doppler_mfa_email_stage_evidence:")
    assert "controls" not in observed and "screenshot_sha256" not in observed
    assert not observation_path.with_suffix(".png").exists()
    claim_path.write_text(json.dumps({**claim, "envelope_signature": "changed"}))
    with pytest.raises(ValueError, match="signed authority changed"):
        recovery._mfa_stage_evidence(SESSION, pending, context)


@pytest.mark.parametrize("failure", [
    "none", "login", "missing_stage", "wrong_window", "cross_origin",
    "scope_denied", "proof_exists", "wrong_job",
])
@pytest.mark.asyncio
async def test_post_mfa_state_reads_url_only_without_target_or_code_capture(
    private_root, monkeypatch, failure,
):
    context = _context()
    pending = _pending(context)
    envelope = _envelope(context, recovery._MFA_STAGE_PREFIX + "x")
    monkeypatch.setattr(recovery, "_bound_pending", lambda _ref: _async((pending, context)))
    def stage(*_args):
        if failure == "missing_stage":
            raise FileNotFoundError("missing spent claim")
        return "h1_doppler_mfa_email_stage_evidence:" + "a" * 64, envelope
    monkeypatch.setattr(recovery, "_mfa_stage_evidence", stage)
    if failure == "proof_exists":
        recovery._write_once(recovery._proof_path(SESSION), {"exists": True})
    current_url = recovery._LOGIN_URL if failure == "login" else URL
    if failure == "cross_origin":
        current_url = "https://other.example.test/"
    if failure == "scope_denied":
        current_url = recovery._ORIGIN + "/other"
    calls = []

    class Driver:
        async def current_url(self):
            calls.append("url")
            return current_url
        async def screenshot(self):
            pytest.fail("post-MFA code may still be visible")
        async def extract(self, *_args):
            pytest.fail("post-MFA fields must not be read")

    monkeypatch.setattr(recovery.GhostNativeDriver, "from_pending_window",
                        lambda *_args: _async(Driver()))
    monkeypatch.setattr(recovery, "_persona_interaction_controls", lambda _id: (
        pytest.fail("post-MFA controls must not be read")
    ))
    monkeypatch.setattr(recovery, "persona_session_binding", lambda _id: _async(
        SimpleNamespace(
            session_id="other" if failure == "wrong_window" else "native-new",
            current_url=current_url,
        ),
    ))
    req = recovery.RecoverySessionRequest(session_ref=SESSION)
    if failure in {"none", "login"}:
        result = await recovery.observe_doppler_post_mfa_state(JOB, req, True)
        assert result == {
            "path_category": "login" if failure == "login" else "owned_workspace",
            "url_sha256": hashlib.sha256(current_url.encode()).hexdigest(),
            "identity_verified": False,
        }
    else:
        with pytest.raises(HTTPException) as stopped:
            await recovery.observe_doppler_post_mfa_state(
                "0" * 32 if failure == "wrong_job" else JOB, req, True,
            )
        assert stopped.value.status_code == 409
    assert "screenshot" not in calls and "extract" not in calls


@pytest.mark.parametrize("category,form_text,expected", [
    ("login_mfa", "Verification code Submit Code", "mfa_form_no_error_signal"),
    ("login_mfa", "Verification code Submit Code Invalid code", "mfa_error_signal_visible"),
    ("login_mfa", "Invalid code", "mfa_error_signal_visible"),
    ("login_mfa", "Verification code Submit Code Please contact support", "mfa_server_message_visible"),
    ("login_mfa", "Verification code Submitting", "mfa_submitting"),
    ("login_mfa", "Submitting", "mfa_submitting"),
    ("login_mfa", "Loading", "mfa_loading"),
    ("login_mfa", "Verification code", "mfa_form_partial"),
    ("login_mfa", "Check email", "mfa_form_unrecognized"),
    ("login", "Log in", "login_form_no_error_signal"),
    ("login", "Log in Try again", "login_error_signal_visible"),
])
def test_post_mfa_form_status_uses_only_allowlisted_signals(
    category, form_text, expected,
):
    assert recovery._post_mfa_form_status(
        category, form_text, "email" if category == "login_mfa" else None,
    ) == expected
    assert recovery._post_mfa_form_status(
        "login_mfa", "OTP Code Submit Code", "otp",
    ) == "mfa_form_no_error_signal"
    assert recovery._post_mfa_form_status(
        "login_mfa", "", "setup",
    ) == "mfa_setup_page"


def test_post_mfa_text_diagnostics_are_bounded_and_contain_no_raw_text():
    raw = "Invalid code Abc123_-XyZ789"
    diagnostics = recovery._post_mfa_text_diagnostics(raw)
    assert diagnostics == {
        "text_length_range": "1-32",
        "verification_code_label_present": False,
        "otp_code_label_present": False,
        "submit_code_label_present": False,
        "submitting_present": False,
        "loading_present": False,
        "known_error_phrase_present": True,
        "unexpected_residual_text_present": True,
    }
    assert raw not in json.dumps(diagnostics)
    with pytest.raises(ValueError, match="form text unavailable"):
        recovery._post_mfa_text_diagnostics("x" * 16385)


@pytest.mark.parametrize("page,failure", [
    ("mfa_error", "none"), ("mfa_no_error", "none"),
    ("mfa_query", "none"), ("mfa_fragment", "none"),
    ("mfa_otp", "none"), ("mfa_setup", "none"),
    ("mfa_other", "none"),
    ("login_error", "none"), ("login_query", "none"),
    ("owned", "none"),
    ("mfa_error", "wrong_window"), ("mfa_error", "missing_stage"),
    ("mfa_error", "cross_origin"),
])
@pytest.mark.asyncio
async def test_post_mfa_page_status_reads_form_text_only_and_returns_enum(
    private_root, monkeypatch, page, failure,
):
    context = _context()
    pending = _pending(context)
    envelope = _envelope(context, recovery._MFA_STAGE_PREFIX + "x")
    context.login.admit = lambda _envelope: SimpleNamespace(allows=lambda url: (
        urlsplit(url).scheme == "https"
        and urlsplit(url).netloc == "dashboard.doppler.com"
        and (
            urlsplit(url).path.startswith("/login/mfa/")
            or urlsplit(url).path in {"/login", urlsplit(URL).path}
        )
    ))
    monkeypatch.setattr(recovery, "_bound_pending", lambda _ref: _async((pending, context)))
    def stage(*_args):
        if failure == "missing_stage":
            raise FileNotFoundError("missing spent action")
        return "h1_doppler_mfa_email_stage_evidence:" + "a" * 64, envelope
    monkeypatch.setattr(recovery, "_mfa_stage_evidence", stage)
    current_url = (
        recovery._MFA_URL if page.startswith("mfa")
        else recovery._LOGIN_URL if page.startswith("login") else URL
    )
    if page in {"mfa_query", "login_query"}:
        current_url += "?code=Abc123_-XyZ789"
    if page == "mfa_fragment":
        current_url += "#code=Abc123_-XyZ789"
    if page in {"mfa_otp", "mfa_setup", "mfa_other"}:
        current_url = recovery._ORIGIN + {
            "mfa_otp": "/login/mfa/otp",
            "mfa_setup": "/login/mfa/setup",
            "mfa_other": "/login/mfa/recover",
        }[page]
    if failure == "cross_origin":
        current_url = "https://other.example.test/"
    calls = []

    class Driver:
        async def current_url(self):
            return current_url
        async def extract(self, selector, mode):
            calls.append((selector["value"], mode))
            assert mode == "text" and selector["value"] in {
                recovery._MFA_FORM, recovery._LOGIN_FORM,
            }
            if page in {"mfa_error", "mfa_query", "mfa_fragment"}:
                return "Verification code Submit Code Invalid code Abc123_-XyZ789"
            if page == "mfa_no_error":
                return "Verification code Submit Code"
            if page == "mfa_otp":
                return "OTP Code Submit Code"
            return "Log in Try again"
        async def screenshot(self):
            pytest.fail("post-MFA status must not screenshot an entered code")
        async def fill(self, *_args):
            pytest.fail("post-MFA status must not fill")
        async def click(self, *_args):
            pytest.fail("post-MFA status must not click")

    monkeypatch.setattr(recovery.GhostNativeDriver, "from_pending_window",
                        lambda *_args: _async(Driver()))
    monkeypatch.setattr(recovery, "persona_session_binding", lambda _id: _async(
        SimpleNamespace(
            session_id="wrong" if failure == "wrong_window" else "native-new",
            current_url=current_url,
        ),
    ))
    monkeypatch.setattr(recovery, "_persona_interaction_controls", lambda _id: (
        pytest.fail("post-MFA status must not read controls")
    ))
    req = recovery.RecoverySessionRequest(session_ref=SESSION)
    if failure == "none":
        result = await recovery.observe_doppler_post_mfa_page_status(JOB, req, True)
        assert set(result) == {
            "path_category", "page_status", "error_signal_visible",
            "mfa_form_diagnostics", "query_present", "fragment_present",
            "mfa_path_variant", "identity_verified",
        }
        assert "Abc123_-XyZ789" not in json.dumps(result)
        assert result["identity_verified"] is False
        assert result["query_present"] is (page in {"mfa_query", "login_query"})
        assert result["fragment_present"] is (page == "mfa_fragment")
        assert result["error_signal_visible"] is (
            page in {"mfa_error", "mfa_query", "mfa_fragment", "login_error", "login_query"}
        )
        assert result["mfa_path_variant"] == (
            "otp" if page == "mfa_otp" else
            "setup" if page == "mfa_setup" else
            "other_mfa_path" if page == "mfa_other" else
            "email" if page.startswith("mfa") else None
        )
        if page.startswith("mfa") and page not in {"mfa_setup", "mfa_other"}:
            assert result["mfa_form_diagnostics"]["verification_code_label_present"] is (
                page != "mfa_otp"
            )
            assert result["mfa_form_diagnostics"]["otp_code_label_present"] is (
                page == "mfa_otp"
            )
            assert result["mfa_form_diagnostics"]["submit_code_label_present"] is True
        else:
            assert result["mfa_form_diagnostics"] is None
        assert calls == ([] if page in {"owned", "mfa_setup", "mfa_other"} else [(
            recovery._LOGIN_FORM if page.startswith("login") else recovery._MFA_FORM,
            "text",
        )])
    else:
        with pytest.raises(HTTPException) as stopped:
            await recovery.observe_doppler_post_mfa_page_status(JOB, req, True)
        assert stopped.value.status_code == 409
        assert not calls


@pytest.mark.parametrize("anonymous_body,authenticated_email,success", [
    ('{"success":true,"next":"/login"}', "owned@example.test", True),
    ('{"success":true,"next":"/not-login"}', "owned@example.test", False),
    ('{"success":true,"next":"/login"}', "other@example.test", False),
])
@pytest.mark.asyncio
async def test_verify_requires_anonymous_control_and_exact_owned_email(
    private_root, monkeypatch, anonymous_body, authenticated_email, success,
):
    context = _context()
    pending = _pending(context)
    monkeypatch.setattr(recovery, "_bound_pending", lambda _ref: _async((pending, context)))
    monkeypatch.setattr(recovery, "_saved_shape", lambda *_args: {
        "native_session_id": pending["native_session_id"],
        "pending_window_id": PENDING, "review_ref": context.review_ref,
    })
    monkeypatch.setattr(recovery, "_envelope", lambda *_args: _envelope(
        context, recovery._VERIFY_PREFIX + SESSION,
    ))
    monkeypatch.setattr(recovery, "_proof_path", lambda _ref: private_root / "proof-current.json")
    monkeypatch.setattr(recovery, "_activate", lambda _ref: _async({
        "session_ref": SESSION, "identity_ref": "proof-ref",
    }))
    monkeypatch.setattr(recovery, "_PACERS", {
        "doppler": SimpleNamespace(before_request=lambda: _async(None)),
    })

    class Vault:
        def persist_h1_identity_capsule(self, **_kw):
            return "capsule", "sha"
    monkeypatch.setattr(recovery, "PersonaVault", Vault)
    responses = []

    class Transport:
        def __init__(self, *, scope_filter):
            assert scope_filter(URL)
        async def send_bound(self, persona, native_id, request, **kw):
            assert persona == PENDING and native_id == "native-new"
            assert request.url == URL and kw["identity_verification"] is True
            responses.append(kw["omit_credentials"])
            if kw["omit_credentials"]:
                return SimpleNamespace(
                    auth_mode="anonymous_cookie_omit",
                    response=SimpleNamespace(
                        status=200, body=anonymous_body,
                        headers={"content-type": "application/json"}, body_truncated=False,
                    ),
                )
            return SimpleNamespace(
                auth_mode="cookie_only",
                response=SimpleNamespace(
                    status=200,
                    body='<script>window.DOPPLER_CONFIG = {"hydrationContext":{"user":{"email":"'
                         + authenticated_email + '"}}};</script>',
                    headers={"content-type": "text/html"}, body_truncated=False,
                ),
            )

    monkeypatch.setattr(recovery, "SNDReplayTransport", Transport)
    req = recovery.RecoveryVerifyRequest(
        session_ref=SESSION, shape_ref=SHAPE, envelope_id="9" * 32,
    )
    if success:
        result = await recovery.verify_doppler_owned_session_recovery(JOB, req, True)
        assert result["state"] == "verified"
        assert result["account_created"] is False
        assert responses == [True, False]
        proof = json.loads((private_root / "proof-current.json").read_text())
        assert proof["anonymous_control"] == "xhr_json_login"
        assert proof["identity_capsule_id"] == "capsule"
        assert "owned@example.test" not in json.dumps(proof)
        with pytest.raises(HTTPException) as exc:
            await recovery.verify_doppler_owned_session_recovery(JOB, req, True)
        assert exc.value.status_code == 409
        assert responses == [True, False]
    else:
        with pytest.raises(HTTPException) as exc:
            await recovery.verify_doppler_owned_session_recovery(JOB, req, True)
        assert exc.value.status_code == 409
        assert not (private_root / "proof-current.json").exists()
        assert responses == ([True, False] if authenticated_email != "owned@example.test" else [True])
        with pytest.raises(HTTPException) as retry:
            await recovery.verify_doppler_owned_session_recovery(
                JOB, req.model_copy(update={"envelope_id": "a" * 32}), True,
            )
        assert retry.value.status_code == 409
        assert responses == ([True, False] if authenticated_email != "owned@example.test" else [True])


async def _async(value):
    return value


def test_active_recovery_loader_rejects_wrong_job_or_proof(private_root, monkeypatch):
    context = _context()
    pending = _pending(context)
    proof = {
        "verified_at": 120.0, "identity_capsule_id": "cap",
        "identity_capsule_sha256": "sha", "identity_provenance_root": "root",
        "verify_envelope_id": "9" * 32,
    }
    monkeypatch.setattr(recovery, "_proof", lambda _ref: (proof, pending, context))
    active = {
        "version": 1, "session_ref": SESSION, "job_id": JOB,
        "persona_id": PERSONA, "native_session_id": "native-new",
        "pending_window_id": PENDING, "review_ref": context.review_ref,
        "review_marker": MARKER, "verified_account_record_id": "7" * 32,
        "verify_envelope_id": "9" * 32, "identity_capsule_id": "cap",
        "identity_capsule_sha256": "sha", "identity_provenance_root": "root",
        "proof_sha256": hashlib.sha256(json.dumps(proof, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "activated_at": 130.0,
    }
    recovery._write_once(recovery._active_path(SESSION), active, max_bytes=8192)
    assert recovery.load_recovered_doppler_owned_session(SESSION, job_id=JOB)["native_session_id"] == "native-new"
    with pytest.raises(ValueError, match="active recovered session changed"):
        recovery.load_recovered_doppler_owned_session(SESSION, job_id="0" * 32)
    active_path = recovery._active_path(SESSION)
    active_path.write_text("{}")
    with pytest.raises(ValueError, match="active recovered session changed"):
        recovery.load_recovered_doppler_owned_session(SESSION, job_id=JOB)


@pytest.mark.parametrize("changed", ["none", "stale", "wrong_native", "off_origin"])
@pytest.mark.asyncio
async def test_owned_page_review_requires_live_fresh_proved_session(
    private_root, monkeypatch, changed,
):
    context = _context()
    active = {
        "persona_id": PERSONA, "native_session_id": "native-new",
        "review_ref": context.review_ref, "review_marker": MARKER,
        "identity_ref": "h1_doppler_owned_session_proof:" + "a" * 64,
        "verified_at": time.time() - (7 * 3600 if changed == "stale" else 5),
    }
    monkeypatch.setattr(recovery, "load_recovered_doppler_owned_session",
                        lambda _ref, *, job_id: active)
    monkeypatch.setattr(recovery, "_context", lambda _job: context)
    async def binding(_persona):
        return SimpleNamespace(
            session_id="other-native" if changed == "wrong_native" else "native-new",
            current_url=("https://example.test/" if changed == "off_origin"
                         else recovery._ORIGIN + "/login/mfa/setup"),
        )
    monkeypatch.setattr(recovery, "persona_session_binding", binding)
    req = recovery.RecoverySessionRequest(session_ref=SESSION)
    if changed == "none":
        reviewed = await recovery.review_doppler_recovered_owned_page(JOB, req, True)
        assert reviewed["target_url"] == URL
        assert reviewed["recovery_review_ref"] == context.review_ref
        assert reviewed["navigation_action_budget"]["maximum_actions"] == 1
        assert reviewed["workflow"] == recovery._OWNED_PAGE_PREFIX + reviewed["review_ref"]
        assert not recovery._owned_page_claim_path(SESSION).exists()
    else:
        with pytest.raises(HTTPException) as stopped:
            await recovery.review_doppler_recovered_owned_page(JOB, req, True)
        assert stopped.value.status_code == 409
        assert not recovery._owned_page_claim_path(SESSION).exists()


@pytest.mark.parametrize("outcome", ["positioned", "redirect", "native_changed", "bad_envelope"])
@pytest.mark.asyncio
async def test_owned_page_navigation_is_exact_claimed_and_one_use(
    private_root, monkeypatch, outcome,
):
    context = _context()
    identity_ref = "h1_doppler_owned_session_proof:" + "a" * 64
    active = {
        "persona_id": PERSONA, "native_session_id": "native-new",
        "identity_ref": identity_ref, "review_marker": MARKER,
    }
    review_ref = "h1_doppler_owned_page_review:" + "b" * 64
    current = recovery._ORIGIN + "/login/mfa/setup"
    page = {"url": current}
    calls = []
    async def owned_context(_job, _ref):
        return active, context, review_ref, current
    monkeypatch.setattr(recovery, "_owned_page_context", owned_context)
    envelope = _envelope(context, recovery._OWNED_PAGE_PREFIX + review_ref)
    envelope.authorization_basis += f" {review_ref} {identity_ref}"
    if outcome == "bad_envelope":
        envelope.max_accounts_per_service = 1
    monkeypatch.setattr(recovery, "get_envelope", lambda _id: envelope)

    class Driver:
        def set_h1_research_username(self, username):
            calls.append(("researcher", username))
        async def current_url(self):
            return page["url"]
        async def navigate(self, url):
            calls.append(("navigate", url))
            page["url"] = recovery._LOGIN_URL if outcome == "redirect" else url

    monkeypatch.setattr(recovery.GhostNativeDriver, "from_pending_window",
                        lambda *_args: _async(Driver()))
    async def binding(_persona):
        return SimpleNamespace(
            session_id="other-native" if outcome == "native_changed" else "native-new",
            current_url=page["url"],
        )
    monkeypatch.setattr(recovery, "persona_session_binding", binding)
    monkeypatch.setitem(recovery._PACERS, "doppler", SimpleNamespace(
        before_request=lambda: _async(None),
    ))
    req = recovery.RecoveryOwnedPageRequest(
        session_ref=SESSION, review_ref=review_ref, envelope_id=envelope.envelope_id,
    )
    if outcome == "positioned":
        result = await recovery.navigate_doppler_recovered_owned_page_once(JOB, req, True)
        assert result["state"] == "positioned"
        assert calls == [("researcher", context.username), ("navigate", URL)]
        observation = recovery._read_private(recovery._owned_page_observation_path(SESSION), max_bytes=8192)
        assert observation["state"] == "positioned"
    else:
        with pytest.raises(HTTPException) as stopped:
            await recovery.navigate_doppler_recovered_owned_page_once(JOB, req, True)
        assert stopped.value.status_code == 409
        if outcome == "bad_envelope":
            assert not recovery._owned_page_claim_path(SESSION).exists()
            assert calls == []
            return
        observation = recovery._read_private(recovery._owned_page_observation_path(SESSION), max_bytes=8192)
        assert observation["state"] == "unconfirmed"
    assert recovery._owned_page_claim_path(SESSION).exists()
    with pytest.raises(HTTPException) as spent:
        await recovery.navigate_doppler_recovered_owned_page_once(JOB, req, True)
    assert spent.value.status_code == 409
    assert [call for call in calls if call[0] == "navigate"] == [("navigate", URL)]


def test_proof_requires_linked_capsule_request_and_body_hash(private_root, monkeypatch):
    context = _context()
    pending = _pending(context)
    monkeypatch.setattr(recovery, "_pending", lambda _ref: (pending, context))
    monkeypatch.setattr(recovery, "_saved_shape", lambda *_args: {
        "native_session_id": "native-new",
        "pending_window_id": PENDING,
        "review_ref": context.review_ref,
    })
    envelope = _envelope(context, recovery._VERIFY_PREFIX + SESSION)
    monkeypatch.setattr(recovery, "_envelope", lambda *_args: envelope)
    monkeypatch.setattr(recovery, "PersonaVault", lambda: SimpleNamespace(
        verify_h1_identity_capsule=lambda **_kw: True,
    ))
    profile_ref = "h1_account_verification_profile:" + recovery.stable_hash(
        "h1_doppler_recovery_profile", {
            "session_ref": SESSION, "review_ref": context.review_ref,
            "shape_ref": SHAPE, "native_session_id": "native-new",
        },
    ).split(":", 1)[1]
    action = {
        "method": "GET", "url_path": "/workplace/1234567890abcdef1234/getting-started",
        "actor_persona_id": PERSONA, "target_owner_persona_id": PERSONA,
        "target_is_researcher_owned": True, "policy_mode": "bounty_safe",
        "allowed": True, "status": 200,
    }
    capsule = SimpleNamespace(
        capsule_id="capsule", policy_digest="digest",
        config={"proof_mode": "bounty_safe", "kind": "h1_account_identity",
                "auth_mode": "doppler_hydration_cookie", "profile_ref": profile_ref},
        blocks=[
        SimpleNamespace(payload={"target_origin": recovery._ORIGIN,
                                 "policy_digest": "digest", "proof_mode": "bounty_safe"}),
        SimpleNamespace(payload={**action, "response_body_hash": "anonymous-hash"}),
        SimpleNamespace(payload={**action,
                                 "response_body_hash": "body-hash"}),
    ])
    monkeypatch.setattr(recovery.CapsuleLoader, "load", lambda _path: capsule)
    proof = {
        **{key: pending[key] for key in (
            "session_ref", "job_id", "persona_id", "pending_window_id",
            "native_session_id", "review_ref", "review_marker",
        )},
        "version": 1, "shape_ref": SHAPE,
        "verify_envelope_id": "9" * 32,
        "verify_envelope_signature": "signed",
        "anonymous_control": "xhr_json_login",
        "anonymous_body_hash": "anonymous-hash",
        "authenticated_status": 200,
        "identity_body_hash": "body-hash",
        "identity_provenance_root": "root",
        "identity_capsule_id": "capsule",
        "identity_capsule_sha256": "sha",
        "verified_at": 120.0,
    }
    recovery._write_once(recovery._proof_path(SESSION), proof, max_bytes=8192)
    assert recovery._proof(SESSION)[0] == proof
    capsule.blocks[2].payload["response_body_hash"] = "different"
    with pytest.raises(ValueError, match="provenance changed"):
        recovery._proof(SESSION)


@pytest.mark.parametrize("field,value", [
    ("auth_mode", "cookie_only"),
    ("allowed", False),
    ("target_is_researcher_owned", False),
    ("anonymous_body_hash", "different"),
])
def test_proof_rejects_capsule_authority_or_anonymous_mismatch(
    private_root, monkeypatch, field, value,
):
    context = _context()
    pending = _pending(context)
    monkeypatch.setattr(recovery, "_pending", lambda _ref: (pending, context))
    monkeypatch.setattr(recovery, "_saved_shape", lambda *_args: {
        "native_session_id": "native-new", "pending_window_id": PENDING,
        "review_ref": context.review_ref,
    })
    monkeypatch.setattr(recovery, "_envelope", lambda *_args: _envelope(
        context, recovery._VERIFY_PREFIX + SESSION,
    ))
    monkeypatch.setattr(recovery, "PersonaVault", lambda: SimpleNamespace(
        verify_h1_identity_capsule=lambda **_kw: True,
    ))
    profile_ref = "h1_account_verification_profile:" + recovery.stable_hash(
        "h1_doppler_recovery_profile", {
            "session_ref": SESSION, "review_ref": context.review_ref,
            "shape_ref": SHAPE, "native_session_id": "native-new",
        },
    ).split(":", 1)[1]
    action = {
        "method": "GET", "url_path": "/workplace/1234567890abcdef1234/getting-started",
        "actor_persona_id": PERSONA, "target_owner_persona_id": PERSONA,
        "target_is_researcher_owned": True, "policy_mode": "bounty_safe",
        "allowed": True, "status": 200,
    }
    capsule = SimpleNamespace(
        capsule_id="capsule", policy_digest="digest",
        config={"proof_mode": "bounty_safe", "kind": "h1_account_identity",
                "auth_mode": "doppler_hydration_cookie", "profile_ref": profile_ref},
        blocks=[
            SimpleNamespace(payload={"target_origin": recovery._ORIGIN,
                                     "policy_digest": "digest", "proof_mode": "bounty_safe"}),
            SimpleNamespace(payload={**action, "response_body_hash": "anonymous-hash"}),
            SimpleNamespace(payload={**action, "response_body_hash": "body-hash"}),
        ],
    )
    monkeypatch.setattr(recovery.CapsuleLoader, "load", lambda _path: capsule)
    proof = {
        **{key: pending[key] for key in (
            "session_ref", "job_id", "persona_id", "pending_window_id",
            "native_session_id", "review_ref", "review_marker",
        )},
        "version": 1, "shape_ref": SHAPE,
        "verify_envelope_id": "9" * 32, "verify_envelope_signature": "signed",
        "anonymous_control": "xhr_json_login", "anonymous_body_hash": "anonymous-hash",
        "authenticated_status": 200, "identity_body_hash": "body-hash",
        "identity_provenance_root": "root", "identity_capsule_id": "capsule",
        "identity_capsule_sha256": "sha", "verified_at": 120.0,
    }
    recovery._write_once(recovery._proof_path(SESSION), proof, max_bytes=8192)
    if field == "auth_mode":
        capsule.config["auth_mode"] = value
    elif field == "anonymous_body_hash":
        capsule.blocks[1].payload["response_body_hash"] = value
    else:
        capsule.blocks[1].payload[field] = value
    with pytest.raises(ValueError, match="provenance changed"):
        recovery._proof(SESSION)


@pytest.mark.asyncio
async def test_cleanup_uses_only_live_recovered_session_and_new_claim_generation(
    private_root, monkeypatch,
):
    peer_job = "a" * 32
    peer_persona = "b" * 32
    peer_url = "https://dashboard.doppler.com/workplace/abcdef0123456789abcd/getting-started"
    receipt = {
        "persona_id": PERSONA, "target_origin": recovery._ORIGIN,
        "target_handle": "doppler", "review_marker": MARKER,
        "native_session_id": "native-old",
        "verified_account_record_id": "7" * 32,
        "verification_identity_url": URL,
    }
    peer = {
        **receipt, "persona_id": peer_persona,
        "native_session_id": "native-peer", "verification_identity_url": peer_url,
    }
    monkeypatch.setattr(cleanup, "load_verified_h1_receipt", lambda job: (
        receipt if job == JOB else peer
    ))
    monkeypatch.setattr(cleanup, "get_orchestrator", lambda: SimpleNamespace(
        get_job=lambda _job: None,
    ))
    monkeypatch.setattr(cleanup, "_owned_obligation", lambda job, _verified: (
        "Owned Test" if job == JOB else "Peer Test",
        URL if job == JOB else peer_url,
    ))
    monkeypatch.setattr(cleanup, "_completed_capture", lambda *_args: SimpleNamespace(
        researcher_identity="researcher", attestation_signature="capture-signed",
        authorization_basis=MARKER,
    ))
    monkeypatch.setattr(cleanup, "HackerOneClient", lambda: SimpleNamespace(
        credential_username=lambda: "researcher",
    ))
    monkeypatch.setattr(cleanup, "fetch_h1_active_snapshot", lambda _client, *, handle, target_url: SimpleNamespace(
        target_url=target_url, target_origin=recovery._ORIGIN,
        required_basis_marker=NEW_MARKER, program=SimpleNamespace(policy={}),
    ))
    monkeypatch.setattr(cleanup, "required_per_request_header", lambda *_args, **_kw: None)
    monkeypatch.setattr(recovery, "load_recovered_doppler_owned_session", lambda _ref, *, job_id: {
        "session_ref": SESSION, "native_session_id": "native-new",
        "persona_id": PERSONA, "verified_account_record_id": "7" * 32,
        "review_marker": NEW_MARKER, "verified_at": time.time(),
    })
    async def binding(_persona):
        return SimpleNamespace(session_id="native-new")
    monkeypatch.setattr(cleanup, "persona_session_binding", binding)
    request = cleanup.WorkspaceCleanupReviewRequest(
        peer_job_id=peer_job,
        capture_envelope_id="c" * 32,
        capture_receipt_id="behavioral-" + "d" * 64,
        active_session_ref=SESSION,
    )
    reviewed = await cleanup._current_review(JOB, request)
    assert reviewed.native_session_id == "native-new"
    assert reviewed.active_session_ref == SESSION
    assert reviewed.review_ref.startswith("h1_doppler_workspace_cleanup_review:")
    legacy = cleanup._Review(
        JOB, PERSONA, "native-old", "Owned Test", URL,
        URL.replace("getting-started", "settings"), reviewed.review_ref,
        request.capture_receipt_id, None, "researcher",
    )
    claim_root = private_root / "claims"
    assert cleanup._session_claim_path(claim_root, legacy).name == f"job-{JOB}.json"
    assert cleanup._session_claim_path(claim_root, reviewed).name.startswith(
        f"job-{JOB}-session-",
    )
    with pytest.raises(ValueError, match="owned verified account changed"):
        await cleanup._current_review(
            JOB, request.model_copy(update={"active_session_ref": None}),
        )
