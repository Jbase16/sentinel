"""The owned Doppler setup continuation is scoped and one-shot."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.authorization import create_envelope
from core.foundry.signup import SignupJob, SignupJobState
from core.server.routers import h1_doppler_workspace_setup as setup


ORIGIN = "https://dashboard.doppler.com"
CREATE_URL = ORIGIN + "/workplace/create"
WORKSPACE_URL = ORIGIN + "/workplace/" + "a" * 20 + "/getting-started"
MARKER = "h1_active_review_sha256:" + "b" * 64
REVIEW = "h1_doppler_workspace_review:" + "c" * 64
JOB_ID = "d" * 32


@pytest.fixture(autouse=True)
def _private_store(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "personas"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))


def _envelope():
    return create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN],
        authorization_basis=f"{MARKER} {REVIEW} {setup._FLOW_REF}",
        allowed_workflows=[setup._WORKFLOW_PREFIX + REVIEW],
        disclosure_attestation=True, max_accounts_per_service=0,
    )


def test_workspace_envelope_requires_exact_signed_workflow_and_zero_accounts():
    current = SimpleNamespace(
        required_basis_marker=MARKER,
        admit=lambda _envelope: SimpleNamespace(allows=lambda url: url == CREATE_URL),
    )
    valid = _envelope()
    assert setup._setup_envelope(
        valid.envelope_id, REVIEW, current, "owned_researcher",
    ) == valid
    wrong = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN],
        authorization_basis=f"{MARKER} {REVIEW} {setup._FLOW_REF}",
        allowed_workflows=[setup._WORKFLOW_PREFIX + REVIEW],
        disclosure_attestation=True, max_accounts_per_service=1,
    )
    with pytest.raises(ValueError, match="envelope invalid"):
        setup._setup_envelope(
            wrong.envelope_id, REVIEW, current, "owned_researcher",
        )
    capture_bound = create_envelope(
        researcher_identity="owned_researcher", target_handle="doppler",
        authorized_origins=[ORIGIN],
        authorization_basis=f"{MARKER} {REVIEW} {setup._FLOW_REF}",
        allowed_workflows=[setup._WORKFLOW_PREFIX + REVIEW],
        disclosure_attestation=True, max_accounts_per_service=0,
        h1_capture_urls_by_origin_and_persona={
            ORIGIN: {"a" * 32: WORKSPACE_URL},
        },
    )
    with pytest.raises(ValueError, match="envelope invalid"):
        setup._setup_envelope(
            capture_bound.envelope_id, REVIEW, current, "owned_researcher",
        )


def test_restored_unverified_job_requires_exact_post_confirm_receipt(monkeypatch):
    original = _envelope()
    receipt = {
        "job_id": JOB_ID, "attempt_id": "e" * 32,
        "recipe_id": "f" * 32, "persona_id": "1" * 32,
        "service_handle": "doppler_signup",
        "envelope_id": original.envelope_id,
        "native_session_id": "native-session",
        "pending_window_id": "2" * 32,
        "review_marker": MARKER, "recipe_token": "signup_recipe_sha256:" + "3" * 64,
        "envelope_signature": original.attestation_signature,
        "persona_email_hash": "4" * 64,
        "target_origin": ORIGIN, "target_handle": "doppler",
        "submit_at": 123.0,
    }
    job = SignupJob(
        job_id=receipt["job_id"], recipe_id=receipt["recipe_id"],
        persona_id=receipt["persona_id"],
        service_handle=receipt["service_handle"],
        state=SignupJobState.UNVERIFIED,
        envelope_id=receipt["envelope_id"],
        native_session_id=receipt["native_session_id"],
        h1_attempt_id=receipt["attempt_id"],
        pending_window_id=receipt["pending_window_id"],
        h1_review_marker=receipt["review_marker"],
        h1_recipe_token=receipt["recipe_token"],
        h1_envelope_signature=receipt["envelope_signature"],
        h1_persona_email_hash=receipt["persona_email_hash"],
        h1_target_origin=ORIGIN, h1_target_handle="doppler",
        h1_submit_at=receipt["submit_at"],
        h1_resumed_from_receipt=True,
    )
    monkeypatch.setattr(
        setup, "get_orchestrator",
        lambda: SimpleNamespace(get_job=lambda _job_id: job),
    )
    monkeypatch.setattr(setup, "load_pending_h1_receipt", lambda _job_id: receipt)
    monkeypatch.setattr(setup, "load_post_confirm_h1_receipt", lambda _job_id: receipt)
    monkeypatch.setattr(setup, "get_envelope", lambda _id: original)
    monkeypatch.setattr(
        setup, "load_recipe",
        lambda _id: SimpleNamespace(
            origin=ORIGIN, steps=[SimpleNamespace(url=ORIGIN + "/register")],
        ),
    )
    assert setup._reviewed_job(JOB_ID, "Sentinel H1 Research")[0] is job
    monkeypatch.setattr(
        setup, "load_post_confirm_h1_receipt",
        lambda _job_id: {**receipt, "native_session_id": "other-session"},
    )
    with pytest.raises(ValueError, match="post-confirm receipt changed"):
        setup._reviewed_job(JOB_ID, "Sentinel H1 Research")


class _Driver:
    def __init__(self):
        self.calls = []
        self.values = {}
        self.heading = "Create your workplace"

    async def wait_for(self, selector, _timeout):
        self.calls.append(("wait", selector["value"]))

    async def fill(self, selector, value):
        self.calls.append(("fill", selector["value"], value))
        self.values[selector["value"]] = value

    async def click(self, selector):
        self.calls.append(("click", selector["value"]))
        if selector["value"] == setup._SELECTORS["next"]:
            self.heading = "Select your plan"
        elif selector["value"] == setup._SELECTORS["developer"]:
            self.heading = "How did we get on your radar?"

    async def extract(self, selector, mode):
        value = selector["value"]
        if value == "h1":
            return self.heading
        if value == setup._SELECTORS["developer"]:
            return "Start for Free"
        if value == setup._SELECTORS["finish"]:
            return "Finish Set Up"
        if mode == "value":
            return self.values.get(value, "")
        return ""

    async def current_url(self):
        self.calls.append(("current_url",))
        return WORKSPACE_URL


@pytest.mark.asyncio
async def test_fixed_flow_selects_only_free_plan_and_refuses_changed_name(monkeypatch):
    async def exact(_receipt):
        return None

    monkeypatch.setattr(setup, "_exact_pending_window", exact)
    driver = _Driver()
    await setup._run_fixed_setup(driver, "Sentinel H1 Research", {})
    clicks = [item[1] for item in driver.calls if item[0] == "click"]
    assert clicks == [
        setup._SELECTORS["next"], setup._SELECTORS["developer"], "Other",
    ]
    assert setup._SELECTORS["finish"] not in clicks
    assert setup._SELECTORS["source_other_text"] in driver.values

    class BadFill(_Driver):
        async def extract(self, selector, mode):
            if selector["value"] == setup._SELECTORS["name"]:
                return "different name"
            return await super().extract(selector, mode)

    changed = BadFill()
    with pytest.raises(ValueError, match="name did not fill"):
        await setup._run_fixed_setup(changed, "Sentinel H1 Research", {})
    assert not any(item[0] == "click" for item in changed.calls)


@pytest.mark.asyncio
async def test_create_claim_is_durable_and_prevents_second_submit(monkeypatch, tmp_path):
    envelope = _envelope()
    receipt = {
        "job_id": JOB_ID, "attempt_id": "e" * 32,
        "persona_id": "f" * 32, "pending_window_id": "1" * 32,
        "native_session_id": "native-session", "review_marker": MARKER,
    }
    current = SimpleNamespace(
        required_basis_marker=MARKER,
        admit=lambda _envelope: SimpleNamespace(allows=lambda url: url in {
            CREATE_URL, WORKSPACE_URL,
        }),
    )

    async def review(_job_id, _name):
        return None, receipt, REVIEW, current

    async def preflight(_receipt):
        return None

    async def run(_driver, _name, _receipt):
        return CREATE_URL

    class Driver:
        def __init__(self):
            self.clicks = 0

        async def click(self, _selector):
            self.clicks += 1

        async def current_url(self):
            return WORKSPACE_URL

    driver = Driver()

    async def adopt(_session, _pending):
        return driver

    monkeypatch.setattr(setup, "_current_review", review)
    monkeypatch.setattr(setup, "_exact_pending_window", preflight)
    monkeypatch.setattr(setup, "_run_fixed_setup", run)
    monkeypatch.setattr(setup.GhostNativeDriver, "from_pending_window", adopt)
    monkeypatch.setattr(
        setup, "HackerOneClient",
        lambda: SimpleNamespace(credential_username=lambda: "owned_researcher"),
    )
    monkeypatch.setattr(
        setup, "get_orchestrator",
        lambda: SimpleNamespace(verification_lock=lambda _job_id: asyncio.Lock()),
    )
    request = setup.WorkspaceCreateRequest(
        workspace_name="Sentinel H1 Research",
        envelope_id=envelope.envelope_id, review_ref=REVIEW,
    )
    result = await setup.create_doppler_workspace_endpoint(JOB_ID, request, True)
    assert result["workspace_url"] == WORKSPACE_URL
    assert result["account_verified"] is False
    assert result["account_attempt_reserved"] is False
    assert driver.clicks == 1
    claim = tmp_path / "h1_doppler_workspaces" / f"job-{JOB_ID}.json"
    assert claim.exists()
    assert claim.stat().st_mode & 0o777 == 0o600
    assert json.loads(claim.read_text())["cleanup_state"] == "open_created"
    with pytest.raises(HTTPException) as duplicate:
        await setup.create_doppler_workspace_endpoint(JOB_ID, request, True)
    assert duplicate.value.status_code == 409
    assert driver.clicks == 1
