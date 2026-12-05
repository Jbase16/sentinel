"""Program-required request attribution must be distinguished from advice."""

from __future__ import annotations

import asyncio

import pytest

from core.bounty.h1_attribution import required_per_request_header
from core.foundry.signup import SignupJobState, SignupOrchestrator
from core.foundry.vault import PersonaVault


@pytest.mark.parametrize(("policy", "expected"), [
    (
        "Use a unique header (X-Bug-Bounty:HackerOne-username) in requests.",
        "X-Bug-Bounty",
    ),
    ("You must include X-Researcher-Id in every request.", "X-Researcher-Id"),
    ("Add X-Researcher-Id to all traffic.", "X-Researcher-Id"),
    (
        "Researchers should add a header such as X-HackerOne-Research "
        "with their username in requests.",
        None,
    ),
    ("X-Bug-Bounty identifies researchers.", None),
    ("", None),
])
def test_required_per_request_header(policy, expected):
    assert required_per_request_header(policy) == expected


def test_unavailable_program_policy_fails_closed():
    with pytest.raises(ValueError, match="policy is unavailable"):
        required_per_request_header(None)


def test_production_only_rule_does_not_cover_syfe_uat_target():
    policy = (
        "Include the header `X-HackerOne-Research: [H1 username]` on all "
        "production requests, including API requests."
    )
    assert required_per_request_header(
        policy, target_url="https://uat-bugbounty.nonprod.syfe.com/",
    ) is None
    assert required_per_request_header(
        policy, target_url="https://app.syfe.com/",
    ) == "X-HackerOne-Research"


def test_unqualified_neon_rule_covers_staging_target():
    assert required_per_request_header(
        "Use a unique header (X-Bug-Bounty:HackerOne-username) in requests.",
        target_url="https://console-stage.neon.build/",
    ) == "X-Bug-Bounty"


def test_native_signup_rechecks_required_header_before_attempt_or_window(
    monkeypatch, tmp_path,
):
    from tests.unit.test_h1_staged_signup import MARKER, USERNAME, _setup, _stub_h1

    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "personas"))
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    request, recipe, persona, envelope = _setup()
    _stub_h1(
        monkeypatch, stub_orchestrator=False,
        policy="Use X-Bug-Bounty: HackerOne-username in requests.",
    )
    launched = []

    async def factory():
        launched.append(True)
        raise AssertionError("native driver must not launch")

    vault = PersonaVault()
    orchestrator = SignupOrchestrator(driver_factory=factory, vault=vault)

    async def run():
        job = await orchestrator.start(
            request.recipe_id, persona.persona_id,
            envelope_id=request.envelope_id, native_egress_origin=recipe.origin,
            h1_credential_username=USERNAME,
            reviewed_objects=(recipe, persona, envelope, MARKER),
        )
        return await orchestrator.wait_for_job(job.job_id)

    job = asyncio.run(run())
    assert job.state is SignupJobState.FAILED
    assert "h1_native_per_request_attribution_unavailable" in job.error
    assert launched == []
    assert vault.audit_records() == []
