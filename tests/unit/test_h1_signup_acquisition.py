"""The SMTP2GO policy exception is one acquisition GET, never scan scope."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import httpx
import pytest
from fastapi import HTTPException

from core.bounty.h1_active_admission import (
    H1ActiveAdmissionError, fetch_h1_active_snapshot,
)
from core.bounty.h1_client import (
    H1ProgramSnapshot, H1ScopeDTO, H1ScopeElement,
    H1ScopeExclusionsSnapshot, HackerOneClient,
)
from core.foundry.authorization import create_envelope
from core.foundry.h1_staged_signup import requires_h1_signup_review
from core.foundry.h1_signup_acquisition import (
    ORIGIN, PRICING_URL, WORKFLOW, H1SignupAcquisitionError,
    fetch_smtp2go_acquisition_review,
)
from core.foundry.vault import PersonaVault
from core.foundry.recipe import RecipeStep, SignupRecipe, StepKind
from core.foundry.recipe_store import save_recipe
from core.server.routers.foundry import StartSignupRequest, start_signup_endpoint
from core.server.routers.h1_signup_acquisition import (
    SMTP2GOAcquisitionProbeRequest, _observe_pricing_page,
    probe_smtp2go_acquisition_endpoint,
)


USERNAME = "owned_researcher"


@pytest.fixture(autouse=True)
def _isolated_stores(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "personas"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))


def _client(monkeypatch, *, policy=None, state="open", extra_scope=None):
    from core.foundry import h1_signup_acquisition as acquisition

    if policy is None:
        policy = acquisition._POLICY_CLAUSE
    program = H1ProgramSnapshot("smtp2go", policy, state, "a" * 64)
    dto = H1ScopeDTO(
        "smtp2go",
        in_scope=[
            H1ScopeElement("smtp2go.com", "URL", True, None),
            H1ScopeElement("app.smtp2go.com", "URL", True, None),
        ],
        out_of_scope=[H1ScopeElement("support.smtp2go.com", "URL", False, None)],
    )
    if extra_scope is not None:
        (dto.in_scope if extra_scope.eligible_for_bounty else dto.out_of_scope).append(
            extra_scope
        )
    exclusions = H1ScopeExclusionsSnapshot("smtp2go", (), "b" * 64)
    monkeypatch.setattr(HackerOneClient, "credential_username", lambda self: USERNAME)
    monkeypatch.setattr(HackerOneClient, "fetch_program_via_api", lambda self, handle: program)
    monkeypatch.setattr(HackerOneClient, "fetch_via_api", lambda self, handle: dto)
    monkeypatch.setattr(
        HackerOneClient, "fetch_scope_exclusions_via_api",
        lambda self, handle: exclusions,
    )
    return HackerOneClient()


def _signed_pair(review):
    vault = PersonaVault()
    personas = tuple(
        vault.add_persona(label=f"Owned {index}", email=email)
        for index, email in enumerate(review.expected_aliases)
    )
    envelope = create_envelope(
        researcher_identity=USERNAME,
        target_handle="smtp2go",
        authorized_origins=[ORIGIN],
        authorization_basis=(
            f"Reviewed SMTP2GO acquisition {review.required_basis_marker} "
            f"{review.policy_basis_marker}"
        ),
        allowed_workflows=[WORKFLOW],
        signup_persona_ids_by_origin={
            ORIGIN: [persona.persona_id for persona in personas]
        },
        disclosure_attestation=True,
        max_accounts_per_service=2,
    )
    return personas, envelope


def test_review_and_signed_pair_admit_only_policy_named_page(monkeypatch):
    client = _client(monkeypatch)
    review = fetch_smtp2go_acquisition_review(client)
    assert review.expected_aliases == (
        f"{USERNAME}@wearehackerone.com",
        f"{USERNAME}+test@wearehackerone.com",
    )
    personas, envelope = _signed_pair(review)
    admission = review.admit(envelope, personas)
    assert admission.allows(PRICING_URL)
    assert not admission.allows("https://www.smtp2go.com/signup/")
    assert not admission.allows(PRICING_URL + "?plan=free")
    assert not admission.allows("https://app.smtp2go.com/signup")
    with pytest.raises(H1ActiveAdmissionError, match="target_not_bounty_eligible"):
        fetch_h1_active_snapshot(
            client, handle="smtp2go", target_url=PRICING_URL,
        )


@pytest.mark.parametrize("change", [
    "clause_removed", "closed", "explicit_denial", "new_scope_grant",
    "unmodeled_exclusion",
])
def test_review_refuses_missing_policy_or_changed_structured_scope(monkeypatch, change):
    scope = None
    if change == "explicit_denial":
        scope = H1ScopeElement("www.smtp2go.com", "URL", False, None)
    if change == "new_scope_grant":
        scope = H1ScopeElement("www.smtp2go.com", "URL", True, None)
    if change == "unmodeled_exclusion":
        scope = H1ScopeElement("custom HTTP carveout", "OTHER", False, None)
    client = _client(
        monkeypatch,
        policy="policy without free-trial clause" if change == "clause_removed" else None,
        state="paused" if change == "closed" else "open",
        extra_scope=scope,
    )
    with pytest.raises(H1SignupAcquisitionError):
        fetch_smtp2go_acquisition_review(client)


@pytest.mark.parametrize("change", [
    "wrong_alias", "wrong_order", "missing_policy_marker", "extra_origin",
    "wrong_workflow", "wrong_persona_binding", "unsigned",
])
def test_signed_binding_refuses_substitution(monkeypatch, change):
    review = fetch_smtp2go_acquisition_review(_client(monkeypatch))
    personas, envelope = _signed_pair(review)
    if change == "wrong_alias":
        personas[1].email = f"{USERNAME}+other@wearehackerone.com"
    elif change == "wrong_order":
        personas = tuple(reversed(personas))
    elif change == "missing_policy_marker":
        envelope.authorization_basis = review.required_basis_marker
        envelope.sign()
    elif change == "extra_origin":
        envelope.authorized_origins.append("https://app.smtp2go.com")
        envelope.sign()
    elif change == "wrong_workflow":
        envelope.allowed_workflows = ["smtp2go_signup"]
        envelope.sign()
    elif change == "wrong_persona_binding":
        envelope.signup_persona_ids_by_origin = {ORIGIN: [personas[0].persona_id]}
        envelope.sign()
    elif change == "unsigned":
        envelope.attestation_signature = ""
    with pytest.raises(H1SignupAcquisitionError, match="binding_invalid"):
        review.admit(envelope, personas)


def test_policy_digest_drift_requires_new_signed_review(monkeypatch):
    review = fetch_smtp2go_acquisition_review(_client(monkeypatch))
    personas, envelope = _signed_pair(review)
    changed = replace(review, policy_digest="c" * 64, review_digest="d" * 64)
    with pytest.raises(H1SignupAcquisitionError, match="binding_invalid"):
        changed.admit(envelope, personas)


class _Transport:
    def __init__(self, status, *, location=None, html=""):
        self.status = status
        self.location = location
        self.html = html
        self.sent = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def request(self, method, url, **kwargs):
        self.sent.append((method, url, kwargs))
        headers = {}
        if self.location is not None:
            headers["Location"] = self.location
        if self.html:
            headers["Content-Type"] = "text/html"
        return httpx.Response(
            self.status, headers=headers, text=self.html,
            request=httpx.Request(method, url),
        )


def test_production_probe_blocks_unreviewed_redirect_before_second_get(monkeypatch):
    review = fetch_smtp2go_acquisition_review(_client(monkeypatch))
    personas, envelope = _signed_pair(review)
    transport = _Transport(302, location="/signup/?token=secret")
    monkeypatch.setattr(
        "core.server.routers.h1_signup_acquisition.create_sync_client",
        lambda **kwargs: transport,
    )
    response = asyncio.run(probe_smtp2go_acquisition_endpoint(
        SMTP2GOAcquisitionProbeRequest(
            envelope_id=envelope.envelope_id,
            persona_ids=tuple(persona.persona_id for persona in personas),
        ),
        _=True,
    ))
    assert response["target_requests_sent"] == 1
    assert response["response_status"] == 302
    assert response["next_url"] == "https://www.smtp2go.com/signup/"
    assert response["next_url_had_query_or_fragment"] is True
    assert response["refusal"] == "smtp2go_acquisition_redirect_unreviewed"
    assert [(method, url) for method, url, _ in transport.sent] == [
        ("GET", PRICING_URL),
    ]


def test_html_candidate_is_sanitized_and_never_followed(monkeypatch):
    review = fetch_smtp2go_acquisition_review(_client(monkeypatch))
    personas, envelope = _signed_pair(review)
    transport = _Transport(
        200, html='<a href="https://app.smtp2go.com/signup?campaign=secret">Start</a>',
    )
    monkeypatch.setattr(
        "core.server.routers.h1_signup_acquisition.create_sync_client",
        lambda **kwargs: transport,
    )
    result = _observe_pricing_page(review.admit(envelope, personas), USERNAME)
    assert result["signup_link_candidate"] == "https://app.smtp2go.com/signup"
    assert result["candidate_had_query_or_fragment"] is True
    assert result["refusal"] == "smtp2go_acquisition_link_unreviewed"
    assert len(transport.sent) == 1


def test_external_signup_link_is_not_surfaced_or_followed(monkeypatch):
    review = fetch_smtp2go_acquisition_review(_client(monkeypatch))
    personas, envelope = _signed_pair(review)
    transport = _Transport(
        200, html='<a href="https://other.example/signup">Start</a>',
    )
    monkeypatch.setattr(
        "core.server.routers.h1_signup_acquisition.create_sync_client",
        lambda **kwargs: transport,
    )
    result = _observe_pricing_page(review.admit(envelope, personas), USERNAME)
    assert "signup_link_candidate" not in result
    assert result["refusal"] == "smtp2go_acquisition_signup_path_not_observed"
    assert len(transport.sent) == 1


def test_missing_alias_refuses_before_target_request(monkeypatch):
    fetch_smtp2go_acquisition_review(_client(monkeypatch))
    request = SMTP2GOAcquisitionProbeRequest(
        envelope_id="a" * 32, persona_ids=("missing-1", "missing-2"),
    )
    with pytest.raises(HTTPException) as error:
        asyncio.run(probe_smtp2go_acquisition_endpoint(request, _=True))
    assert error.value.status_code == 409


def test_acquisition_envelope_cannot_launch_generic_signup(monkeypatch):
    _client(monkeypatch)
    review = fetch_smtp2go_acquisition_review(HackerOneClient())
    personas, envelope = _signed_pair(review)
    recipe = SignupRecipe(
        service_handle=WORKFLOW,
        name="Attempted reuse of acquisition authority",
        origin=ORIGIN,
        steps=[
            RecipeStep(kind=StepKind.NAVIGATE, url=PRICING_URL),
            RecipeStep(
                kind=StepKind.CLICK,
                selector={"by": "css", "value": "button[type=submit]"},
                metadata={"account_creation_submit": True},
            ),
        ],
    )
    save_recipe(recipe)
    assert requires_h1_signup_review(recipe, envelope)
    assert requires_h1_signup_review(recipe, None)
    monkeypatch.setattr(
        "core.foundry.signup.get_orchestrator",
        lambda: (_ for _ in ()).throw(AssertionError("browser launched")),
    )
    with pytest.raises(HTTPException) as error:
        asyncio.run(start_signup_endpoint(
            StartSignupRequest(
                recipe_id=recipe.recipe_id,
                persona_id=personas[0].persona_id,
                envelope_id=envelope.envelope_id,
            ),
            _=True,
        ))
    assert error.value.status_code == 409
    assert error.value.detail == "h1_staged_signup_admission_unavailable"


def test_probe_rechecks_current_policy_after_pacer_wait(monkeypatch):
    _client(monkeypatch)
    review = fetch_smtp2go_acquisition_review(HackerOneClient())
    personas, envelope = _signed_pair(review)

    class DriftPacer:
        async def before_request(self):
            monkeypatch.setattr(
                HackerOneClient, "fetch_program_via_api",
                lambda self, handle: H1ProgramSnapshot(
                    "smtp2go", "free trial clause removed", "open", "c" * 64,
                ),
            )

    monkeypatch.setattr(
        "core.server.routers.h1_signup_acquisition._PACER", DriftPacer(),
    )
    monkeypatch.setattr(
        "core.server.routers.h1_signup_acquisition.create_sync_client",
        lambda **kwargs: (_ for _ in ()).throw(AssertionError("target GET sent")),
    )
    with pytest.raises(HTTPException) as error:
        asyncio.run(probe_smtp2go_acquisition_endpoint(
            SMTP2GOAcquisitionProbeRequest(
                envelope_id=envelope.envelope_id,
                persona_ids=tuple(persona.persona_id for persona in personas),
            ),
            _=True,
        ))
    assert error.value.status_code == 409
    assert error.value.detail == "h1_signup_acquisition_policy_unreviewed"


def test_same_envelope_cannot_replay_pricing_get(monkeypatch):
    review = fetch_smtp2go_acquisition_review(_client(monkeypatch))
    personas, envelope = _signed_pair(review)
    transport = _Transport(200, html="<html></html>")
    monkeypatch.setattr(
        "core.server.routers.h1_signup_acquisition.create_sync_client",
        lambda **kwargs: transport,
    )

    class NoWaitPacer:
        async def before_request(self):
            pass

    monkeypatch.setattr(
        "core.server.routers.h1_signup_acquisition._PACER", NoWaitPacer(),
    )
    req = SMTP2GOAcquisitionProbeRequest(
        envelope_id=envelope.envelope_id,
        persona_ids=tuple(persona.persona_id for persona in personas),
    )
    assert asyncio.run(probe_smtp2go_acquisition_endpoint(req, _=True))[
        "target_requests_sent"
    ] == 1
    with pytest.raises(HTTPException) as error:
        asyncio.run(probe_smtp2go_acquisition_endpoint(req, _=True))
    assert error.value.status_code == 409
    assert error.value.detail == "h1_signup_acquisition_probe_already_reserved"
    assert len(transport.sent) == 1


def test_concurrent_replays_have_one_durable_winner(monkeypatch):
    review = fetch_smtp2go_acquisition_review(_client(monkeypatch))
    personas, envelope = _signed_pair(review)
    transport = _Transport(200, html="<html></html>")
    monkeypatch.setattr(
        "core.server.routers.h1_signup_acquisition.create_sync_client",
        lambda **kwargs: transport,
    )

    class NoWaitPacer:
        async def before_request(self):
            pass

    monkeypatch.setattr(
        "core.server.routers.h1_signup_acquisition._PACER", NoWaitPacer(),
    )
    req = SMTP2GOAcquisitionProbeRequest(
        envelope_id=envelope.envelope_id,
        persona_ids=tuple(persona.persona_id for persona in personas),
    )

    async def both():
        return await asyncio.gather(
            probe_smtp2go_acquisition_endpoint(req, _=True),
            probe_smtp2go_acquisition_endpoint(req, _=True),
            return_exceptions=True,
        )

    results = asyncio.run(both())
    assert sum(isinstance(item, dict) for item in results) == 1
    errors = [item for item in results if isinstance(item, HTTPException)]
    assert len(errors) == 1
    assert errors[0].status_code == 409
    assert errors[0].detail == "h1_signup_acquisition_probe_already_reserved"
    assert len(transport.sent) == 1


def test_reservation_is_atomic_across_concurrent_workers(monkeypatch):
    review = fetch_smtp2go_acquisition_review(_client(monkeypatch))
    personas, envelope = _signed_pair(review)
    admission = review.admit(envelope, personas)

    def reserve():
        try:
            admission.reserve_once()
            return "reserved"
        except H1SignupAcquisitionError as exc:
            return str(exc)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [future.result() for future in (
            pool.submit(reserve), pool.submit(reserve),
        )]
    assert sorted(results) == [
        "h1_signup_acquisition_probe_already_reserved", "reserved",
    ]


def test_route_is_registered_in_production_app():
    from core.server.api import app

    paths = app.openapi()["paths"]
    assert "/v1/foundry/signup-acquisition/smtp2go/review" in paths
    assert "/v1/foundry/signup-acquisition/smtp2go/probe" in paths
