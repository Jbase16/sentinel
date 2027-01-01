"""Authenticated page resources need a proved login and separate read authority."""

from __future__ import annotations

import copy
from dataclasses import replace
import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.authorization import create_envelope, get_envelope, save_envelope
from core.server.routers import h1_authenticated_resources as route
from core.server.routers import h1_provisioned_login as login
from core.server.routers import h1_signup_entry as entry
from tests.unit import test_h1_provisioned_login as existing

PAGE = existing.ORIGIN + "/workspace"


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "vault"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    login._SESSIONS.clear()
    login._PACERS.clear()
    entry._OBSERVATIONS.clear()
    entry._PACERS.clear()
    route._ACTIVE_HANDOFFS.clear()


async def setup(monkeypatch):
    persona, request, original_calls = existing._setup(monkeypatch)

    class Pacer:
        async def before_request(self):
            return None

    monkeypatch.setattr(login, "H1RequestPacer", lambda **_: Pacer())
    reviewed, original_envelope = await existing._review_and_sign(request)
    started = await login.start_provisioned_login(
        login.ProvisionedLoginStartRequest(
            **request.model_dump(),
            review_ref=reviewed["review_ref"],
            envelope_id=original_envelope.envelope_id,
        ),
        _=None,
    )
    verified = await login.verify_provisioned_login(
        login.ProvisionedLoginSessionRequest(session_ref=started["session_ref"]), _=None
    )
    assert verified["state"] == "verified"
    session = login._SESSIONS[started["session_ref"]]
    binding = SimpleNamespace(
        persona_id=persona.persona_id,
        session_id=session.native_session_id,
        current_url=PAGE,
        native_resource_manifest_digest=None,
    )
    state = SimpleNamespace(
        persona=persona,
        session=session,
        binding=binding,
        original_envelope=original_envelope,
        calls=[],
        on_snapshot=None,
        allowed=True,
        marker=existing.MARKER,
        response_changes={},
    )

    async def current_binding(_persona):
        assert _persona == persona.persona_id
        return copy.copy(binding)

    class Snapshot:
        handle = "pilot"
        target_origin = existing.ORIGIN
        target_url = PAGE
        program = SimpleNamespace(policy="")

        @property
        def review_digest(self):
            return state.marker.rsplit(":", 1)[1]

        @property
        def required_basis_marker(self):
            return state.marker

        def allows_native_resource(self, url):
            return state.allowed and url.startswith(
                ("https://static.example.test/", existing.ORIGIN + "/")
            )

        def admit(self, envelope):
            assert self.required_basis_marker in envelope.authorization_basis.split()
            return SimpleNamespace(allows=lambda url: state.allowed and url == PAGE)

    monkeypatch.setattr(
        route,
        "HackerOneClient",
        lambda: SimpleNamespace(credential_username=lambda: existing.USERNAME),
    )
    monkeypatch.setattr(
        route, "fetch_h1_active_snapshot", lambda *_args, **_kwargs: Snapshot()
    )
    monkeypatch.setattr(route.driver, "persona_session_binding", current_binding)

    async def command(command, *, timeout):
        state.calls.append(command)
        assert command["command"] == "h1_authenticated_page_resource_snapshot"
        assert command["args"] == {
            "persona": persona.persona_id,
            "expected_session_id": session.native_session_id,
            "expected_native_resource_manifest_digest": None,
            "page_url": PAGE,
        }
        assert timeout == 10.0
        result = {
            "persona_id": persona.persona_id,
            "session_id": session.native_session_id,
            "native_resource_manifest_digest": None,
            "snapshot": {
                "source_url": PAGE,
                "document_sha256": "b" * 64,
                "document_bytes": 1500,
                "module_import_map_present": False,
                "resource_candidates": [
                    {
                        "url": "https://static.example.test/workspace.js",
                        "resource_type": "script",
                        "top_page_url": PAGE,
                    }
                ],
            },
        }
        result.update(state.response_changes)
        if state.on_snapshot:
            state.on_snapshot()
        return result

    monkeypatch.setattr(route.driver.node_manager, "send_command", command)
    state.original_calls = original_calls
    return state


async def request_for(state):
    reviewed = await route.review_authenticated_resources(
        route.AuthenticatedResourceReviewRequest(session_ref=state.session.session_ref),
        _=None,
    )
    envelope = create_envelope(
        researcher_identity=existing.USERNAME,
        target_handle="pilot",
        authorized_origins=[existing.ORIGIN],
        authorization_basis=reviewed["review_ref"] + " " + reviewed["review_marker"],
        allowed_workflows=[reviewed["workflow"]],
        max_accounts_per_service=0,
        disclosure_attestation=True,
    )
    return route.AuthenticatedResourceObserveRequest(
        session_ref=state.session.session_ref,
        review_ref=reviewed["review_ref"],
        envelope_id=envelope.envelope_id,
    )


@pytest.mark.asyncio
async def test_verified_login_feeds_bound_content_free_observation_without_navigation(
    monkeypatch,
):
    state = await setup(monkeypatch)
    request = await request_for(state)
    assert state.calls == []
    original_calls = list(state.original_calls)
    result = await route.observe_authenticated_resources(request, _=None)
    assert len(state.calls) == 1
    assert (
        state.original_calls[len(original_calls) :]
        == [("review", existing.LOGIN), ("review", existing.IDENTITY)] * 2
    )
    assert result["target_requests_sent"] == result["navigation_count"] == 0
    assert (
        result["eligible_signup_urls"] == []
        and result["account_creation_authority"] is False
    )
    assert result["source_authentication"] == "verified_native_session"
    retained = entry._OBSERVATIONS[result["observation_ref"]]
    assert retained.source_kind == "native_authenticated_dom"
    assert retained.source_url == PAGE and retained.eligible_signup_urls == ()
    assert retained.resource_candidates == (
        ("https://static.example.test/workspace.js", "script", PAGE),
    )
    assert (
        json.loads(retained.source_provenance_json)["identity_capsule_sha256"]
        == state.session.capsule_sha256
    )
    assert state.persona.email not in json.dumps(result)
    assert state.session.state == "verified"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        "pending",
        "missing_proof",
        "tampered_capsule",
        "expired_login",
        "session",
        "origin",
        "digest",
        "scope",
    ],
)
async def test_unverified_stale_or_changed_login_never_dispatches_observation(
    monkeypatch, change
):
    state = await setup(monkeypatch)
    request = await request_for(state)
    if change == "pending":
        state.session.state = "pending_identity"
    elif change == "missing_proof":
        state.session.provenance_root = None
    elif change == "tampered_capsule":
        state.session.capsule_sha256 = "sha256:" + "f" * 64
    elif change == "expired_login":
        envelope = get_envelope(state.session.envelope_id)
        envelope.expires_at = envelope.created_at - 1
        envelope.sign()
        save_envelope(envelope)
    elif change == "session":
        state.binding.session_id = "other-session"
    elif change == "origin":
        state.binding.current_url = "https://other.example.test/workspace"
    elif change == "digest":
        state.binding.native_resource_manifest_digest = (
            "h1_native_resource_sha256:" + "a" * 64
        )
    elif change == "scope":
        state.allowed = False
    with pytest.raises(HTTPException) as error:
        await route.observe_authenticated_resources(request, _=None)
    assert error.value.status_code == 409
    assert state.calls == [] and entry._OBSERVATIONS == {}


@pytest.mark.asyncio
async def test_verified_resource_observation_outlives_pending_login_deadline(monkeypatch):
    state = await setup(monkeypatch)
    state.session.started_at -= 2 * login._SESSION_TTL
    request = await request_for(state)
    result = await route.observe_authenticated_resources(request, _=None)
    assert result["source_authentication"] == "verified_native_session"
    assert result["target_requests_sent"] == result["navigation_count"] == 0
    assert len(state.calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        "accounts",
        "workflow",
        "researcher",
        "persona_grant",
        "missing_profile",
        "expired",
        "old_login_envelope",
    ],
)
async def test_observation_requires_exact_separate_zero_account_authority(
    monkeypatch, change
):
    state = await setup(monkeypatch)
    request = await request_for(state)
    envelope = get_envelope(request.envelope_id)
    if change == "accounts":
        envelope.max_accounts_per_service = 1
    elif change == "workflow":
        envelope.allowed_workflows = ["other"]
    elif change == "researcher":
        envelope.researcher_identity = "other"
    elif change == "persona_grant":
        envelope.provisioned_persona_ids_by_origin = {
            existing.ORIGIN: [state.persona.persona_id]
        }
    elif change == "missing_profile":
        envelope.authorization_basis = existing.MARKER
    elif change == "expired":
        envelope.expires_at = envelope.created_at - 1
    elif change == "old_login_envelope":
        request.envelope_id = state.original_envelope.envelope_id
    if change != "old_login_envelope":
        envelope.sign()
        save_envelope(envelope)
    with pytest.raises(HTTPException):
        await route.observe_authenticated_resources(request, _=None)
    assert state.calls == [] and entry._OBSERVATIONS == {}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        "native_session",
        "native_persona",
        "native_digest",
        "page",
        "scope",
        "proof",
        "envelope",
        "oversize",
        "extra_body",
    ],
)
async def test_drift_and_unbound_snapshot_never_retain_observation(monkeypatch, change):
    state = await setup(monkeypatch)
    request = await request_for(state)
    if change == "native_session":
        state.response_changes["session_id"] = "other"
    elif change == "native_persona":
        state.response_changes["persona_id"] = "f" * 32
    elif change == "native_digest":
        state.response_changes["native_resource_manifest_digest"] = "different"
    elif change == "page":
        state.on_snapshot = lambda: setattr(
            state.binding, "current_url", PAGE + "/other"
        )
    elif change == "scope":
        state.on_snapshot = lambda: setattr(
            state, "marker", "h1_active_review_sha256:" + "f" * 64
        )
    elif change == "proof":
        state.on_snapshot = lambda: setattr(
            state.session, "capsule_sha256", "sha256:" + "f" * 64
        )
    elif change == "envelope":

        def expire():
            envelope = get_envelope(request.envelope_id)
            envelope.expires_at = envelope.created_at - 1
            envelope.sign()
            save_envelope(envelope)

        state.on_snapshot = expire
    elif change == "oversize":
        state.response_changes["snapshot"] = {
            "source_url": PAGE,
            "document_sha256": "b" * 64,
            "document_bytes": entry._BODY_LIMIT + 1,
            "resource_candidates": [],
        }
    elif change == "extra_body":
        state.response_changes["raw_html"] = "not allowed"
    with pytest.raises(HTTPException):
        await route.observe_authenticated_resources(request, _=None)
    assert len(state.calls) == 1 and entry._OBSERVATIONS == {}


@pytest.mark.asyncio
async def test_authenticated_resource_source_enters_existing_module_review(monkeypatch):
    from tests.unit import test_h1_native_module_observation as modules

    request, _, _, _ = await modules._context(monkeypatch)
    ref = request.source_observation_ref
    entry._OBSERVATIONS[ref] = replace(
        entry._OBSERVATIONS[ref], source_kind="native_authenticated_dom"
    )
    calls = []
    modules._install_graph(monkeypatch, calls)
    result = await entry.observe_h1_module_resources_endpoint(request, _=True)
    assert len(calls) == 1 and result["account_creation_authority"] is False
    assert result["eligible_signup_urls"] == []


@pytest.mark.asyncio
async def test_authenticated_page_can_be_explicit_additional_resource_context(
    monkeypatch,
):
    from tests.unit import test_h1_native_page_contexts as contexts

    primary, _, _, _ = await contexts._context(monkeypatch)
    observed, _, _ = await contexts._additional_page(monkeypatch)
    ref = observed["observation_ref"]
    entry._OBSERVATIONS[ref] = replace(
        entry._OBSERVATIONS[ref], source_kind="native_authenticated_dom"
    )
    result = await entry.review_h1_signup_resources_endpoint(
        contexts._review_request(primary, [ref]), _=True
    )
    assert result["native_resource_manifest"]["schema_version"] == 3
    assert result["account_creation_authority"] is False


def test_authenticated_resource_routes_are_registered_in_production():
    from core.server.api import app

    paths = app.openapi()["paths"]
    assert "/v1/foundry/h1-provisioned-login/resources/review" in paths
    assert "/v1/foundry/h1-provisioned-login/resources/observe" in paths
    for action in ("handoff-review", "handoff", "handoff-reconcile"):
        assert "/v1/foundry/h1-provisioned-login/resources/" + action in paths


async def handoff_setup(monkeypatch):
    from core.bounty.h1_active_admission import fetch_h1_active_snapshot
    from core.bounty.h1_client import (
        HackerOneClient, H1ProgramSnapshot, H1ScopeDTO, H1ScopeElement,
        H1ScopeExclusionsSnapshot,
    )

    state = await setup(monkeypatch)
    observed = await route.observe_authenticated_resources(await request_for(state), _=None)
    client = HackerOneClient()
    monkeypatch.setattr(HackerOneClient, "credential_username", lambda _: existing.USERNAME)
    monkeypatch.setattr(HackerOneClient, "fetch_program_via_api", lambda *_: H1ProgramSnapshot(
        "pilot", "", "open", "b" * 64,
    ))
    monkeypatch.setattr(HackerOneClient, "fetch_via_api", lambda *_: H1ScopeDTO(
        "pilot", [H1ScopeElement(host, "Domain", True, "") for host in (
            "stage.example.test", "static.example.test",
        )], [],
    ))
    monkeypatch.setattr(HackerOneClient, "fetch_scope_exclusions_via_api", lambda *_: H1ScopeExclusionsSnapshot(
        "pilot", (), "c" * 64,
    ))
    snapshot = replace(fetch_h1_active_snapshot(client, handle="pilot", target_url=PAGE), review_digest="a" * 64)
    monkeypatch.setattr(route, "fetch_h1_active_snapshot", lambda *_args, **_kwargs: snapshot)
    monkeypatch.setattr(entry, "fetch_h1_active_snapshot", lambda *_args, **_kwargs: snapshot)
    monkeypatch.setattr(entry, "HackerOneClient", lambda: client)
    review_request = route.AuthenticatedResourceHandoffReviewRequest(
        session_ref=state.session.session_ref,
        source_observation_ref=observed["observation_ref"],
        resources=[entry.NativeResourceSelection(
            url="https://static.example.test/workspace.js", resource_type="script", top_page_url=PAGE,
        )],
    )
    reviewed = await route.review_authenticated_resource_handoff(review_request, _=None)
    envelope = create_envelope(
        researcher_identity=existing.USERNAME, target_handle="pilot", authorized_origins=[existing.ORIGIN],
        authorization_basis=" ".join([reviewed["review_ref"], reviewed["review_marker"], reviewed["native_resource_manifest_digest"]]),
        allowed_workflows=[reviewed["workflow"]], max_accounts_per_service=0, disclosure_attestation=True,
    )
    request = route.AuthenticatedResourceHandoffRequest(
        **review_request.model_dump(), review_ref=reviewed["review_ref"], envelope_id=envelope.envelope_id,
    )
    state.handoff_calls = []
    state.handoff_fault = None

    async def command(command, *, timeout):
        state.handoff_calls.append(command)
        assert command["command"] == "h1_authenticated_resource_handoff"
        assert timeout == 15.0
        args = command["args"]
        assert args["expected_session_id"] == state.session.native_session_id
        assert args["expected_native_resource_manifest_digest"] is None
        if state.handoff_fault == "before_install":
            raise RuntimeError("native compile refused")
        state.binding.native_resource_manifest_digest = args["native_resource_manifest_digest"]
        if state.handoff_fault == "lost_reply":
            raise TimeoutError("response lost after native installation")
        if state.handoff_fault == "expired":
            envelope.expires_at = envelope.created_at - 1
            save_envelope(envelope)
        result = {
            "persona_id": state.persona.persona_id, "session_id": state.session.native_session_id,
            "previous_native_resource_manifest_digest": None,
            "native_resource_manifest_digest": args["native_resource_manifest_digest"], "page_url": PAGE,
        }
        if state.handoff_fault == "wrong_reply":
            result["session_id"] = "changed"
        return result

    monkeypatch.setattr(route.driver.node_manager, "send_command", command)
    return state, request, reviewed, envelope


@pytest.mark.asyncio
async def test_handoff_preserves_verified_login_and_updates_only_signed_active_policy(monkeypatch):
    state, request, reviewed, _ = await handoff_setup(monkeypatch)
    original = state.session.review.model_dump()
    result = await route.handoff_authenticated_resources(request, _=None)
    assert result["state"] == "applied" and result["session_preserved"] is True
    assert result["resource_policy_changes"] == 1
    assert result["navigation_count"] == result["target_requests_sent"] == 0
    assert result["account_creation_authority"] is False
    assert state.session.review.model_dump() == original
    assert len(state.handoff_calls) == 1
    receipt = route._read_receipt(result["receipt_ref"])
    assert receipt["state"] == "applied"
    assert route._receipt_path(result["receipt_ref"]).stat().st_mode & 0o777 == 0o600
    refreshed = await route.review_authenticated_resources(
        route.AuthenticatedResourceReviewRequest(session_ref=state.session.session_ref), _=None,
    )
    assert refreshed["native_resource_manifest_digest"] == reviewed["native_resource_manifest_digest"]
    with pytest.raises(HTTPException):
        await route.handoff_authenticated_resources(request, _=None)
    assert len(state.handoff_calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", ["lost_reply", "wrong_reply"])
async def test_uncertain_handoff_reconciles_without_repeating_native_install(monkeypatch, fault):
    state, request, reviewed, _ = await handoff_setup(monkeypatch)
    state.handoff_fault = fault
    with pytest.raises(HTTPException):
        await route.handoff_authenticated_resources(request, _=None)
    assert route._ACTIVE_HANDOFFS == {}
    with pytest.raises(HTTPException):
        await route.handoff_authenticated_resources(request, _=None)
    result = await route.reconcile_authenticated_resource_handoff(request, _=None)
    assert result["state"] == "reconciled"
    assert result["native_resource_manifest_digest"] == reviewed["native_resource_manifest_digest"]
    assert len(state.handoff_calls) == 1
    again = await route.reconcile_authenticated_resource_handoff(request, _=None)
    assert again == result and len(state.handoff_calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", ["before_install", "expired"])
async def test_failed_or_expired_handoff_never_changes_active_receipt(monkeypatch, fault):
    state, request, _, _ = await handoff_setup(monkeypatch)
    state.handoff_fault = fault
    with pytest.raises(HTTPException):
        await route.handoff_authenticated_resources(request, _=None)
    assert route._ACTIVE_HANDOFFS == {}
    with pytest.raises(HTTPException):
        await route.reconcile_authenticated_resource_handoff(request, _=None)
    assert len(state.handoff_calls) == 1
    if fault == "before_install":
        assert state.binding.native_resource_manifest_digest is None


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", ["session", "digest", "page", "source", "capsule", "selection", "authority", "expired_observation"])
async def test_handoff_drift_or_unreviewed_selection_refuses_before_dispatch(monkeypatch, fault):
    state, request, _, envelope = await handoff_setup(monkeypatch)
    if fault == "session":
        state.binding.session_id = "different"
    elif fault == "digest":
        state.binding.native_resource_manifest_digest = "h1_native_resource_sha256:" + "f" * 64
    elif fault == "page":
        state.binding.current_url += "/other"
    elif fault == "source":
        observation = entry._OBSERVATIONS[request.source_observation_ref]
        entry._OBSERVATIONS[request.source_observation_ref] = replace(observation, source_kind="native_dom")
    elif fault == "capsule":
        state.session.capsule_sha256 = "f" * 64
    elif fault == "selection":
        request.resources[0].url = "https://static.example.test/unobserved.js"
    elif fault == "authority":
        envelope.authorization_basis = envelope.authorization_basis.replace("h1_native_resource_sha256:", "wrong:")
        save_envelope(envelope)
    elif fault == "expired_observation":
        observation = entry._OBSERVATIONS[request.source_observation_ref]
        entry._OBSERVATIONS[request.source_observation_ref] = replace(
            observation, observed_at=observation.observed_at - entry._OBSERVATION_TTL,
        )
    with pytest.raises(HTTPException):
        await route.handoff_authenticated_resources(request, _=None)
    assert state.handoff_calls == [] and route._ACTIVE_HANDOFFS == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", ["disk", "signature", "native_digest", "capsule", "expired_authority"])
async def test_applied_handoff_requires_intact_current_receipt_and_authority(monkeypatch, fault):
    state, request, _, envelope = await handoff_setup(monkeypatch)
    result = await route.handoff_authenticated_resources(request, _=None)
    if fault == "disk":
        receipt = route._read_receipt(result["receipt_ref"])
        receipt["review"]["native_resource_manifest_digest"] = "h1_native_resource_sha256:" + "d" * 64
        route._write_receipt(receipt)
    elif fault == "signature":
        envelope.authorization_basis += " changed"
        save_envelope(envelope)
    elif fault == "native_digest":
        state.binding.native_resource_manifest_digest = None
    elif fault == "capsule":
        state.session.capsule_sha256 = "f" * 64
    elif fault == "expired_authority":
        envelope.expires_at = envelope.created_at - 1
        save_envelope(envelope)
    with pytest.raises(HTTPException):
        await route.review_authenticated_resources(
            route.AuthenticatedResourceReviewRequest(session_ref=state.session.session_ref), _=None,
        )
    assert len(state.handoff_calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", [None, "wrong_session", "cycle", "anonymous_parent"])
async def test_module_chain_must_end_at_this_verified_native_session(monkeypatch, fault):
    state, request, _, _ = await handoff_setup(monkeypatch)
    root_ref = request.source_observation_ref
    root = entry._OBSERVATIONS[root_ref]
    if fault == "wrong_session":
        provenance = json.loads(root.source_provenance_json)
        provenance["login_session_ref"] = "h1_provisioned_login_session:" + "f" * 64
        entry._OBSERVATIONS[root_ref] = replace(root, source_provenance_json=json.dumps(provenance))
    elif fault == "anonymous_parent":
        entry._OBSERVATIONS[root_ref] = replace(root, source_kind="native_dom")
    graph_ref = "h1_signup_entry_observation:" + "e" * 64
    entry._OBSERVATIONS[graph_ref] = replace(
        root, source_kind="native_module_graph",
        source_provenance_json=json.dumps({
            "source_observation_ref": graph_ref if fault == "cycle" else root_ref,
        }),
    )
    review_req = route.AuthenticatedResourceHandoffReviewRequest(
        **request.model_dump(exclude={"review_ref", "envelope_id", "source_observation_ref"}),
        source_observation_ref=graph_ref,
    )
    if fault:
        with pytest.raises(HTTPException):
            await route.review_authenticated_resource_handoff(review_req, _=None)
    else:
        reviewed = await route.review_authenticated_resource_handoff(review_req, _=None)
        assert reviewed["source_observation_ref"] == graph_ref
        assert reviewed["login_session_ref"] == state.session.session_ref
    assert state.handoff_calls == []


async def large_handoff_setup(monkeypatch):
    state, original, _, _ = await handoff_setup(monkeypatch)
    parent = entry._OBSERVATIONS[original.source_observation_ref]
    reference = "h1_signup_entry_observation:" + "d" * 64
    resources = [
        entry.NativeResourceSelection(
            url="https://static.example.test/" + "module-segment-" * 10 + str(index) + ".js",
            resource_type="script", top_page_url=PAGE,
        ) for index in range(654)
    ]
    entry._OBSERVATIONS[reference] = replace(
        parent, source_kind="native_module_graph",
        resource_candidates=tuple((item.url, item.resource_type, item.top_page_url) for item in resources),
        source_provenance_json=json.dumps({"source_observation_ref": original.source_observation_ref}),
    )
    review_request = route.AuthenticatedResourceHandoffReviewRequest(
        session_ref=state.session.session_ref, source_observation_ref=reference, resources=resources,
    )
    reviewed = await route.review_authenticated_resource_handoff(review_request, _=None)
    envelope = create_envelope(
        researcher_identity=existing.USERNAME, target_handle="pilot", authorized_origins=[existing.ORIGIN],
        authorization_basis=" ".join([reviewed["review_ref"], reviewed["review_marker"], reviewed["native_resource_manifest_digest"]]),
        allowed_workflows=[reviewed["workflow"]], max_accounts_per_service=0, disclosure_attestation=True,
    )
    request = route.AuthenticatedResourceHandoffRequest(
        **review_request.model_dump(), review_ref=reviewed["review_ref"], envelope_id=envelope.envelope_id,
    )
    return state, request, reviewed


@pytest.mark.asyncio
@pytest.mark.parametrize("lost_reply", [False, True])
async def test_large_handoff_receipt_remains_readable_for_active_context_and_reconciliation(monkeypatch, lost_reply):
    state, request, reviewed = await large_handoff_setup(monkeypatch)
    if lost_reply:
        state.handoff_fault = "lost_reply"
        with pytest.raises(HTTPException):
            await route.handoff_authenticated_resources(request, _=None)
        result = await route.reconcile_authenticated_resource_handoff(request, _=None)
    else:
        result = await route.handoff_authenticated_resources(request, _=None)
    path = route._receipt_path(result["receipt_ref"])
    assert 256 * 1024 < path.stat().st_size < route._MAX_HANDOFF_RECEIPT_BYTES
    receipt = route._read_receipt(result["receipt_ref"])
    assert receipt["state"] == "applied"
    assert len(receipt["review"]["native_resource_manifest"]["resources"]) == 654
    refreshed = await route.review_authenticated_resources(
        route.AuthenticatedResourceReviewRequest(session_ref=state.session.session_ref), _=None,
    )
    assert refreshed["native_resource_manifest_digest"] == reviewed["native_resource_manifest_digest"]
    reconciled = await route.reconcile_authenticated_resource_handoff(request, _=None)
    assert reconciled["state"] == "reconciled" and len(state.handoff_calls) == 1


@pytest.mark.asyncio
async def test_oversize_handoff_receipt_is_rejected_before_claim_or_native_dispatch(monkeypatch):
    state, request, _ = await large_handoff_setup(monkeypatch)
    actual_context = route._handoff_context

    async def oversized_context(req, *, transition=None):
        context, reviewed = await actual_context(req, transition=transition)
        # Inject an oversized upstream context to exercise the actual pre-dispatch
        # receipt guard, without weakening manifest validation or creating traffic.
        reviewed["oversized_context"] = "x" * (3 * 1024 * 1024 + 1)
        return context, reviewed

    monkeypatch.setattr(route, "_handoff_context", oversized_context)
    with pytest.raises(HTTPException):
        await route.handoff_authenticated_resources(request, _=None)
    assert state.handoff_calls == [] and route._ACTIVE_HANDOFFS == {}
    assert not route._receipt_path(route._handoff_receipt_ref(request)).exists()


@pytest.mark.asyncio
async def test_large_completed_collection_preserves_explicit_external_roots_through_handoff(monkeypatch):
    import httpx

    from core.server.routers import h1_module_collections as collections
    from tests.unit.test_h1_module_resources import _Pacer

    state, original, _, _ = await handoff_setup(monkeypatch)
    external_roots = {f"https://cdn.vendor.com/classic-{index}.js" for index in range(3)}
    unapproved = "https://cdn.vendor.com/unapproved-child.js"
    parent = entry._OBSERVATIONS[original.source_observation_ref]
    # The native fixture declares three classic scripts alongside its module
    # entrypoint. Their exact URLs require explicit resource-only permissions.
    entry._OBSERVATIONS[original.source_observation_ref] = replace(
        parent, resource_candidates=parent.resource_candidates + tuple(
            (url, "script", PAGE) for url in sorted(external_roots)
        ),
    )
    initial_selection = [item.model_dump() for item in original.resources] + [
        {"url": url, "resource_type": "script", "top_page_url": PAGE,
         "permission_basis": "observed_page_dependency"}
        for url in sorted(external_roots)
    ]
    reviewed = await entry.review_h1_signup_resources_endpoint(entry.SignupResourceReviewRequest(
        h1_program_handle="pilot", source_observation_ref=original.source_observation_ref,
        resources=initial_selection,
    ), _=True)
    envelope = create_envelope(
        researcher_identity=existing.USERNAME, target_handle="pilot", authorized_origins=[existing.ORIGIN],
        authorization_basis=" ".join([reviewed["review_marker"], original.source_observation_ref,
                                        reviewed["native_resource_manifest_digest"]]),
        allowed_workflows=[reviewed["module_collection_workflow"]], max_accounts_per_service=0,
        disclosure_attestation=True,
    )
    request = entry.SignupModuleObserveRequest(
        h1_program_handle="pilot", source_observation_ref=original.source_observation_ref,
        native_resource_manifest=reviewed["native_resource_manifest"],
        native_resource_manifest_digest=reviewed["native_resource_manifest_digest"],
        envelope_id=envelope.envelope_id,
    )
    monkeypatch.setattr(collections, "HackerOneClient", entry.HackerOneClient)
    monkeypatch.setattr(collections, "fetch_h1_active_snapshot", entry.fetch_h1_active_snapshot)
    entry._PACERS["pilot"] = _Pacer()
    root_body = b"".join(f'import "./part-{index}.js";'.encode() for index in range(653))
    root_body += f'import "{unapproved}"; import("./optional.js");'.encode()
    sent = []

    def handle(req):
        sent.append(str(req.url))
        assert req.method == "GET" and "cookie" not in req.headers and "authorization" not in req.headers
        assert str(req.url) != unapproved
        body = root_body if req.url.path == "/workspace.js" else b"export const ready=true;"
        return httpx.Response(200, headers={"content-type": "text/javascript"}, content=body)

    monkeypatch.setattr(collections, "create_async_client", lambda **_: httpx.AsyncClient(
        transport=httpx.MockTransport(handle),
    ))
    completed = await collections.start_module_collection(request, _=True)
    batches = 1
    while completed["collection_status"] == "incomplete":
        assert "observation_ref" not in completed
        completed = await collections.continue_module_collection(
            collections.ContinueModuleCollectionRequest(collection_ref=completed["collection_ref"]), _=True,
        )
        batches += 1
    assert batches > 1 and completed["target_requests_sent"] == len(sent) == len(set(sent)) == 657
    assert external_roots <= set(sent)
    assert unapproved not in sent and "https://static.example.test/optional.js" not in sent
    selection = [
        {key: item[key] for key in ("url", "resource_type", "top_page_url")}
        | {"permission_basis": "observed_page_dependency" if item["url"] in external_roots else "h1_scope"}
        for item in completed["resource_candidates"]
        if item["url"] in external_roots or item["scope_eligible"] and not item["deferred"]
    ]
    handoff_review_request = route.AuthenticatedResourceHandoffReviewRequest(
        session_ref=state.session.session_ref, source_observation_ref=completed["observation_ref"],
        resources=selection,
    )
    handoff_review = await route.review_authenticated_resource_handoff(handoff_review_request, _=None)
    manifest = handoff_review["native_resource_manifest"]
    assert manifest["schema_version"] == 2 and len(manifest["resources"]) == 657
    assert {item["url"] for item in manifest["resources"]
            if item["permission_basis"] == "observed_page_dependency"} == external_roots
    assert all(item["permission_basis"] == "h1_scope" for item in manifest["resources"]
               if item["url"] not in external_roots)
    handoff_envelope = create_envelope(
        researcher_identity=existing.USERNAME, target_handle="pilot", authorized_origins=[existing.ORIGIN],
        authorization_basis=" ".join([handoff_review["review_ref"], handoff_review["review_marker"],
                                        handoff_review["native_resource_manifest_digest"]]),
        allowed_workflows=[handoff_review["workflow"]], max_accounts_per_service=0, disclosure_attestation=True,
    )
    handoff_request = route.AuthenticatedResourceHandoffRequest(
        **handoff_review_request.model_dump(), review_ref=handoff_review["review_ref"],
        envelope_id=handoff_envelope.envelope_id,
    )
    result = await route.handoff_authenticated_resources(handoff_request, _=None)
    assert result["state"] == "applied" and len(state.handoff_calls) == 1
    assert state.handoff_calls[0]["args"]["native_resource_manifest"] == manifest
    assert route._read_receipt(result["receipt_ref"])["review"]["native_resource_manifest"] == manifest
    reconciled = await route.reconcile_authenticated_resource_handoff(handoff_request, _=None)
    assert reconciled["state"] == "reconciled" and len(state.handoff_calls) == 1
    assert len(sent) == 657
