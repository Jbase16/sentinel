"""Only completed, separately authorized collections become resource evidence."""

from __future__ import annotations

from dataclasses import replace
import json
from types import SimpleNamespace

from fastapi import HTTPException
import httpx
import pytest

from core.bounty import h1_module_resources as modules
from core.foundry.authorization import create_envelope, save_envelope
from core.server.routers import h1_authenticated_resources as authenticated
from core.server.routers import h1_module_collections as route
from core.server.routers import h1_signup_entry as entry
from tests.unit.test_h1_module_resources import _Pacer
from tests.unit.test_h1_native_module_observation import _context
from tests.unit.test_h1_signup_entry import HANDLE, URL, USERNAME, _h1


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    entry._OBSERVATIONS.clear()
    entry._PACERS.clear()


async def setup(monkeypatch, *, root_body=b'import "./child.js";', batch=1):
    request, envelope, observed, _ = await _context(monkeypatch)
    monkeypatch.setattr(modules, "MAX_GRAPH_BATCH_REQUESTS", batch)
    monkeypatch.setattr(route, "MAX_GRAPH_BATCH_REQUESTS", batch)
    envelope.allowed_workflows = [route.collection_workflow(
        request.source_observation_ref, request.native_resource_manifest_digest,
    )]
    save_envelope(envelope)
    entry._PACERS[HANDLE] = _Pacer()
    sent = []

    def handler(req):
        sent.append(str(req.url))
        assert req.method == "GET"
        assert req.headers["X-HackerOne-Research"] == USERNAME
        assert all(key not in req.headers for key in ("cookie", "authorization", "referer", "x-private"))
        body = root_body if req.url.path.endswith("login.js") else b"export const ready = true;"
        return httpx.Response(200, headers={"content-type": "text/javascript"}, content=body)

    monkeypatch.setattr(route, "create_async_client", lambda **_: httpx.AsyncClient(
        transport=httpx.MockTransport(handler), cookies={"private": "secret"},
        auth=("private", "secret"), headers={"X-Private": "secret"}, follow_redirects=True,
    ))
    return request, envelope, observed, sent


def continuation(result):
    return route.ContinueModuleCollectionRequest(collection_ref=result["collection_ref"])


@pytest.mark.asyncio
async def test_production_collection_batches_complete_653_imports_without_partial_review_evidence(monkeypatch):
    body = b"".join(f'import "./part-{index}.js";'.encode() for index in range(653))
    body += b'import("./optional.js"); import "https://cdn.vendor.com/outside.js";'
    request, _, _, sent = await setup(monkeypatch, root_body=body, batch=128)
    original = set(entry._OBSERVATIONS)
    result = await route.start_module_collection(request, _=True)
    batches = [result["batch_requests_sent"]]
    while result["collection_status"] == "incomplete":
        assert "observation_ref" not in result and "resource_candidates" not in result
        assert "module_provenance" not in result
        assert set(entry._OBSERVATIONS) == original
        assert result["pending_count"] > 0
        assert result["account_creation_authority"] is False
        result = await route.continue_module_collection(continuation(result), _=True)
        batches.append(result["batch_requests_sent"])
    assert batches == [128, 128, 128, 128, 128, 14]
    assert result["target_requests_sent"] == len(sent) == len(set(sent)) == 654
    assert result["navigation_count"] == 0 and result["pending_count"] == 0
    assert result["observation_status"] == "native_module_resources_observed"
    record = entry._OBSERVATIONS[result["observation_ref"]]
    assert record.source_kind == "native_module_graph"
    assert len(result["module_provenance"]["module_sources"]) == 654
    candidates = {item["url"]: item for item in result["resource_candidates"]}
    assert candidates["https://static.example.test/optional.js"]["deferred"] is True
    assert candidates["https://cdn.vendor.com/outside.js"]["scope_eligible"] is False
    assert not any(url.endswith(("optional.js", "outside.js")) for url in sent)
    selection = [
        {key: item[key] for key in ("url", "resource_type", "top_page_url")}
        for item in result["resource_candidates"] if item["scope_eligible"] and not item["deferred"]
    ]
    reviewed = await entry.review_h1_signup_resources_endpoint(entry.SignupResourceReviewRequest(
        h1_program_handle=HANDLE, source_observation_ref=result["observation_ref"], resources=selection,
    ), _=True)
    assert len(reviewed["native_resource_manifest"]["resources"]) == 655
    assert reviewed["module_collection_workflow"].startswith("h1_native_module_collection_v2:")


@pytest.mark.asyncio
async def test_repeated_start_reads_progress_and_disk_resume_does_not_need_old_public_observation(monkeypatch):
    request, _, _, sent = await setup(monkeypatch)
    partial = await route.start_module_collection(request, _=True)
    assert partial["target_requests_sent"] == 1
    again = await route.start_module_collection(request, _=True)
    assert again["collection_ref"] == partial["collection_ref"]
    assert again["batch_requests_sent"] == 0 and len(sent) == 1
    entry._OBSERVATIONS.clear()
    entry._PACERS.clear()
    entry._PACERS[HANDLE] = _Pacer()
    completed = await route.continue_module_collection(continuation(partial), _=True)
    assert completed["collection_status"] == "complete" and len(sent) == 2
    assert completed["batch_requests_sent"] == 1
    entry._OBSERVATIONS.clear()
    replay = await route.start_module_collection(request, _=True)
    assert replay["collection_status"] == "complete" and replay["batch_requests_sent"] == 0
    assert replay["observation_ref"] in entry._OBSERVATIONS
    assert len(sent) == 2


@pytest.mark.asyncio
async def test_large_deferred_catalog_does_not_consume_fetch_or_installed_selection_budget(monkeypatch):
    body = b"".join(f'import("./optional-{index}.js");'.encode() for index in range(2200))
    request, _, _, sent = await setup(monkeypatch, root_body=body, batch=128)
    result = await route.start_module_collection(request, _=True)
    assert result["collection_status"] == "complete"
    assert result["target_requests_sent"] == len(sent) == 1
    assert len(result["resource_candidates"]) == 2202
    selection = [
        {key: item[key] for key in ("url", "resource_type", "top_page_url")}
        for item in result["resource_candidates"] if item["scope_eligible"] and not item["deferred"]
    ]
    reviewed = await entry.review_h1_signup_resources_endpoint(entry.SignupResourceReviewRequest(
        h1_program_handle=HANDLE, source_observation_ref=result["observation_ref"], resources=selection,
    ), _=True)
    assert len(reviewed["native_resource_manifest"]["resources"]) == 2


@pytest.mark.asyncio
async def test_start_interruption_before_first_checkpoint_needs_explicit_continue(monkeypatch):
    request, _, _, sent = await setup(monkeypatch)
    actual_run = route._run

    async def interrupted(_job, *, advance):
        assert advance is True
        raise RuntimeError("simulated process interruption before checkpoint")

    monkeypatch.setattr(route, "_run", interrupted)
    with pytest.raises(HTTPException):
        await route.start_module_collection(request, _=True)
    stored = json.loads(next(route._folder().glob("*.json")).read_text())
    assert stored["state"] is None and sent == []
    monkeypatch.setattr(route, "_run", actual_run)
    recovered = await route.start_module_collection(request, _=True)
    assert recovered["collection_status"] == "incomplete"
    assert recovered["batch_requests_sent"] == 0 and recovered["target_requests_sent"] == 0
    assert recovered["pending_count"] == 1 and sent == []
    advanced = await route.continue_module_collection(continuation(recovered), _=True)
    assert advanced["target_requests_sent"] == 1 and len(sent) == 1


@pytest.mark.asyncio
async def test_completed_checkpoint_without_final_graph_recovers_without_requests(monkeypatch):
    request, _, _, sent = await setup(monkeypatch, root_body=b"export const ready=1;", batch=128)
    result = await route.start_module_collection(request, _=True)
    job = route._load(result["collection_ref"])
    assert job["state"]["status"] == "complete"
    job["graph"] = None
    route._save(job)
    entry._OBSERVATIONS.clear()
    recovered = await route.start_module_collection(request, _=True)
    assert recovered["collection_status"] == "complete" and recovered["batch_requests_sent"] == 0
    assert recovered["observation_ref"] in entry._OBSERVATIONS
    assert recovered["module_provenance"]["graph_sha256"] == result["module_provenance"]["graph_sha256"]
    assert len(sent) == 1


@pytest.mark.asyncio
async def test_scope_change_after_last_read_never_promotes_completed_cached_bytes(monkeypatch):
    request, _, _, sent = await setup(monkeypatch, root_body=b"export const ready=1;", batch=128)
    original = set(entry._OBSERVATIONS)

    def changed(req):
        sent.append(str(req.url))
        _h1(monkeypatch, policy="Changed", scope_domain="*.example.test", scope_asset_type="Wildcard")
        return httpx.Response(200, headers={"content-type": "text/javascript"}, content=b"export const ready=1;")

    monkeypatch.setattr(route, "create_async_client", lambda **_: httpx.AsyncClient(transport=httpx.MockTransport(changed)))
    with pytest.raises(HTTPException):
        await route.start_module_collection(request, _=True)
    assert len(sent) == 1 and set(entry._OBSERVATIONS) == original


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["old_workflow", "accounts", "source_basis", "digest_basis", "identity_grant", "expired_source"])
async def test_start_requires_fresh_source_and_separate_resource_only_collection_authority(monkeypatch, change):
    request, envelope, _, sent = await setup(monkeypatch)
    if change == "old_workflow":
        envelope.allowed_workflows = [entry._module_observation_workflow(
            request.source_observation_ref, request.native_resource_manifest_digest,
        )]
    elif change == "accounts":
        envelope.max_accounts_per_service = 1
    elif change == "source_basis":
        envelope.authorization_basis = envelope.authorization_basis.replace(request.source_observation_ref, "")
    elif change == "digest_basis":
        envelope.authorization_basis = envelope.authorization_basis.replace(request.native_resource_manifest_digest, "")
    elif change == "identity_grant":
        envelope.provisioned_persona_ids_by_origin = {URL.rstrip("/"): ["a" * 32]}
    else:
        before = entry._OBSERVATIONS[request.source_observation_ref]
        entry._OBSERVATIONS[request.source_observation_ref] = replace(
            before, observed_at=before.observed_at - entry._OBSERVATION_TTL,
        )
    save_envelope(envelope)
    with pytest.raises(HTTPException) as error:
        await route.start_module_collection(request, _=True)
    assert error.value.status_code == 409 and sent == []


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["envelope", "scope", "researcher", "lifetime"])
async def test_continuation_revalidates_current_authority_without_more_requests(monkeypatch, change):
    request, envelope, _, sent = await setup(monkeypatch)
    result = await route.start_module_collection(request, _=True)
    if change == "envelope":
        envelope.authorization_basis += " changed"
        save_envelope(envelope)
    elif change == "scope":
        _h1(monkeypatch, policy="Changed", scope_domain="*.example.test", scope_asset_type="Wildcard")
    elif change == "researcher":
        monkeypatch.setattr(route.HackerOneClient, "credential_username", lambda _: "changed")
    else:
        job = route._load(result["collection_ref"])
        monkeypatch.setattr(route.time, "time", lambda: job["created_at"] + route._LIFETIME)
    with pytest.raises(HTTPException) as error:
        await route.continue_module_collection(continuation(result), _=True)
    assert error.value.status_code == 409 and len(sent) == 1


@pytest.mark.asyncio
async def test_uncertain_dispatch_and_repeated_start_do_not_send_again(monkeypatch):
    request, _, _, sent = await setup(monkeypatch)

    def lost(req):
        sent.append(str(req.url))
        raise httpx.ReadTimeout("private timeout details", request=req)

    monkeypatch.setattr(route, "create_async_client", lambda **_: httpx.AsyncClient(transport=httpx.MockTransport(lost)))
    with pytest.raises(HTTPException) as first:
        await route.start_module_collection(request, _=True)
    assert "private timeout" not in str(first.value.detail)
    files = list(route._folder().glob("*.json"))
    assert len(files) == 1
    job = json.loads(files[0].read_text())
    assert job["failed"] is True and job["state"]["status"] == "in_flight"
    for action in (
        lambda: route.start_module_collection(request, _=True),
        lambda: route.continue_module_collection(route.ContinueModuleCollectionRequest(
            collection_ref=job["collection_ref"],
        ), _=True),
    ):
        with pytest.raises(HTTPException):
            await action()
    assert len(sent) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["candidates", "state_count", "state_sources", "reference"])
async def test_modified_completed_receipt_cannot_be_promoted_again(monkeypatch, change):
    request, _, _, sent = await setup(monkeypatch, root_body=b"export const ready=1;", batch=128)
    result = await route.start_module_collection(request, _=True)
    assert result["collection_status"] == "complete"
    job = route._load(result["collection_ref"])
    if change == "candidates":
        job["graph"]["resource_candidates"].append({
            "url": "https://static.example.test/unobserved.js", "resource_type": "script",
            "top_page_url": URL + "login",
        })
    elif change == "state_count":
        job["state"]["target_requests_sent"] += 1
    elif change == "state_sources":
        job["state"]["module_sources"][0]["sha256"] = "0" * 64
    else:
        job["request"]["source_observation_ref"] = "h1_signup_entry_observation:" + "0" * 64
    route._save(job)
    entry._OBSERVATIONS.clear()
    with pytest.raises(HTTPException):
        await route.continue_module_collection(continuation(result), _=True)
    assert entry._OBSERVATIONS == {} and len(sent) == 1


async def authenticated_setup(monkeypatch):
    request, envelope, observed, sent = await setup(monkeypatch)
    record = entry._OBSERVATIONS[request.source_observation_ref]
    identity = {
        "login_session_ref": "h1_provisioned_login_session:" + "a" * 64,
        "identity_evidence_ref": "owned_identity:" + "b" * 64,
        "identity_capsule_sha256": "c" * 64,
        "native_session_id": "native-owned-session", "native_resource_manifest_digest": None,
    }
    entry._OBSERVATIONS[request.source_observation_ref] = replace(
        record, source_kind="native_authenticated_dom", source_provenance_json=json.dumps(identity),
    )
    persona = SimpleNamespace(persona_id="a" * 32)
    session = SimpleNamespace(
        session_ref=identity["login_session_ref"], evidence_ref=identity["identity_evidence_ref"],
        capsule_sha256=identity["identity_capsule_sha256"], review=SimpleNamespace(persona_id=persona.persona_id),
    )
    native = SimpleNamespace(
        session_id=identity["native_session_id"], native_resource_manifest_digest=None,
        current_url=record.source_url,
    )
    calls = []

    async def current(reference):
        calls.append(reference)
        assert reference == session.session_ref
        snapshot = route.fetch_h1_active_snapshot(route.HackerOneClient(), handle=HANDLE, target_url=record.source_url)
        return session, persona, USERNAME, snapshot, native, "profile"

    monkeypatch.setattr(authenticated, "_context", current)
    return request, sent, session, native, calls, current


@pytest.mark.asyncio
async def test_authenticated_collection_rechecks_bound_proof_and_preserves_durable_lineage(monkeypatch):
    request, sent, session, native, checks, current = await authenticated_setup(monkeypatch)
    result = await route.start_module_collection(request, _=True)
    entry._OBSERVATIONS.clear()
    result = await route.continue_module_collection(continuation(result), _=True)
    assert result["collection_status"] == "complete" and len(sent) == 2 and len(checks) >= 4
    context = await current(session.session_ref)
    route.validate_completed_authenticated_collection(
        result["collection_ref"], result["module_provenance"]["graph_sha256"], context, None,
    )
    native.session_id = "changed-native-session"
    with pytest.raises(ValueError, match="authenticated_binding_changed"):
        route.validate_completed_authenticated_collection(
            result["collection_ref"], result["module_provenance"]["graph_sha256"],
            await current(session.session_ref), None,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [None, "capsule", "session", "page", "previous_policy", "installed_policy"])
async def test_actual_handoff_consumer_uses_completed_collection_after_original_observation_expires(monkeypatch, change):
    request, sent, session, native, _, current = await authenticated_setup(monkeypatch)
    partial = await route.start_module_collection(request, _=True)
    original = entry._OBSERVATIONS[request.source_observation_ref]
    entry._OBSERVATIONS[request.source_observation_ref] = replace(
        original, observed_at=original.observed_at - entry._OBSERVATION_TTL,
    )
    entry._purge_observations()
    assert request.source_observation_ref not in entry._OBSERVATIONS
    result = await route.continue_module_collection(continuation(partial), _=True)
    assert result["collection_status"] == "complete" and len(sent) == 2
    assert result["observation_ref"] in entry._OBSERVATIONS
    previous_digest = None
    if change == "capsule":
        session.capsule_sha256 = "d" * 64
    elif change == "session":
        native.session_id = "changed-session"
    elif change == "page":
        native.current_url = URL + "different"
    elif change == "previous_policy":
        previous_digest = "h1_native_resource_sha256:" + "e" * 64
    elif change == "installed_policy":
        # A successful native install changes current policy, while completion
        # still binds the explicitly supplied old policy (including no policy).
        native.native_resource_manifest_digest = "h1_native_resource_sha256:" + "f" * 64
    context = await current(session.session_ref)
    if change in {None, "installed_policy"}:
        authenticated._authenticated_source(result["observation_ref"], context, previous_digest)
    else:
        with pytest.raises(ValueError):
            authenticated._authenticated_source(result["observation_ref"], context, previous_digest)
    assert len(sent) == 2


@pytest.mark.asyncio
async def test_new_authenticated_collection_traces_durable_completed_parent_without_original_dom(monkeypatch):
    request, sent, session, native, _, current = await authenticated_setup(monkeypatch)
    result = await route.start_module_collection(request, _=True)
    entry._OBSERVATIONS.clear()
    result = await route.continue_module_collection(continuation(result), _=True)
    assert request.source_observation_ref not in entry._OBSERVATIONS
    selection = [
        {key: item[key] for key in ("url", "resource_type", "top_page_url")}
        for item in result["resource_candidates"] if item["scope_eligible"] and not item["deferred"]
    ]
    review = await entry.review_h1_signup_resources_endpoint(entry.SignupResourceReviewRequest(
        h1_program_handle=HANDLE, source_observation_ref=result["observation_ref"], resources=selection,
    ), _=True)
    envelope = create_envelope(
        researcher_identity=USERNAME, target_handle=HANDLE, authorized_origins=[URL.rstrip("/")],
        authorization_basis=" ".join([review["review_marker"], review["source_observation_ref"], review["native_resource_manifest_digest"]]),
        allowed_workflows=[review["module_collection_workflow"]], max_accounts_per_service=0,
        disclosure_attestation=True,
    )
    next_request = entry.SignupModuleObserveRequest(
        h1_program_handle=HANDLE, source_observation_ref=review["source_observation_ref"],
        native_resource_manifest=review["native_resource_manifest"],
        native_resource_manifest_digest=review["native_resource_manifest_digest"], envelope_id=envelope.envelope_id,
    )
    next_result = await route.start_module_collection(next_request, _=True)
    while next_result["collection_status"] == "incomplete":
        next_result = await route.continue_module_collection(continuation(next_result), _=True)
    assert len(sent) == 4
    assert next_result["collection_ref"] != result["collection_ref"]
    authenticated._authenticated_source(next_result["observation_ref"], await current(session.session_ref), None)


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["capsule", "session", "page", "policy", "proof"])
async def test_authenticated_continuation_requires_same_current_account_proof(monkeypatch, change):
    request, sent, session, native, _, _ = await authenticated_setup(monkeypatch)
    result = await route.start_module_collection(request, _=True)
    if change == "capsule":
        session.capsule_sha256 = "f" * 64
    elif change == "session":
        native.session_id = "other-session"
    elif change == "page":
        native.current_url = URL + "other"
    elif change == "policy":
        native.native_resource_manifest_digest = "h1_native_resource_sha256:" + "d" * 64
    else:
        session.evidence_ref = "owned_identity:" + "e" * 64
    with pytest.raises(HTTPException):
        await route.continue_module_collection(continuation(result), _=True)
    assert len(sent) == 1


def test_collection_routes_are_registered_in_production():
    from core.server.api import app

    paths = set(app.openapi()["paths"])
    assert "/v1/foundry/h1-signup-entry/resources/module-collections/start" in paths
    assert "/v1/foundry/h1-signup-entry/resources/module-collections/continue" in paths
