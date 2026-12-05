"""HackerOne structured scope remains attached to behavioral execution."""

from __future__ import annotations

import asyncio
import json
from urllib.parse import quote

import httpx
import pytest
from fastapi import HTTPException

from core.base.scope import AssetType, ScopeDecision, ScopeRegistry, ScopeRule
from core.base.context import ScopeContext
from core.base.exceptions import ScopePolicyViolationError
from core.bounty.h1_client import (
    H1ProgramSnapshot,
    H1ScopeDTO,
    H1ScopeElement,
    H1ScopeExclusion,
    H1ScopeExclusionsSnapshot,
    HackerOneClient,
    parse_to_registry,
)
from core.bounty.h1_active_admission import fetch_h1_active_snapshot
from core.errors import ErrorCode, SentinelError
from core.foundry.authorization import AuthorizationEnvelope
from core.intel.token_store import StoredCredential, TokenStoreError
from core.net.egress import scope_context_authorizer
from core.net.egress import SyncEgressBroker
from core.server.ordinary_orchestration import (
    OrdinaryClickOrchestrationConfig,
    OrdinaryClickFamily,
    run_ordinary_click_orchestration,
)
from core.server.routers.foundry import (
    RunBehavioralAuthorizationFromURLRequest,
    RunBehavioralAuthorizationRequest,
    run_behavioral_authorization_endpoint,
    run_behavioral_authorization_from_url_endpoint,
)
from core.server.routers.scans import ScanRequest, begin_scan_logic
from core.server.state import ApplicationState
from tests.unit.test_scan_behavioral_one_click import (
    _RunnerEventBus,
    _RunnerSession,
)


ENVELOPE_ID = "a" * 32
SOURCE_ID = "b" * 32
PEER_ID = "c" * 32
TARGET = "https://example.test/app"


def _asset(identifier, *, asset_type="Domain", eligible=False, instruction=""):
    return {
        "asset_identifier": identifier,
        "asset_type": asset_type,
        "eligible_for_bounty": eligible,
        "instruction": instruction,
    }


def _scope(*, in_scope=None, out_of_scope=None):
    return {
        "handle": "example-program",
        "in_scope": in_scope or [_asset("example.test")],
        "out_of_scope": out_of_scope or [],
    }


def _envelope(*, basis="reviewed H1 program"):
    envelope = AuthorizationEnvelope(
        envelope_id=ENVELOPE_ID,
        researcher_identity="test-researcher",
        target_handle="example-program",
        authorized_origins=["https://example.test"],
        authorization_basis=basis,
        disclosure_attestation=True,
        allowed_workflows=["behavioral_primary"],
    )
    envelope.sign()
    return envelope


def _scan(scope, *, manual_scope=None):
    return ScanRequest(
        target=TARGET,
        mode="bug_bounty",
        scope=manual_scope,
        bounty_json=scope,
        behavioral_one_click={
            "completion": "behavioral_phase_only",
            "envelope_id": ENVELOPE_ID,
            "source_persona_id": SOURCE_ID,
            "peer_persona_id": PEER_ID,
        },
    )


def _state(monkeypatch):
    state = ApplicationState()
    monkeypatch.setattr(ApplicationState, "_instance", state)
    return state


def test_non_h1_scope_context_keeps_existing_authorization():
    registry = ScopeRegistry()
    registry.add_rule(ScopeRule(AssetType.DOMAIN, "example.test", ScopeDecision.ALLOW))
    authorize = scope_context_authorizer(ScopeContext(registry=registry))
    assert authorize(TARGET)
    assert authorize("https://example.test/child")
    assert not authorize("https://other.test/child")


def test_h1_scan_request_requires_one_well_shaped_scope_source():
    with pytest.raises(ValueError, match="handle or normalized scope JSON, not both"):
        ScanRequest(target=TARGET, mode="bug_bounty", bounty_handle="example-program",
                    bounty_json=_scope())
    with pytest.raises(ValueError, match="Raw HackerOne API JSON is unsupported"):
        ScanRequest(target=TARGET, mode="bug_bounty", bounty_json={"data": []})
    with pytest.raises(ValueError, match="requires asset_type"):
        ScanRequest(target=TARGET, mode="bug_bounty", bounty_json={
            "handle": "example-program", "in_scope": [{"asset_identifier": "example.test"}],
            "out_of_scope": [],
        })
    with pytest.raises(ValueError, match="conflicts with eligible_for_submission"):
        ScanRequest(target=TARGET, mode="bug_bounty", bounty_json={
            **_scope(),
            "in_scope": [{**_asset("example.test"), "eligible_for_submission": False}],
        })
    assert ScanRequest(target=TARGET, mode="bug_bounty", bounty_json=_scope()).bounty_json


def test_h1_snapshot_retains_exact_matched_asset_and_bounty_eligibility():
    dto = H1ScopeDTO(
        handle="example-program",
        in_scope=[H1ScopeElement("example.test", "Domain", False, "Use test accounts")],
    )
    registry = ScopeRegistry(bounty_mode=True)
    snapshot = parse_to_registry(dto, registry)
    decision = registry.resolve(TARGET)

    assert decision.verdict == ScopeDecision.ALLOW
    asset = snapshot.asset_for_rule(decision.matched_rule_id)
    assert asset.asset_identifier == "example.test"
    assert asset.source_asset_type == "Domain"
    assert asset.eligible_for_bounty is False
    assert asset.instruction == "Use test accounts"
    assert snapshot.has_instructions
    assert snapshot.digest == parse_to_registry(
        dto, ScopeRegistry(bounty_mode=True)
    ).digest


@pytest.mark.parametrize("asset_type", [
    "IosIpa", "AndroidPlayStore", "OtherAsset", "SourceCode",
    "APPLE_STORE_APP_ID", "GOOGLE_PLAY_APP_ID", "WINDOWS_APP_STORE_APP_ID",
    "DOWNLOADABLE_EXECUTABLES", "SOURCE_CODE",
])
def test_h1_non_web_asset_cannot_grant_domain_scope(asset_type):
    dto = H1ScopeDTO(
        handle="example-program",
        in_scope=[H1ScopeElement("example.test", asset_type, False, "Asset instruction")],
    )
    registry = ScopeRegistry(bounty_mode=True)

    snapshot = parse_to_registry(dto, registry)

    assert registry.resolve(TARGET).verdict == ScopeDecision.DENY
    assert snapshot.assets[0].rule_id is None
    assert snapshot.assets[0].asset_type is None
    assert snapshot.has_instructions
    assert snapshot.asset_for_rule(None) is None
    assert snapshot.digest != parse_to_registry(
        H1ScopeDTO(handle="example-program", in_scope=[
            H1ScopeElement("example.test", asset_type, False, "Different instruction")
        ]), ScopeRegistry(bounty_mode=True)
    ).digest


def test_h1_url_asset_with_bare_host_is_not_domain_wide_authority():
    dto = H1ScopeDTO(
        handle="example-program",
        in_scope=[H1ScopeElement("example.test", "Url", False, None)],
    )
    registry = ScopeRegistry(bounty_mode=True)

    snapshot = parse_to_registry(dto, registry)

    assert snapshot.has_path_specific_assets
    assert registry.resolve(TARGET).verdict == ScopeDecision.DENY


def test_reviewed_native_host_only_url_is_exact_https_origin():
    dto = H1ScopeDTO(
        handle="example-program",
        in_scope=[H1ScopeElement("example.test", "Url", True, None)],
        out_of_scope=[H1ScopeElement("production.test", "Url", False, None)],
    )
    registry = ScopeRegistry(bounty_mode=True)

    snapshot = parse_to_registry(dto, registry, native_origin_urls=True)

    assert not snapshot.has_path_specific_assets
    assert registry.permits_unrestricted_origin("https://example.test/dashboard")
    assert registry.resolve("https://example.test/dashboard").verdict == ScopeDecision.ALLOW
    assert registry.resolve("http://example.test/dashboard").verdict == ScopeDecision.DENY
    assert registry.resolve("https://production.test/dashboard").verdict == ScopeDecision.DENY


@pytest.mark.parametrize("asset_type", [
    "IosIpa", "APPLE_STORE_APP_ID", "GOOGLE_PLAY_APP_ID",
    "WINDOWS_APP_STORE_APP_ID", "DOWNLOADABLE_EXECUTABLES", "SOURCE_CODE",
])
def test_h1_known_non_web_exclusion_does_not_revoke_web_domain(asset_type):
    dto = H1ScopeDTO(
        handle="example-program",
        in_scope=[H1ScopeElement("example.test", "Domain", False, None)],
        out_of_scope=[H1ScopeElement("com.example.app", asset_type, False, None)],
    )
    registry = ScopeRegistry(bounty_mode=True)

    snapshot = parse_to_registry(dto, registry)

    assert registry.resolve(TARGET).verdict == ScopeDecision.ALLOW
    assert not snapshot.has_unmodeled_exclusions
    assert len(snapshot.assets) == 2


@pytest.mark.asyncio
async def test_h1_non_web_asset_refuses_scan_before_session(monkeypatch):
    _state(monkeypatch)
    monkeypatch.setattr(
        "core.base.session.ScanSession",
        lambda _target: pytest.fail("non-web asset must not create a scan session"),
    )

    with pytest.raises(SentinelError, match="outside the declared scope"):
        await begin_scan_logic(ScanRequest(
            target=TARGET,
            mode="bug_bounty",
            bounty_json=_scope(in_scope=[_asset("example.test", asset_type="IosIpa")]),
        ))


@pytest.mark.parametrize("asset_type", ["Api", "OtherAsset"])
@pytest.mark.asyncio
async def test_h1_unmodeled_exclusion_refuses_broader_domain_before_session(
    monkeypatch, asset_type
):
    _state(monkeypatch)
    monkeypatch.setattr(
        "core.base.session.ScanSession",
        lambda _target: pytest.fail("unmodeled exclusion must not create a session"),
    )
    scope = _scope(out_of_scope=[
        _asset("https://example.test/api", asset_type=asset_type)
    ])

    with pytest.raises(SentinelError, match="unmodeled asset exclusion"):
        await begin_scan_logic(ScanRequest(
            target=TARGET,
            mode="bug_bounty",
            bounty_json=scope,
        ))


@pytest.mark.asyncio
async def test_h1_whole_domain_scope_binds_foundry_followups(monkeypatch):
    from unittest.mock import AsyncMock, MagicMock

    from core.server.routers import foundry

    state = _state(monkeypatch)
    database = MagicMock()
    database.init = AsyncMock()
    database.blackbox.enqueue = AsyncMock()
    database.blackbox.flush = AsyncMock()
    monkeypatch.setattr("core.server.routers.scans.Database.instance", lambda: database)
    monkeypatch.setattr("core.base.session.ScanSession", _RunnerSession)
    monkeypatch.setattr("core.toolkit.tools.get_installed_tools", lambda: {})
    monkeypatch.setattr("core.cortex.events.get_event_bus", lambda: _RunnerEventBus())
    monkeypatch.setattr("core.foundry.authorization.get_envelope", lambda _: _envelope())

    routed = []

    async def execute(request, _):
        routed.append(request)
        assert request._scan_scope_filter(TARGET)
        assert request._scan_scope_filter("https://example.test/other")
        assert not request._scan_scope_filter("https://extra.test/allowed")
        assert not request._scan_scope_filter("https://outside.test/")
        return {"status": "completed", "finding": None}

    monkeypatch.setattr(foundry, "run_behavioral_authorization_from_url_endpoint", execute)
    session_id = await begin_scan_logic(
        _scan(_scope(), manual_scope=["extra.test"])
    )
    await state.active_scan_task

    session = await state.get_session(session_id)
    assert state.scan_state["status"] == "completed"
    assert len(routed) == 1
    assert session.h1_scope_snapshot.handle == "example-program"
    assert session.knowledge["h1_scope"]["source"] == "legacy_normalized_json"
    assert session.knowledge["h1_scope"]["current_h1_reviewed"] is False
    assert session.h1_report_review["report_hold"] is True
    assert session.h1_report_review["automatic_submission_eligible"] is False
    assert session.knowledge["h1_scope"]["matched_asset"] == {
        "identifier": "example.test",
        "source_asset_type": "Domain",
        "asset_type": "domain",
        "eligible_for_bounty": False,
        "instruction": "",
    }


def test_h1_file_keeps_bounty_eligibility_separate_from_submission_scope(tmp_path):
    path = tmp_path / "scope.json"
    path.write_text(json.dumps({
        "handle": "example-program",
        "in_scope": [{
            **_asset("example.test", eligible=False),
            "eligible_for_submission": True,
        }],
    }))
    dto = HackerOneClient().load_from_file(str(path))

    assert len(dto.in_scope) == 1
    assert dto.in_scope[0].eligible_for_bounty is False


def _api_page_link(handle, page):
    endpoint = (
        "https://api.hackerone.com/v1/hackers/programs/"
        f"{quote(handle, safe='')}/structured_scopes"
    )
    return f"{endpoint}?page%5Bnumber%5D={page}&page%5Bsize%5D=100"


def _api_page(handle, page, last, data, *, next_page=None):
    return {
        "data": data,
        "links": {
            "self": _api_page_link(handle, page),
            "next": _api_page_link(handle, next_page) if next_page else None,
            "last": _api_page_link(handle, last),
        },
    }


def _api_asset(scope_id, identifier, *, submission, bounty, instruction=""):
    return {
        "id": scope_id,
        "type": "structured-scope",
        "attributes": {
            "asset_identifier": identifier,
            "asset_type": "URL",
            "eligible_for_submission": submission,
            "eligible_for_bounty": bounty,
            "instruction": instruction,
        },
    }


def _mock_h1_api(monkeypatch, responses):
    observed = []

    def handle(request):
        observed.append(request)
        page = int(request.url.params["page[number]"])
        response = responses[page]
        if isinstance(response, int):
            return httpx.Response(response)
        return httpx.Response(200, json=response)

    transport = httpx.MockTransport(handle)
    monkeypatch.setattr(
        "core.bounty.h1_client.create_sync_client",
        lambda **_kwargs: httpx.Client(transport=transport),
    )
    return observed


def _api_program(handle="example-program", *, policy="Use owned test accounts", state="open"):
    return {
        "data": {
            "id": "9",
            "type": "program",
            "attributes": {
                "handle": handle,
                "policy": policy,
                "submission_state": state,
            },
        },
    }


def _mock_h1_program_api(monkeypatch, body):
    observed = []

    def handle(request):
        observed.append(request)
        return httpx.Response(200, json=body)

    transport = httpx.MockTransport(handle)
    monkeypatch.setattr(
        "core.bounty.h1_client.create_sync_client",
        lambda **_kwargs: httpx.Client(transport=transport),
    )
    return observed


def test_h1_api_uses_existing_stored_credential_when_env_is_absent(monkeypatch):
    monkeypatch.delenv("HACKERONE_API_TOKEN", raising=False)
    monkeypatch.delenv("SENTINEL_H1_TOKEN", raising=False)
    monkeypatch.delenv("HACKERONE_API_USERNAME", raising=False)
    observed = []

    def stored(platform):
        observed.append(platform)
        return StoredCredential(platform, "stored-user", "synthetic-token")

    monkeypatch.setattr("core.bounty.h1_client.token_store.get", stored)
    client = HackerOneClient()

    assert client._api_credentials() == ("stored-user", "synthetic-token")
    assert observed == ["hackerone"]


def test_h1_api_explicit_credentials_override_stored_credential(monkeypatch):
    monkeypatch.setenv("HACKERONE_API_USERNAME", "env-user")
    monkeypatch.setenv("HACKERONE_API_TOKEN", "env-token")
    monkeypatch.setattr(
        "core.bounty.h1_client.token_store.get",
        lambda _platform: pytest.fail("complete explicit credentials must not read store"),
    )

    client = HackerOneClient(api_username="explicit-user", api_token="explicit-token")

    assert client._api_credentials() == ("explicit-user", "explicit-token")


def test_h1_api_credential_store_failure_does_not_expose_secret(monkeypatch):
    monkeypatch.delenv("HACKERONE_API_TOKEN", raising=False)
    monkeypatch.delenv("SENTINEL_H1_TOKEN", raising=False)
    monkeypatch.delenv("HACKERONE_API_USERNAME", raising=False)

    def broken(_platform):
        raise TokenStoreError("synthetic-secret")

    monkeypatch.setattr("core.bounty.h1_client.token_store.get", broken)
    with pytest.raises(ValueError, match="credential store is unavailable") as exc:
        HackerOneClient()._api_credentials()
    assert "synthetic-secret" not in str(exc.value)


@pytest.mark.parametrize("wrapped", [True, False], ids=["documented-wrapper", "live-top-level"])
def test_h1_program_api_fetches_exact_policy_and_submission_state(monkeypatch, wrapped):
    body = _api_program(handle="team/name")
    observed = _mock_h1_program_api(
        monkeypatch, body if wrapped else body["data"],
    )
    client = HackerOneClient(api_token="test-token", api_username="test-user")

    snapshot = client.fetch_program_via_api("team/name")

    assert len(observed) == 1
    assert observed[0].url.path.endswith("/team/name")
    assert "%2F" in str(observed[0].url)
    assert snapshot.policy == "Use owned test accounts"
    assert snapshot.submission_state == "open"
    assert snapshot.accepts_submissions
    assert len(snapshot.digest) == 64


@pytest.mark.parametrize(
    "body",
    [
        {"data": []},
        _api_program(handle="other-program"),
        _api_program(policy=""),
        _api_program(policy=None),
        _api_program(state=None),
    ],
    ids=["missing-program", "wrong-handle", "empty-policy", "missing-policy", "missing-state"],
)
def test_h1_program_api_rejects_incomplete_conduct(monkeypatch, body):
    _mock_h1_program_api(monkeypatch, body)
    with pytest.raises(ValueError, match="incomplete"):
        HackerOneClient(api_token="test-token", api_username="test-user").fetch_program_via_api(
            "example-program"
        )


def _fetched_scope():
    return H1ScopeDTO(
        handle="example-program",
        in_scope=[H1ScopeElement("example.test", "Domain", True, "")],
    )


def _mock_fetched_h1(monkeypatch, program_snapshot, *, scope=None):
    monkeypatch.setattr(
        HackerOneClient, "fetch_via_api",
        lambda _self, _handle: scope or _fetched_scope(),
    )
    monkeypatch.setattr(
        HackerOneClient, "fetch_program_via_api",
        lambda _self, _handle: program_snapshot,
    )
    monkeypatch.setattr(
        HackerOneClient, "fetch_scope_exclusions_via_api",
        lambda _self, _handle: H1ScopeExclusionsSnapshot(
            "example-program", (), "b" * 64,
        ),
    )


async def _start_reviewed_h1_runner(monkeypatch):
    from unittest.mock import AsyncMock, MagicMock

    program = H1ProgramSnapshot(
        "example-program", "Owned accounts only", "open", "a" * 64,
    )
    _mock_fetched_h1(monkeypatch, program)
    preview = fetch_h1_active_snapshot(
        HackerOneClient(), handle="example-program", target_url=TARGET,
    )
    envelope = _envelope(basis=f"Reviewed conduct {preview.required_basis_marker}")
    state = _state(monkeypatch)
    database = MagicMock()
    database.init = AsyncMock()
    database.blackbox.enqueue = AsyncMock()
    database.blackbox.flush = AsyncMock()
    monkeypatch.setattr("core.server.routers.scans.Database.instance", lambda: database)
    monkeypatch.setattr("core.base.session.ScanSession", _RunnerSession)
    monkeypatch.setattr("core.toolkit.tools.get_installed_tools", lambda: {})
    bus = _RunnerEventBus()
    monkeypatch.setattr("core.cortex.events.get_event_bus", lambda: bus)
    monkeypatch.setattr("core.foundry.authorization.get_envelope", lambda _: envelope)

    session_id = await begin_scan_logic(ScanRequest(
        target=TARGET, mode="bug_bounty", bounty_handle="example-program",
        h1_scope_review_envelope_id=ENVELOPE_ID,
    ))
    return state, bus, session_id


@pytest.mark.asyncio
async def test_h1_active_runner_refuses_api_failure_before_reasoning(monkeypatch):
    state, bus, session_id = await _start_reviewed_h1_runner(monkeypatch)
    reasoning_calls = []

    async def reasoning(**_kwargs):
        reasoning_calls.append(True)

    def unavailable(_self, _handle):
        raise ValueError("synthetic H1 outage")

    monkeypatch.setattr(
        "core.cortex.reasoning.reasoning_engine.start_scan", reasoning,
    )
    monkeypatch.setattr(HackerOneClient, "fetch_scope_exclusions_via_api", unavailable)
    await state.active_scan_task

    session = await state.get_session(session_id)
    assert session.status == "error"
    assert reasoning_calls == []
    details = bus.events[-1].payload["error_details"]
    assert details["phase"] == "reasoning"
    assert details["reason"] == "h1_active_snapshot_unavailable"


@pytest.mark.asyncio
async def test_h1_active_runner_refuses_policy_drift_before_verification(monkeypatch):
    state, bus, session_id = await _start_reviewed_h1_runner(monkeypatch)
    reasoning_calls = []
    verify_calls = []

    async def reasoning(**_kwargs):
        reasoning_calls.append(True)
        monkeypatch.setattr(
            HackerOneClient, "fetch_program_via_api",
            lambda _self, _handle: H1ProgramSnapshot(
                "example-program", "Changed conduct", "open", "f" * 64,
            ),
        )

    async def verify(**_kwargs):
        verify_calls.append(True)
        return []

    monkeypatch.setattr(
        "core.cortex.reasoning.reasoning_engine.start_scan", reasoning,
    )
    monkeypatch.setattr("core.wraith.verify_phase.run_verify_phase", verify)
    await state.active_scan_task

    session = await state.get_session(session_id)
    assert session.status == "error"
    assert reasoning_calls == [True]
    assert verify_calls == []
    details = bus.events[-1].payload["error_details"]
    assert details["phase"] == "active_verification"
    assert details["reason"] == "h1_active_review_drift"


@pytest.mark.asyncio
async def test_h1_handle_closed_program_refuses_before_session(monkeypatch):
    _state(monkeypatch)
    _mock_fetched_h1(
        monkeypatch,
        H1ProgramSnapshot("example-program", "Owned accounts only", "closed", "a" * 64),
    )
    monkeypatch.setattr(
        "core.base.session.ScanSession",
        lambda _target: pytest.fail("closed program must refuse before session"),
    )

    with pytest.raises(SentinelError, match="not open for submissions") as exc:
        await begin_scan_logic(ScanRequest(
            target=TARGET, mode="bug_bounty", bounty_handle="example-program",
        ))
    assert exc.value.details["reason"] == "h1_active_program_closed"


@pytest.mark.asyncio
async def test_h1_host_only_url_with_same_origin_path_exclusion_refuses_before_session(
    monkeypatch,
):
    _state(monkeypatch)
    _mock_fetched_h1(
        monkeypatch,
        H1ProgramSnapshot("example-program", "Owned accounts only", "open", "a" * 64),
        scope=H1ScopeDTO(
            handle="example-program",
            in_scope=[H1ScopeElement("example.test", "URL", True, None)],
            out_of_scope=[
                H1ScopeElement("https://example.test/private", "URL", False, None),
            ],
        ),
    )
    monkeypatch.setattr(
        "core.base.session.ScanSession",
        lambda _target: pytest.fail("path exclusion must refuse before session"),
    )

    with pytest.raises(SentinelError, match="path-specific assets") as exc:
        await begin_scan_logic(ScanRequest(
            target=TARGET, mode="bug_bounty", bounty_handle="example-program",
        ))
    assert exc.value.details["reason"] == "h1_active_native_path_scope_unsupported"


@pytest.mark.asyncio
async def test_h1_handle_requires_exact_scope_and_program_review(monkeypatch):
    _state(monkeypatch)
    program = H1ProgramSnapshot(
        "example-program", "Owned accounts only", "open", "a" * 64,
    )
    _mock_fetched_h1(monkeypatch, program)
    monkeypatch.setattr(
        "core.base.session.ScanSession",
        lambda _target: pytest.fail("unreviewed program must refuse before session"),
    )
    scope_digest = parse_to_registry(_fetched_scope(), ScopeRegistry()).digest

    with pytest.raises(SentinelError, match="reviewed authorization envelope") as exc:
        await begin_scan_logic(ScanRequest(
            target=TARGET, mode="bug_bounty", bounty_handle="example-program",
        ))
    marker = exc.value.details["required_basis_marker"]
    assert marker.startswith("h1_active_review_sha256:")
    assert exc.value.details["scope_digest"] == scope_digest
    assert exc.value.details["program_digest"] == program.digest

    monkeypatch.setattr(
        "core.foundry.authorization.get_envelope",
        lambda _: _envelope(basis=f"Reviewed stale h1_scope_sha256:{scope_digest}"),
    )
    with pytest.raises(SentinelError, match="reviewed authorization envelope"):
        await begin_scan_logic(ScanRequest(
            target=TARGET, mode="bug_bounty", bounty_handle="example-program",
            h1_scope_review_envelope_id=ENVELOPE_ID,
        ))


@pytest.mark.asyncio
@pytest.mark.parametrize("host_only_url", [False, True])
async def test_h1_handle_review_attaches_verified_program_snapshot(
    monkeypatch, host_only_url,
):
    from unittest.mock import AsyncMock, MagicMock

    program = H1ProgramSnapshot(
        "example-program", "Owned accounts only", "open", "a" * 64,
    )
    scope = H1ScopeDTO(
        handle="example-program",
        in_scope=[H1ScopeElement("example.test", "URL", True, None)],
        out_of_scope=[H1ScopeElement("production.test", "URL", False, None)],
    ) if host_only_url else None
    _mock_fetched_h1(monkeypatch, program, scope=scope)
    preview = fetch_h1_active_snapshot(
        HackerOneClient(), handle="example-program", target_url=TARGET,
    )
    envelope = _envelope(basis=f"Reviewed conduct {preview.required_basis_marker}")
    state = _state(monkeypatch)
    database = MagicMock()
    database.init = AsyncMock()
    database.blackbox.enqueue = AsyncMock()
    database.blackbox.flush = AsyncMock()
    monkeypatch.setattr("core.server.routers.scans.Database.instance", lambda: database)
    monkeypatch.setattr("core.base.session.ScanSession", _RunnerSession)
    monkeypatch.setattr("core.toolkit.tools.get_installed_tools", lambda: {})
    monkeypatch.setattr("core.cortex.events.get_event_bus", lambda: _RunnerEventBus())
    monkeypatch.setattr("core.foundry.authorization.get_envelope", lambda _: envelope)

    session_id = await begin_scan_logic(ScanRequest(
        target=TARGET, mode="bug_bounty", bounty_handle="example-program",
        h1_scope_review_envelope_id=ENVELOPE_ID,
    ))
    state.active_scan_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await state.active_scan_task

    session = await state.get_session(session_id)
    assert session.h1_program_snapshot == program
    assert session.scope_context.h1_active_admission is not None
    assert session.scope_context.h1_active_admission.review_digest == preview.review_digest
    assert session.h1_scope_snapshot.digest == preview.scope.digest
    if host_only_url:
        assert not session.h1_scope_snapshot.has_path_specific_assets
    assert session.knowledge["h1_scope"]["program_metadata_verified"] is True
    assert session.knowledge["h1_scope"]["submission_state"] == "open"
    assert session.knowledge["h1_scope"]["program_digest"] == program.digest
    assert "policy" not in session.knowledge["h1_scope"]
    assert session.h1_report_review["report_hold"] is False

    authorize = scope_context_authorizer(session.scope_context)
    assert authorize(TARGET)
    assert authorize("https://example.test/next")
    assert not authorize("https://other.test/next")
    assert not authorize("https://production.test/next")
    sent = []

    def redirect(request):
        sent.append(str(request.url))
        envelope.authorization_basis = "changed after admission"
        return httpx.Response(302, headers={"Location": "/next"})

    with httpx.Client(transport=httpx.MockTransport(redirect)) as client:
        with pytest.raises(ScopePolicyViolationError):
            SyncEgressBroker(client, authorize).get(TARGET, follow_redirects=True)
    assert sent == [TARGET]
    assert not authorize("https://example.test/next")


@pytest.mark.asyncio
async def test_h1_active_snapshot_failure_refuses_before_session(monkeypatch):
    _state(monkeypatch)
    _mock_fetched_h1(monkeypatch, H1ProgramSnapshot(
        "example-program", "Owned accounts only", "open", "a" * 64,
    ))

    def unavailable(_self, _handle):
        raise ValueError("synthetic scope-exclusions failure")

    monkeypatch.setattr(HackerOneClient, "fetch_scope_exclusions_via_api", unavailable)
    monkeypatch.setattr(
        "core.base.session.ScanSession",
        lambda _target: pytest.fail("unavailable scope snapshot must precede session"),
    )
    with pytest.raises(SentinelError, match="current HackerOne active admission") as exc:
        await begin_scan_logic(ScanRequest(
            target=TARGET, mode="bug_bounty", bounty_handle="example-program",
        ))
    assert exc.value.details["reason"] == "h1_active_snapshot_unavailable"


@pytest.mark.asyncio
@pytest.mark.parametrize("category_exclusion", [False, True])
async def test_h1_active_scan_retains_report_hold_without_blocking_scoped_origin(
    monkeypatch, category_exclusion
):
    from unittest.mock import AsyncMock, MagicMock

    target = "https://www.flickr.com/photos/owned"
    dto = H1ScopeDTO(
        handle="flickr",
        in_scope=[H1ScopeElement("*.flickr.com", "WILDCARD", True, "Owned content")],
        out_of_scope=[
            H1ScopeElement("help.flickr.com", "URL", False, None),
            H1ScopeElement(
                "Zero Day Vulnerabilities/Security Upgrades", "OTHER", False, None,
            ),
        ],
    )
    program = H1ProgramSnapshot("flickr", "Owned accounts only", "open", "a" * 64)
    exclusions = H1ScopeExclusionsSnapshot(
        "flickr",
        (H1ScopeExclusion(
            "category-1", "Reviewed report category", "Excluded report", None, None,
        ),) if category_exclusion else (),
        "b" * 64,
    )
    calls = []

    def fetch(name, value):
        def _fetch(_self, handle):
            calls.append((name, handle))
            return value
        return _fetch

    monkeypatch.setattr(HackerOneClient, "fetch_via_api", fetch("scope", dto))
    monkeypatch.setattr(HackerOneClient, "fetch_program_via_api", fetch("program", program))
    monkeypatch.setattr(
        HackerOneClient, "fetch_scope_exclusions_via_api",
        fetch("exclusions", exclusions),
    )
    preview = fetch_h1_active_snapshot(
        HackerOneClient(), handle="flickr", target_url=target,
    )
    calls.clear()
    envelope = AuthorizationEnvelope(
        envelope_id=ENVELOPE_ID,
        researcher_identity="test-researcher",
        target_handle="flickr",
        authorized_origins=["https://www.flickr.com"],
        authorization_basis=f"Reviewed current policy {preview.required_basis_marker}",
        disclosure_attestation=True,
        allowed_workflows=["behavioral_primary"],
    )
    envelope.sign()
    monkeypatch.setattr("core.foundry.authorization.get_envelope", lambda _: envelope)
    state = _state(monkeypatch)
    database = MagicMock()
    database.init = AsyncMock()
    database.blackbox.enqueue = AsyncMock()
    database.blackbox.flush = AsyncMock()
    monkeypatch.setattr("core.server.routers.scans.Database.instance", lambda: database)
    monkeypatch.setattr("core.base.session.ScanSession", _RunnerSession)
    monkeypatch.setattr("core.toolkit.tools.get_installed_tools", lambda: {})
    monkeypatch.setattr("core.cortex.events.get_event_bus", lambda: _RunnerEventBus())

    session_id = await begin_scan_logic(ScanRequest(
        target=target, mode="bug_bounty", bounty_handle="flickr",
        h1_scope_review_envelope_id=ENVELOPE_ID,
    ))
    state.active_scan_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await state.active_scan_task
    session = await state.get_session(session_id)
    assert calls == [
        ("program", "flickr"), ("scope", "flickr"), ("exclusions", "flickr"),
    ]
    assert session.h1_report_review["report_prohibitions_count"] == (
        1 + int(category_exclusion)
    )
    assert session.h1_report_review["report_hold"] is True
    assert session.knowledge["h1_scope"]["report_hold"] is True
    authorize = scope_context_authorizer(session.scope_context)
    assert authorize(target)
    assert authorize("https://www.flickr.com/photos/owned/child")
    assert not authorize("https://help.flickr.com/article")


def test_h1_api_fetches_second_page_deny_and_preserves_asset_conduct(monkeypatch):
    handle = "team/name"
    responses = {
        1: _api_page(
            handle, 1, 2,
            [_api_asset("1", "example.test", submission=True, bounty=False,
                        instruction="Use owned test accounts")],
            next_page=2,
        ),
        2: _api_page(
            handle, 2, 2,
            [_api_asset("2", "https://example.test/private", submission=False,
                        bounty=False, instruction="Excluded path")],
        ),
    }
    observed = _mock_h1_api(monkeypatch, responses)

    dto = HackerOneClient(api_token="test-token", api_username="test-user").fetch_via_api(
        handle
    )

    assert len(observed) == 2
    assert all("/team%2Fname/structured_scopes" in str(item.url) for item in observed)
    assert [item.url.params["page[number]"] for item in observed] == ["1", "2"]
    assert all(item.url.params["page[size]"] == "100" for item in observed)
    assert dto.handle == handle
    assert [(item.asset_identifier, item.eligible_for_bounty, item.instruction)
            for item in dto.in_scope] == [
        ("example.test", False, "Use owned test accounts")
    ]
    assert [item.asset_identifier for item in dto.out_of_scope] == [
        "https://example.test/private"
    ]
    registry = ScopeRegistry(bounty_mode=True)
    parse_to_registry(dto, registry)
    assert registry.resolve("https://example.test/private").verdict == ScopeDecision.DENY


def test_h1_api_empty_links_requires_an_empty_terminal_page(monkeypatch):
    observed = _mock_h1_api(monkeypatch, {
        1: {
            "data": [_api_asset("1", "example.test", submission=True, bounty=False)],
            "links": {},
        },
        2: {"data": [], "links": {}},
    })

    dto = HackerOneClient(api_token="test-token", api_username="test-user").fetch_via_api(
        "example-program"
    )

    assert [item.url.params["page[number]"] for item in observed] == ["1", "2"]
    assert len(dto.in_scope) == 1


def test_h1_api_empty_links_refuses_partial_scope_when_probe_fails(monkeypatch):
    observed = _mock_h1_api(monkeypatch, {
        1: {
            "data": [_api_asset("1", "example.test", submission=True, bounty=False)],
            "links": {},
        },
        2: 503,
    })

    with pytest.raises(ValueError, match="HTTP 503"):
        HackerOneClient(api_token="test-token", api_username="test-user").fetch_via_api(
            "example-program"
        )
    assert len(observed) == 2


@pytest.mark.parametrize(
    "first_page, expected_message",
    [
        ({"data": [_api_asset("1", "example.test", submission=True, bounty=True)]},
         "pagination is incomplete"),
        (_api_page("example", 1, 2,
                   [_api_asset("1", "example.test", submission=True, bounty=True)]),
         "invalid next link"),
        (_api_page("example", 1, 101,
                   [_api_asset("1", "example.test", submission=True, bounty=True)],
                   next_page=2),
         "bounded page limit"),
    ],
    ids=["missing-links", "missing-next", "over-page-limit"],
)
def test_h1_api_refuses_incomplete_pagination(
    monkeypatch, first_page, expected_message
):
    observed = _mock_h1_api(monkeypatch, {1: first_page})

    with pytest.raises(ValueError, match=expected_message):
        HackerOneClient(api_token="test-token", api_username="test-user").fetch_via_api(
            "example"
        )
    assert len(observed) == 1


def test_h1_api_refuses_partial_scope_after_second_page_failure(monkeypatch):
    observed = _mock_h1_api(monkeypatch, {
        1: _api_page(
            "example", 1, 2,
            [_api_asset("1", "example.test", submission=True, bounty=True)],
            next_page=2,
        ),
        2: 503,
    })

    with pytest.raises(ValueError, match="HTTP 503"):
        HackerOneClient(api_token="test-token", api_username="test-user").fetch_via_api(
            "example"
        )
    assert len(observed) == 2


@pytest.mark.parametrize(
    "scope",
    [
        _scope(out_of_scope=[_asset("https://example.test/private", asset_type="Url")]),
        _scope(out_of_scope=[_asset("/private", asset_type="Url")]),
        _scope(in_scope=[_asset("https://example.test/app", asset_type="Url")]),
        _scope(in_scope=[_asset("example.test"), _asset("https://example.test/safe", asset_type="Url")]),
    ],
    ids=["url-deny", "path-deny", "url-only-allow", "mixed-domain-and-url"],
)
@pytest.mark.asyncio
async def test_h1_path_specific_scope_refuses_native_capture_before_session(
    monkeypatch, scope
):
    _state(monkeypatch)
    monkeypatch.setattr("core.foundry.authorization.get_envelope", lambda _: _envelope())
    monkeypatch.setattr(
        "core.base.session.ScanSession",
        lambda _target: pytest.fail("native refusal must precede session creation"),
    )

    with pytest.raises(SentinelError, match="path-specific assets") as exc:
        await begin_scan_logic(_scan(scope))
    assert exc.value.code == ErrorCode.SCAN_TARGET_INVALID


@pytest.mark.asyncio
async def test_h1_path_specific_scope_also_holds_anonymous_behavior(monkeypatch):
    _state(monkeypatch)
    monkeypatch.setattr(
        "core.base.session.ScanSession",
        lambda _target: pytest.fail("anonymous refusal must precede session creation"),
    )
    request = ScanRequest(
        target=TARGET,
        mode="bug_bounty",
        bounty_json=_scope(out_of_scope=[_asset("example.test/private", asset_type="Url")]),
        behavioral_one_click={"mode": "anonymous_passive", "envelope_id": ENVELOPE_ID},
    )

    with pytest.raises(SentinelError, match="path-specific assets"):
        await begin_scan_logic(request)


@pytest.mark.asyncio
async def test_fetched_h1_path_scope_admits_only_anonymous_phase_only(monkeypatch):
    from unittest.mock import AsyncMock, MagicMock

    from core.server.routers import scans

    dto = H1ScopeDTO(handle="example-program", in_scope=[
        H1ScopeElement("example.test/app/", "Url", True, "Use the research header"),
    ], out_of_scope=[
        H1ScopeElement("example.test/private/", "Url", False, ""),
    ])
    program = H1ProgramSnapshot("example-program", "Public passive tests allowed", "open", "a" * 64)
    monkeypatch.setattr(HackerOneClient, "fetch_via_api", lambda _self, _handle: dto)
    monkeypatch.setattr(HackerOneClient, "fetch_program_via_api", lambda _self, _handle: program)
    monkeypatch.setattr(
        HackerOneClient, "fetch_scope_exclusions_via_api",
        lambda _self, _handle: H1ScopeExclusionsSnapshot(
            "example-program", (), "b" * 64,
        ),
    )
    scope_digest = parse_to_registry(dto, ScopeRegistry()).digest
    import hashlib
    review_digest = hashlib.sha256(json.dumps(
        {"scope_digest": scope_digest, "program_digest": program.digest},
        sort_keys=True, separators=(",", ":"),
    ).encode()).hexdigest()
    envelope = _envelope(basis=f"Reviewed H1 policy h1_review_sha256:{review_digest}")
    monkeypatch.setattr("core.foundry.authorization.get_envelope", lambda _: envelope)

    state = _state(monkeypatch)
    database = MagicMock()
    database.init = AsyncMock()
    database.blackbox.enqueue = AsyncMock()
    database.blackbox.flush = AsyncMock()
    monkeypatch.setattr("core.server.routers.scans.Database.instance", lambda: database)
    monkeypatch.setattr("core.base.session.ScanSession", _RunnerSession)
    monkeypatch.setattr("core.toolkit.tools.get_installed_tools", lambda: {})
    monkeypatch.setattr("core.cortex.events.get_event_bus", lambda: _RunnerEventBus())

    async def observe(_req, *, session):
        authorize = scans._behavioral_scan_scope_authorizer(session)
        assert authorize("https://example.test/app/")
        assert authorize("https://example.test/app/child")
        assert not authorize("https://example.test/private/child")
        assert not authorize("https://example.test/application/")
        assert not authorize("https://other.test/app/child")
        return {"kind": "passive_visibility_observation", "status": "completed",
                "finding_authority": False, "finding_confirmed": False,
                "execution": {"status": "completed", "mutations": 0}}

    monkeypatch.setattr(scans, "_run_anonymous_passive_one_click_phase", observe)
    request = ScanRequest(
        target="https://example.test/app/", mode="bug_bounty",
        bounty_handle="example-program",
        behavioral_one_click={"mode": "anonymous_passive", "envelope_id": ENVELOPE_ID},
    )
    session_id = await begin_scan_logic(request)
    await state.active_scan_task
    session = await state.get_session(session_id)
    assert state.scan_state["status"] == "completed"
    assert session.h1_path_scope.resolve(request.target).allowed
    assert session.knowledge["h1_scope"]["matched_asset"]["identifier"] == "example.test/app/"

    with pytest.raises(SentinelError, match="outside the declared scope|path-specific assets"):
        await begin_scan_logic(ScanRequest(
            target=request.target, mode="bug_bounty", bounty_handle="example-program",
        ))


@pytest.mark.asyncio
async def test_fetched_h1_path_scope_refuses_manual_overlay_before_session(monkeypatch):
    _state(monkeypatch)
    dto = H1ScopeDTO(handle="example-program", in_scope=[
        H1ScopeElement("example.test/app/", "Url", True, ""),
    ])
    monkeypatch.setattr(HackerOneClient, "fetch_via_api", lambda _self, _handle: dto)
    monkeypatch.setattr(HackerOneClient, "fetch_program_via_api", lambda _self, _handle: H1ProgramSnapshot(
        "example-program", "Public passive tests allowed", "open", "a" * 64,
    ))
    monkeypatch.setattr(
        "core.base.session.ScanSession",
        lambda _target: pytest.fail("manual overlay must refuse before session"),
    )

    with pytest.raises(SentinelError, match="fetched program scope alone"):
        await begin_scan_logic(ScanRequest(
            target="https://example.test/app/", mode="bug_bounty",
            bounty_handle="example-program", scope=["!example.test/private"],
            behavioral_one_click={"mode": "anonymous_passive", "envelope_id": ENVELOPE_ID},
        ))


@pytest.mark.asyncio
async def test_h1_path_limited_passive_fetches_only_admitted_links(monkeypatch):
    from types import SimpleNamespace
    import time

    from core.base.context import ScopeContext
    from core.bounty.h1_path_scope import H1PathScope
    from core.behavior.passive_visibility import PASSIVE_VISIBILITY_WORKFLOW
    from core.server.routers.scans import _run_anonymous_passive_one_click_phase

    target = "https://example.test/app/"
    scope = H1PathScope(H1ScopeDTO(handle="example-program", in_scope=[
        H1ScopeElement("example.test/app/", "Url", True, ""),
    ], out_of_scope=[
        H1ScopeElement("example.test/private/", "Url", False, ""),
    ]))
    session = SimpleNamespace(
        target=target,
        h1_path_scope=scope,
        scope_context=ScopeContext(
            identity_headers={"X-HackerOne-Research": "researcher"},
        ),
    )
    envelope = AuthorizationEnvelope(
        envelope_id=ENVELOPE_ID, researcher_identity="researcher",
        target_handle="example-program", authorized_origins=["https://example.test"],
        authorization_basis="Reviewed current program scope", disclosure_attestation=True,
        allowed_workflows=[PASSIVE_VISIBILITY_WORKFLOW],
    )
    envelope.sign()
    monkeypatch.setattr("core.foundry.authorization.get_envelope", lambda _: envelope)
    requests = []
    request_times = []

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        request_times.append(time.monotonic())
        if str(request.url) == target:
            return httpx.Response(200, headers={"content-type": "text/html"}, text=(
                '<a href="/private/secret">Denied</a>'
                '<a href="/app/child">Allowed</a>'
                '<a href="/app/%2e%2e/private/secret">Ambiguous</a>'
            ))
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<p>child</p>")

    monkeypatch.setattr(
        "core.net.http_factory.create_async_client",
        lambda **_kwargs: httpx.AsyncClient(transport=httpx.MockTransport(respond)),
    )
    result = await _run_anonymous_passive_one_click_phase(
        ScanRequest(
            target=target, mode="bug_bounty",
            behavioral_one_click={"mode": "anonymous_passive", "envelope_id": ENVELOPE_ID},
        ),
        session=session,
    )

    assert [str(request.url) for request in requests] == [target, "https://example.test/app/child"]
    assert all(request.headers["X-HackerOne-Research"] == "researcher" for request in requests)
    assert request_times[1] - request_times[0] >= 0.18
    assert result["execution"]["requests_sent"] == 2
    assert result["finding_authority"] is False


@pytest.mark.asyncio
async def test_h1_passive_redirect_checks_each_destination_and_counts_hops(monkeypatch):
    from types import SimpleNamespace

    from core.base.context import ScopeContext
    from core.bounty.h1_path_scope import H1PathScope
    from core.behavior.passive_visibility import PASSIVE_VISIBILITY_WORKFLOW
    from core.server.routers.scans import _run_anonymous_passive_one_click_phase

    target = "https://console-stage.example.test/"
    scope = H1PathScope(H1ScopeDTO(handle="example-program", in_scope=[
        H1ScopeElement(target, "Url", True, ""),
    ], out_of_scope=[
        H1ScopeElement(target + "private/", "Url", False, ""),
    ]))
    session = SimpleNamespace(
        target=target, h1_path_scope=scope, scope_context=ScopeContext(),
    )
    envelope = AuthorizationEnvelope(
        envelope_id=ENVELOPE_ID, researcher_identity="researcher",
        target_handle="example-program", authorized_origins=[target],
        authorization_basis="Reviewed current program scope", disclosure_attestation=True,
        allowed_workflows=[PASSIVE_VISIBILITY_WORKFLOW],
    )
    envelope.sign()
    monkeypatch.setattr("core.foundry.authorization.get_envelope", lambda _: envelope)
    requested = []

    def respond(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        if str(request.url) == target:
            return httpx.Response(302, headers={"location": "/sign_in"})
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<p>sign in</p>")

    monkeypatch.setattr(
        "core.net.http_factory.create_async_client",
        lambda **_kwargs: httpx.AsyncClient(transport=httpx.MockTransport(respond)),
    )
    request = ScanRequest(
        target=target, mode="bug_bounty",
        behavioral_one_click={"mode": "anonymous_passive", "envelope_id": ENVELOPE_ID},
    )
    result = await _run_anonymous_passive_one_click_phase(request, session=session)
    assert requested == [target, target + "sign_in"]
    assert result["execution"]["requests_sent"] == 2
    assert result["observation"]["initial_capture"]["url"] == target + "sign_in"

    requested.clear()

    def denied_redirect(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        return httpx.Response(302, headers={"location": "/private/secret"})

    monkeypatch.setattr(
        "core.net.http_factory.create_async_client",
        lambda **_kwargs: httpx.AsyncClient(transport=httpx.MockTransport(denied_redirect)),
    )
    with pytest.raises(HTTPException, match="redirect_out_of_scope"):
        await _run_anonymous_passive_one_click_phase(request, session=session)
    assert requested == [target]


@pytest.mark.asyncio
async def test_h1_path_specific_scope_holds_ordinary_scan_before_session(monkeypatch):
    _state(monkeypatch)
    monkeypatch.setattr(
        "core.base.session.ScanSession",
        lambda _target: pytest.fail("ordinary refusal must precede session creation"),
    )
    request = ScanRequest(
        target=TARGET,
        mode="bug_bounty",
        bounty_json=_scope(out_of_scope=[_asset("https://other.test/private", asset_type="Url")]),
    )

    with pytest.raises(SentinelError, match="path-specific assets"):
        await begin_scan_logic(request)


@pytest.mark.asyncio
async def test_h1_domain_only_scope_admits_ordinary_scan(monkeypatch):
    from unittest.mock import AsyncMock, MagicMock

    state = _state(monkeypatch)
    database = MagicMock()
    database.init = AsyncMock()
    database.blackbox.enqueue = AsyncMock()
    database.blackbox.flush = AsyncMock()
    monkeypatch.setattr("core.server.routers.scans.Database.instance", lambda: database)
    monkeypatch.setattr("core.base.session.ScanSession", _RunnerSession)
    monkeypatch.setattr("core.toolkit.tools.get_installed_tools", lambda: {})
    monkeypatch.setattr("core.cortex.events.get_event_bus", lambda: _RunnerEventBus())

    session_id = await begin_scan_logic(
        ScanRequest(
            target=TARGET,
            mode="bug_bounty",
            bounty_json=_scope(),
            scope=["extra.test", "!/private"],
        )
    )
    state.active_scan_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await state.active_scan_task

    session = await state.get_session(session_id)
    assert session.h1_scope_snapshot.has_path_specific_assets is False
    assert session.h1_scope_registry.resolve(TARGET).verdict == ScopeDecision.ALLOW
    ordinary_authorizer = scope_context_authorizer(session.scope_context)
    assert ordinary_authorizer(TARGET)
    assert not ordinary_authorizer("https://extra.test/allowed")
    assert not ordinary_authorizer("https://example.test/private")
    assert not ordinary_authorizer("https://example.test/private/child")
    assert ordinary_authorizer("https://example.test/public")


@pytest.mark.asyncio
async def test_h1_asset_instruction_refuses_ordinary_scan_without_review(monkeypatch):
    _state(monkeypatch)
    monkeypatch.setattr(
        "core.base.session.ScanSession",
        lambda _target: pytest.fail("unreviewed ordinary scan must not create a session"),
    )
    scope = _scope(in_scope=[_asset("example.test", instruction="Use test accounts")])

    with pytest.raises(SentinelError, match="reviewed authorization envelope") as exc:
        await begin_scan_logic(ScanRequest(
            target=TARGET, mode="bug_bounty", bounty_json=scope,
        ))

    assert exc.value.code == ErrorCode.SCAN_TARGET_INVALID
    assert exc.value.details["required_basis_marker"].startswith("h1_scope_sha256:")


@pytest.mark.asyncio
async def test_h1_asset_instruction_with_scope_review_admits_ordinary_scan(monkeypatch):
    from unittest.mock import AsyncMock, MagicMock

    scope = _scope(in_scope=[_asset("example.test", instruction="Use test accounts")])
    dto = H1ScopeDTO(
        handle="example-program",
        in_scope=[H1ScopeElement("example.test", "Domain", False, "Use test accounts")],
    )
    marker = f"h1_scope_sha256:{parse_to_registry(dto, ScopeRegistry()).digest}"
    envelope = _envelope(basis=f"Reviewed H1 asset instruction {marker}")
    state = _state(monkeypatch)
    database = MagicMock()
    database.init = AsyncMock()
    database.blackbox.enqueue = AsyncMock()
    database.blackbox.flush = AsyncMock()
    monkeypatch.setattr("core.server.routers.scans.Database.instance", lambda: database)
    monkeypatch.setattr("core.base.session.ScanSession", _RunnerSession)
    monkeypatch.setattr("core.toolkit.tools.get_installed_tools", lambda: {})
    monkeypatch.setattr("core.cortex.events.get_event_bus", lambda: _RunnerEventBus())
    monkeypatch.setattr("core.foundry.authorization.get_envelope", lambda _: envelope)

    session_id = await begin_scan_logic(ScanRequest(
        target=TARGET,
        mode="bug_bounty",
        bounty_json=scope,
        h1_scope_review_envelope_id=ENVELOPE_ID,
    ))
    state.active_scan_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await state.active_scan_task

    session = await state.get_session(session_id)
    assert session.h1_scope_snapshot.digest == marker.removeprefix("h1_scope_sha256:")
    assert session.knowledge["h1_scope"]["matched_asset"]["instruction"] == (
        "Use test accounts"
    )


@pytest.mark.asyncio
async def test_h1_ordinary_scope_review_rejects_changed_instructions(monkeypatch):
    _state(monkeypatch)
    reviewed = _scope(in_scope=[_asset("example.test", instruction="Use test accounts")])
    dto = H1ScopeDTO(
        handle="example-program",
        in_scope=[H1ScopeElement("example.test", "Domain", False, "Use test accounts")],
    )
    marker = f"h1_scope_sha256:{parse_to_registry(dto, ScopeRegistry()).digest}"
    monkeypatch.setattr(
        "core.foundry.authorization.get_envelope",
        lambda _: _envelope(basis=f"Reviewed H1 asset instruction {marker}"),
    )
    monkeypatch.setattr(
        "core.base.session.ScanSession",
        lambda _target: pytest.fail("changed instruction must not create a session"),
    )
    changed = {**reviewed, "in_scope": [_asset("example.test", instruction="No automation")]}

    with pytest.raises(SentinelError, match="reviewed authorization envelope"):
        await begin_scan_logic(ScanRequest(
            target=TARGET,
            mode="bug_bounty",
            bounty_json=changed,
            h1_scope_review_envelope_id=ENVELOPE_ID,
        ))


@pytest.mark.asyncio
async def test_h1_ordinary_scope_review_rejects_unbound_target_origin(monkeypatch):
    _state(monkeypatch)
    scope = _scope(in_scope=[_asset("example.test", instruction="Use test accounts")])
    dto = H1ScopeDTO(
        handle="example-program",
        in_scope=[H1ScopeElement("example.test", "Domain", False, "Use test accounts")],
    )
    marker = f"h1_scope_sha256:{parse_to_registry(dto, ScopeRegistry()).digest}"
    envelope = _envelope(basis=f"Reviewed H1 asset instruction {marker}")
    envelope.authorized_origins = ["https://other.test"]
    envelope.sign()
    monkeypatch.setattr("core.foundry.authorization.get_envelope", lambda _: envelope)
    monkeypatch.setattr(
        "core.base.session.ScanSession",
        lambda _target: pytest.fail("unbound origin must not create a session"),
    )

    with pytest.raises(SentinelError, match="reviewed authorization envelope"):
        await begin_scan_logic(ScanRequest(
            target=TARGET,
            mode="bug_bounty",
            bounty_json=scope,
            h1_scope_review_envelope_id=ENVELOPE_ID,
        ))


@pytest.mark.asyncio
async def test_h1_asset_instruction_requires_signed_scope_review(monkeypatch):
    _state(monkeypatch)
    scope = _scope(in_scope=[_asset("example.test", instruction="Use test accounts")])
    monkeypatch.setattr("core.foundry.authorization.get_envelope", lambda _: _envelope())
    monkeypatch.setattr(
        "core.base.session.ScanSession",
        lambda _target: pytest.fail("unreviewed instruction must precede session creation"),
    )

    with pytest.raises(SentinelError, match="reviewed authorization envelope") as exc:
        await begin_scan_logic(_scan(scope))
    assert exc.value.details["required_basis_marker"].startswith("h1_scope_sha256:")


@pytest.mark.asyncio
async def test_h1_asset_instruction_with_exact_signed_review_passes_admission(
    monkeypatch,
):
    from unittest.mock import AsyncMock, MagicMock

    from core.server.routers import foundry

    scope = _scope(in_scope=[_asset("example.test", instruction="Use test accounts")])
    dto = H1ScopeDTO(
        handle="example-program",
        in_scope=[H1ScopeElement("example.test", "Domain", False, "Use test accounts")],
    )
    marker = f"h1_scope_sha256:{parse_to_registry(dto, ScopeRegistry()).digest}"
    envelope = _envelope(basis=f"Reviewed H1 asset instructions {marker}")
    state = _state(monkeypatch)
    database = MagicMock()
    database.init = AsyncMock()
    database.blackbox.enqueue = AsyncMock()
    database.blackbox.flush = AsyncMock()
    monkeypatch.setattr("core.server.routers.scans.Database.instance", lambda: database)
    monkeypatch.setattr("core.base.session.ScanSession", _RunnerSession)
    monkeypatch.setattr("core.toolkit.tools.get_installed_tools", lambda: {})
    monkeypatch.setattr("core.cortex.events.get_event_bus", lambda: _RunnerEventBus())
    monkeypatch.setattr("core.foundry.authorization.get_envelope", lambda _: envelope)

    async def execute(request, _):
        assert request._scan_scope_filter(TARGET)
        return {"status": "completed", "finding": None}

    monkeypatch.setattr(foundry, "run_behavioral_authorization_from_url_endpoint", execute)
    session_id = await begin_scan_logic(_scan(scope))
    await state.active_scan_task
    session = await state.get_session(session_id)
    assert state.scan_state["status"] == "completed"
    assert session.knowledge["h1_scope"]["matched_asset"]["instruction"] == (
        "Use test accounts"
    )


@pytest.mark.asyncio
async def test_scan_scope_denies_foundry_native_capture_before_target_traffic():
    request = RunBehavioralAuthorizationFromURLRequest(
        target_url=TARGET,
        envelope_id=ENVELOPE_ID,
        source_persona_id=SOURCE_ID,
        peer_persona_id=PEER_ID,
    )
    request._scan_scope_filter = lambda _url: False

    with pytest.raises(HTTPException) as exc:
        await run_behavioral_authorization_from_url_endpoint(request, _=True)
    assert exc.value.status_code == 409
    assert exc.value.detail == "scan_scope_denied_behavioral_capture"


@pytest.mark.asyncio
async def test_scan_scope_filters_inner_replay_records():
    request = RunBehavioralAuthorizationRequest(
        target_origin="https://example.test",
        envelope_id=ENVELOPE_ID,
        source_persona_id=SOURCE_ID,
        peer_persona_id=PEER_ID,
        source_records=[{"url": "https://example.test/private", "method": "GET"}],
        peer_records=[{"url": "https://example.test/private", "method": "GET"}],
    )
    request._scan_scope_filter = lambda url: not url.endswith("/private")

    with pytest.raises(HTTPException) as exc:
        await run_behavioral_authorization_endpoint(request, _=True)
    assert exc.value.status_code == 400
    assert exc.value.detail == "paired captures have no in-scope records"


@pytest.mark.asyncio
async def test_url_capture_handoff_keeps_scan_filter_for_inner_replay(
    tmp_path, monkeypatch
):
    from core.server.routers import foundry
    from tests.unit.test_carbon_e1_workflow_handoff import _setup

    _config, _target, captures, make_request, *_ = _setup(tmp_path, monkeypatch)
    request = make_request()
    request._scan_scope_filter = lambda url: not url.endswith("/private")
    observed = []

    async def inspect_inner(inner_request, _):
        observed.append(inner_request)
        assert inner_request._scan_scope_filter(TARGET)
        assert not inner_request._scan_scope_filter("https://example.test/private")
        raise HTTPException(status_code=409, detail="test stopped before replay")

    monkeypatch.setattr(foundry, "run_behavioral_authorization_endpoint", inspect_inner)
    with pytest.raises(HTTPException, match="test stopped before replay"):
        await run_behavioral_authorization_from_url_endpoint(request, _=True)

    assert len(captures) == 1
    assert len(observed) == 1


@pytest.mark.asyncio
async def test_ordinary_family_handoff_keeps_scan_scope_for_a_b_c_d():
    request = RunBehavioralAuthorizationFromURLRequest(
        target_url=TARGET,
        envelope_id=ENVELOPE_ID,
        source_persona_id=SOURCE_ID,
        peer_persona_id=PEER_ID,
        prior_source_records=[{"url": TARGET, "method": "GET"}],
        prior_peer_records=[{"url": TARGET, "method": "GET"}],
        role_monotonicity={"test_ref": "role"},
        capability_effect={"test_ref": "capability"},
    )
    request._scan_scope_filter = lambda url: url == TARGET
    seen = []

    async def execute(family_request):
        assert family_request._scan_scope_filter(TARGET)
        assert not family_request._scan_scope_filter("https://example.test/private")
        seen.append(family_request)
        return {"status": "no_executable_candidate"}

    await run_ordinary_click_orchestration(
        request,
        assessment_session_id="test-assessment",
        execute_family=execute,
        config=OrdinaryClickOrchestrationConfig(enabled=True),
    )
    assert len(seen) == 4
    assert set(OrdinaryClickFamily) == {
        OrdinaryClickFamily.A,
        OrdinaryClickFamily.B,
        OrdinaryClickFamily.C,
        OrdinaryClickFamily.D,
    }
