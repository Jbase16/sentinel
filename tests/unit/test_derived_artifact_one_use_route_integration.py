"""Hermetic production-route proof of the native captured-first-use workflow."""

from __future__ import annotations

import asyncio
import copy
import time
from dataclasses import dataclass
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.base.config import SentinelConfig, StorageConfig
from core.behavior.lineage import ValueLineageLedger
from core.behavior.native_capture_store import NativeCaptureStoreError
from core.behavior.normalize import stable_hash
from core.behavior.receipts import BehavioralReceiptStore
from core.epistemic.ledger import EvidenceLedger
from core.foundry.vault import ResearchPersona
from core.server.routers import derived_artifact_one_use as route
from core.server.routers.driver import PersonaSessionBinding
from core.wraith.bola_replay import ReplayResponse, SessionBoundReplayResponse
from tests.benchmarks.test_derived_artifact_one_use import _prepared_one_use


@dataclass
class _Harness:
    request: route.RunOneUseArtifactRequest
    calls: list[tuple[str, str, str]]
    client: object
    twin: object
    plan: object
    capture_envelope: object
    reviewed_envelope: object
    captured_loads: list[dict]


def _profile_request(item) -> dict:
    return {
        "method": item.method,
        "url": item.url,
        "body": item.body,
        "headers": dict(item.headers),
    }


def _assertion(item) -> dict:
    return {
        "status": item.status,
        "pointer": item.locator.pointer,
        "expected_value": item.expected_value,
    }


async def _harness(
    tmp_path, monkeypatch, *, vulnerable: bool,
    omit_creation_b: bool = False, creation_b_record_count: int = 1,
    identity_mismatch: bool = False,
) -> _Harness:
    twin, client, _runner, plan, ledger, capture_envelope, _raw_calls, _ = (
        await _prepared_one_use(tmp_path, vulnerable=vulnerable)
    )
    ordered_records = [ledger._record(item.source_ref) for item in ledger.observations]
    if creation_b_record_count == 0:
        ordered_records.pop(1)
    elif creation_b_record_count == 2:
        duplicate = copy.deepcopy(ordered_records[1])
        duplicate["id"] = "capture-b-duplicate"
        ordered_records.insert(2, duplicate)
    elif creation_b_record_count != 1:
        raise ValueError("unsupported fixture creation count")
    captured_ledger = (
        ledger if creation_b_record_count == 1
        else ValueLineageLedger(ordered_records)
    )
    captured_candidate = next(
        item for item in captured_ledger.artifact_candidates
        if item.producer_capability.name == "export_handle"
    )
    capture_ref = stable_hash("native_ordered_capture", captured_ledger.capture_digest)
    profile = route.OneUseArtifactProfileInput(
        creation_a_source_ref=plan.creation_a_source_ref,
        creation_b_source_ref=(
            None if omit_creation_b else plan.creation_b_source_ref
        ),
        creation_marker_locator=plan.creation_marker_locator.to_dict(),
        creation_a_resource_locator=plan.creation_a_resource_locator.to_dict(),
        creation_b_body_locator=plan.creation_b_body_locator.to_dict(),
        creation_b_resource_locator=plan.creation_b_resource_locator.to_dict(),
        issue_request_resource_locator=plan.issue_request_resource_locator.to_dict(),
        issue_resource_locator=plan.issue_resource_locator.to_dict(),
        issue_member_locator=plan.issue_member_locator.to_dict(),
        issue_recipient_locator=plan.issue_recipient_locator.to_dict(),
        issue_max_uses_locator=plan.issue_max_uses_locator.to_dict(),
        first_use_request_resource_locator=(
            plan.first_use_request_resource_locator.to_dict()
        ),
        first_use_resource_locator=plan.first_use_resource_locator.to_dict(),
        first_use_effect_locator=plan.first_use_effect_locator.to_dict(),
        wrong_artifact_resource_locator=plan.wrong_artifact_resource_locator.to_dict(),
        owner_control_a_resource_locator=plan.owner_control_a_resource_locator.to_dict(),
        owner_control_b_resource_locator=plan.owner_control_b_resource_locator.to_dict(),
        owner_control_response_resource_locator=(
            plan.owner_control_response_resource_locator.to_dict()
        ),
        cleanup_a_resource_locator=plan.cleanup_a_resource_locator.to_dict(),
        cleanup_b_resource_locator=plan.cleanup_b_resource_locator.to_dict(),
        member_handle=plan.member_handle,
        marker=plan.marker,
        control_body=plan.control_body,
        member_headers={},
        wrong_artifact=_profile_request(plan.wrong_artifact),
        owner_control_a=_profile_request(plan.owner_control_a),
        owner_control_b=_profile_request(plan.owner_control_b),
        cleanup_a=_profile_request(plan.cleanup_a),
        cleanup_b=_profile_request(plan.cleanup_b),
        assertions={
            "wrong_actor_denial": _assertion(plan.assertions.wrong_actor_denial),
            "wrong_artifact_denial": _assertion(plan.assertions.wrong_artifact_denial),
            "replay_denial": _assertion(plan.assertions.replay_denial),
            "cleanup_ack": _assertion(plan.assertions.cleanup_ack),
            "post_cleanup_denial": _assertion(plan.assertions.post_cleanup_denial),
            "creation_status": plan.assertions.creation_status,
            "issue_status": plan.assertions.issue_status,
            "cleanup_method": plan.assertions.cleanup_method,
        },
    )
    capture_envelope.max_accounts_per_service = 2
    capture_envelope.provisioned_persona_ids_by_origin = {
        plan.target_origin: ["owner", "member"],
    }
    capture_envelope.sign()
    reviewed_envelope = copy.deepcopy(capture_envelope)
    reviewed_envelope.envelope_id = "f" * 32
    reviewed_envelope.allowed_workflows.extend((
        f"{route.ONE_USE_ARTIFACT_WORKFLOW}:{profile.reference()}",
        f"{route.ONE_USE_ARTIFACT_WORKFLOW}:{capture_ref}:{profile.reference()}",
    ))
    reviewed_envelope.sign()

    identity_url = plan.target_origin + "/settings"
    request = route.RunOneUseArtifactRequest(
        envelope_id=capture_envelope.envelope_id,
        target_origin=plan.target_origin,
        capture_ref=capture_ref,
        candidate_id=captured_candidate.candidate_id,
        owner_persona_id="owner",
        member_persona_id="member",
        identity_url=identity_url,
        credential_mode="native_cookie",
        reviewed_profile_ref=profile.reference(),
        reviewed_profile_envelope_id=reviewed_envelope.envelope_id,
        promote_confirmed_effect=True,
        profile=profile,
    )
    accounts = {
        "owner": ResearchPersona("owner", "owner", "owner@owned.test"),
        "member": ResearchPersona("member", "member", "bob@owned.test"),
    }

    class Vault:
        def get_persona(self, persona_id):
            return accounts.get(persona_id)

    class Capture:
        def __init__(self):
            self.ordered_records = tuple(ordered_records)

        def ledger(self):
            return captured_ledger

        def select_candidate(self, candidate_id):
            if candidate_id != captured_candidate.candidate_id:
                raise NativeCaptureStoreError("native_capture_candidate_unavailable")
            return captured_candidate

    captured_loads: list[dict] = []

    def load_capture(_ref, **kwargs):
        captured_loads.append(kwargs)
        return Capture()

    async def session_binding(persona_id):
        return PersonaSessionBinding(
            persona_id, f"native-{persona_id}", plan.target_origin + "/settings",
        )

    calls: list[tuple[str, str, str]] = []

    class Transport:
        def __init__(self, *, scope_filter):
            self.scope_filter = scope_filter

        async def send_bound(self, persona_id, session_id, replay_request):
            assert session_id == f"native-{persona_id}"
            assert replay_request.redirect_mode == "manual"
            assert self.scope_filter(replay_request.url)
            calls.append((persona_id, replay_request.method, replay_request.url))
            if replay_request.url == identity_url:
                observed_email = (
                    "unmatched@owned.test"
                    if identity_mismatch and persona_id == "member"
                    else accounts[persona_id].email
                )
                return SessionBoundReplayResponse(
                    ReplayResponse(
                        200,
                        "<html><dl><dt>Email</dt><dd>"
                        + observed_email + "</dd></dl></html>",
                    ),
                    persona_id, session_id,
                )
            response = await client.request(
                replay_request.method, replay_request.url,
                headers={"X-Test-Actor": persona_id, **dict(replay_request.headers)},
                content=replay_request.body,
            )
            return SessionBoundReplayResponse(
                ReplayResponse(response.status_code, response.text),
                persona_id, session_id,
            )

    monkeypatch.setattr(route, "get_envelope", lambda key: {
        capture_envelope.envelope_id: capture_envelope,
        reviewed_envelope.envelope_id: reviewed_envelope,
    }.get(key))
    monkeypatch.setattr(route, "PersonaVault", Vault)
    monkeypatch.setattr(route, "_controlled_origin", lambda _origin: True)
    monkeypatch.setattr(route, "persona_session_binding", session_binding)
    monkeypatch.setattr(route, "SNDReplayTransport", Transport)
    monkeypatch.setattr(
        route, "claim_native_ordered_capture_operation",
        lambda _ref: "test-operation-claim",
    )
    monkeypatch.setattr(
        route, "release_native_ordered_capture_operation",
        lambda _ref, _token: None,
    )
    monkeypatch.setattr(route, "load_native_ordered_capture", load_capture)
    monkeypatch.setattr(
        route, "BehavioralReceiptStore",
        lambda: BehavioralReceiptStore(root=tmp_path / "route-receipts"),
    )
    monkeypatch.setattr(
        route, "EvidenceLedger",
        lambda *, receipt_store: EvidenceLedger(
            SentinelConfig(storage=StorageConfig(base_dir=tmp_path / "canonical")),
            receipt_store=receipt_store,
        ),
    )
    return _Harness(
        request, calls, client, twin, plan,
        capture_envelope, reviewed_envelope, captured_loads,
    )


@pytest.mark.parametrize(
    ("vulnerable", "expected"),
    [(False, "secure_one_use_honored"), (True, "vulnerable_one_use_replay_effect")],
)
@pytest.mark.parametrize("omit_creation_b", [False, True])
def test_operator_route_binds_native_accounts_and_one_use_twins(
    tmp_path, monkeypatch, vulnerable, expected, omit_creation_b,
):
    async def exercise():
        harness = await _harness(
            tmp_path, monkeypatch, vulnerable=vulnerable,
            omit_creation_b=omit_creation_b,
        )
        try:
            result = await route.run_one_use_artifact_endpoint(
                harness.request, _token="test",
            )
            assert result["verdict"] == expected
            assert result["receipt_state"] == "completed"
            assert result["cleanup_verified"] is True
            assert result["finding_authority"] is False
            assert result["promotion_authority"] is False
            promotion = result["canonical_promotion"]
            if vulnerable:
                assert promotion["state"] == "promoted"
                assert promotion["assessment_session_id"]
                assert promotion["canonical_observation_id"]
                assert promotion["canonical_finding_id"]
                canonical = EvidenceLedger(
                    SentinelConfig(storage=StorageConfig(
                        base_dir=tmp_path / "canonical",
                    )),
                    receipt_store=BehavioralReceiptStore(
                        root=tmp_path / "route-receipts",
                    ),
                )
                read_model = canonical.session_read_model(
                    promotion["assessment_session_id"],
                )
                assert tuple(item.id for item in read_model.findings) == (
                    promotion["canonical_finding_id"],
                )
            else:
                assert promotion == {
                    "state": "ineligible",
                    "reason": "one_use_replay_not_confirmed",
                }
            receipt = BehavioralReceiptStore(
                root=tmp_path / "route-receipts",
            ).load(result["receipt_id"].removeprefix("behavioral-"))
            assert receipt is not None
            independent = receipt.outcome["independent_evidence"]
            assert independent["receipt_id"] == result["receipt_id"]
            assert independent["verdict"] == expected
            assert independent["phase_evidence_ref"] == result["phase_evidence_ref"]
            assert independent["cleanup_verified"] is True
            assert independent["finding_authority"] is False
            assert independent["promotion_authority"] is False
            assert len(harness.calls) == 14
            assert harness.calls[:2] == [
                ("owner", "GET", harness.request.identity_url),
                ("member", "GET", harness.request.identity_url),
            ]
            assert harness.calls[2:-2] == [
                (phase.actor_persona_id, phase.method, phase.url)
                for phase in harness.plan.phases
            ]
            assert harness.calls[-2:] == harness.calls[:2]
            assert harness.captured_loads[0]["expected_source_session_id"] == "native-owner"
            assert harness.captured_loads[0]["expected_peer_session_id"] == "native-member"
            assert all(item["deleted"] for item in harness.twin.documents.values())
            public = str(result)
            for raw in (
                harness.plan.marker, harness.plan.member_handle,
                harness.plan.owned_resource, harness.plan.control_resource,
            ):
                assert raw not in public
            before = list(harness.calls)
            with pytest.raises(HTTPException, match="authority_already_spent"):
                await route.run_one_use_artifact_endpoint(
                    harness.request, _token="test",
                )
            assert harness.calls == before
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_failed_native_identity_spends_durable_attempt_before_target_retry(
    tmp_path, monkeypatch,
):
    async def exercise():
        harness = await _harness(
            tmp_path, monkeypatch, vulnerable=True, identity_mismatch=True,
        )
        try:
            with pytest.raises(HTTPException) as first:
                await route.run_one_use_artifact_endpoint(
                    harness.request, _token="test",
                )
            assert first.value.detail == "native_account_identity_mismatch"
            assert harness.calls == [
                ("owner", "GET", harness.request.identity_url),
                ("member", "GET", harness.request.identity_url),
            ]
            receipt_files = list((tmp_path / "route-receipts").glob("behavioral-*.json"))
            assert len(receipt_files) == 1
            fingerprint = receipt_files[0].stem.removeprefix("behavioral-")
            receipt = BehavioralReceiptStore(
                root=tmp_path / "route-receipts",
            ).load(fingerprint)
            assert receipt is not None
            assert receipt.state == "aborted"
            assert receipt.abort_reason == "derived_artifact_one_use_runtime_error"
            assert receipt.outcome is None

            with pytest.raises(HTTPException) as second:
                await route.run_one_use_artifact_endpoint(
                    harness.request, _token="test",
                )
            assert second.value.detail == "one_use_experiment_authority_already_spent"
            assert len(harness.calls) == 2
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


@pytest.mark.parametrize("anonymous_status", [401, 200])
def test_h1_one_use_runner_uses_provisioned_identity_differential_and_budget(
    tmp_path, monkeypatch, anonymous_status,
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch, vulnerable=False)
        try:
            researcher = "owned_researcher"
            harness.capture_envelope.researcher_identity = researcher
            harness.reviewed_envelope.researcher_identity = researcher
            profile = harness.request.profile.model_copy(update={
                "identity_response_format": "json_email",
                "identity_email_pointer": "/account/email",
                "h1_min_request_interval_seconds": 1.0,
            })
            profile_ref = profile.reference()
            harness.reviewed_envelope.allowed_workflows.extend((
                f"{route.ONE_USE_ARTIFACT_WORKFLOW}:{profile_ref}",
                f"{route.ONE_USE_ARTIFACT_WORKFLOW}:{harness.request.capture_ref}:{profile_ref}",
            ))
            harness.capture_envelope.sign()
            harness.reviewed_envelope.sign()
            request = harness.request.model_copy(update={
                "h1_program_handle": "owned_program",
                "profile": profile,
                "reviewed_profile_ref": profile_ref,
                "promote_confirmed_effect": False,
            })
            admission = SimpleNamespace(
                allows=lambda url: url.startswith(request.target_origin + "/"),
            )
            snapshot = SimpleNamespace(
                handle="owned_program", target_origin=request.target_origin,
                review_digest="d" * 64, scope=SimpleNamespace(digest="s" * 64),
                admit=lambda envelope: admission,
            )
            monkeypatch.setattr(
                route, "HackerOneClient",
                lambda: SimpleNamespace(credential_username=lambda: researcher),
            )
            monkeypatch.setattr(
                route, "fetch_h1_active_snapshot",
                lambda client, *, handle, target_url: snapshot,
            )

            class NoWaitPacer:
                def __init__(self, *, minimum_interval_seconds):
                    assert minimum_interval_seconds == 1.0

                async def before_request(self):
                    return None

            monkeypatch.setattr(route, "H1RequestPacer", NoWaitPacer)
            events = []

            class H1Transport:
                def __init__(self, *, scope_filter):
                    self.scope_filter = scope_filter

                async def send_bound(self, persona_id, session_id, replay_request,
                                     **native_mode):
                    assert session_id == f"native-{persona_id}"
                    assert self.scope_filter(replay_request.url)
                    assert replay_request.redirect_mode == "manual"
                    anonymous = native_mode.get("omit_credentials") is True
                    events.append((
                        persona_id, replay_request.method, replay_request.url,
                        anonymous, native_mode.get("provisioned_identity_verification") is True,
                    ))
                    if replay_request.url == request.identity_url:
                        assert native_mode.get("provisioned_identity_verification") is True
                        assert replay_request.max_response_chars == (
                            1024 if anonymous else 32_768
                        )
                        email = (
                            "owner@owned.test" if persona_id == "owner"
                            else "bob@owned.test"
                        )
                        return SessionBoundReplayResponse(
                            ReplayResponse(
                                anonymous_status if anonymous else 200,
                                "denied" if anonymous else (
                                    '{"account":{"email":"' + email + '"}}'
                                ),
                            ),
                            persona_id, session_id,
                            auth_mode=(
                                "provisioned_anonymous_cookie_omit" if anonymous
                                else "provisioned_cookie_only"
                            ),
                        )
                    assert native_mode == {}
                    response = await harness.client.request(
                        replay_request.method, replay_request.url,
                        headers={"X-Test-Actor": persona_id,
                                 **dict(replay_request.headers)},
                        content=replay_request.body,
                    )
                    return SessionBoundReplayResponse(
                        ReplayResponse(response.status_code, response.text),
                        persona_id, session_id,
                    )

            monkeypatch.setattr(route, "SNDReplayTransport", H1Transport)
            if anonymous_status == 200:
                with pytest.raises(HTTPException, match="public_or_unproven"):
                    await route.run_one_use_artifact_endpoint(request, _token="test")
                assert events == [
                    ("owner", "GET", request.identity_url, True, True),
                ]
                receipt_files = list((tmp_path / "route-receipts").glob(
                    "behavioral-*.json"
                ))
                assert len(receipt_files) == 1
                receipt = BehavioralReceiptStore(
                    root=tmp_path / "route-receipts",
                ).load(receipt_files[0].stem.removeprefix("behavioral-"))
                assert receipt is not None
                assert receipt.state == "aborted"
                assert receipt.outcome is None
            else:
                result = await route.run_one_use_artifact_endpoint(
                    request, _token="test",
                )
                assert result["verdict"] == "secure_one_use_honored"
                assert result["receipt_state"] == "completed"
                assert result["canonical_promotion"] == {"state": "not_requested"}
                assert len(events) == 18
                expected_identity = [
                    ("owner", "GET", request.identity_url, True, True),
                    ("owner", "GET", request.identity_url, False, True),
                    ("member", "GET", request.identity_url, True, True),
                    ("member", "GET", request.identity_url, False, True),
                ]
                assert events[:4] == expected_identity
                assert events[-4:] == expected_identity
                assert all(not event[3] and not event[4] for event in events[4:-4])
                assert all(item["deleted"] for item in harness.twin.documents.values())
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("creation_b_record_count", "detail"),
    [
        (0, "one_use_creation_b_source_unavailable"),
        (2, "one_use_creation_b_source_ambiguous"),
    ],
)
def test_omitted_creation_b_requires_unique_private_match_before_target_io(
    tmp_path, monkeypatch, creation_b_record_count, detail,
):
    async def exercise():
        harness = await _harness(
            tmp_path, monkeypatch, vulnerable=True,
            omit_creation_b=True,
            creation_b_record_count=creation_b_record_count,
        )
        try:
            assert harness.request.profile.creation_b_source_ref is None
            with pytest.raises(HTTPException) as raised:
                await route.run_one_use_artifact_endpoint(
                    harness.request, _token="test",
                )
            assert raised.value.status_code == 409
            assert raised.value.detail == detail
            assert harness.calls == []
            assert all(
                not item["deleted"] for item in harness.twin.documents.values()
            )
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("change", "detail"),
    [
        ("candidate", "native_capture_candidate_unavailable"),
        ("actors", "one_use_capture_or_profile_invalid"),
        ("profile", "one_use_profile_reference_changed"),
        ("profile_url", "one_use_profile_url_invalid"),
        ("delete_cleanup", "one_use_experiment_preflight_policy_denied"),
        ("expired", "authorization"),
    ],
)
def test_operator_route_refuses_changed_authority_before_target_io(
    tmp_path, monkeypatch, change, detail,
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch, vulnerable=True)
        try:
            request = harness.request
            if change == "candidate":
                request = request.model_copy(update={
                    "candidate_id": "artifact_lineage_candidate:" + "0" * 64,
                })
            elif change == "actors":
                request = request.model_copy(update={
                    "owner_persona_id": "member",
                    "member_persona_id": "owner",
                })
            elif change == "profile":
                request = request.model_copy(update={
                    "profile": request.profile.model_copy(update={
                        "control_body": "unreviewed-control-change",
                    }),
                })
            elif change in {"profile_url", "delete_cleanup"}:
                if change == "profile_url":
                    profile = request.profile.model_copy(update={
                        "wrong_artifact": request.profile.wrong_artifact.model_copy(
                            update={"url": "https://outside.example/api/documents/b"}
                        ),
                    })
                else:
                    profile = request.profile.model_copy(update={
                        "cleanup_a": request.profile.cleanup_a.model_copy(
                            update={"method": "DELETE"},
                        ),
                        "cleanup_b": request.profile.cleanup_b.model_copy(
                            update={"method": "DELETE"},
                        ),
                        "assertions": request.profile.assertions.model_copy(
                            update={"cleanup_method": "DELETE"},
                        ),
                    })
                harness.reviewed_envelope.allowed_workflows.extend((
                    f"{route.ONE_USE_ARTIFACT_WORKFLOW}:{profile.reference()}",
                    f"{route.ONE_USE_ARTIFACT_WORKFLOW}:{request.capture_ref}:{profile.reference()}",
                ))
                harness.reviewed_envelope.sign()
                request = request.model_copy(update={
                    "profile": profile,
                    "reviewed_profile_ref": profile.reference(),
                })
            else:
                harness.reviewed_envelope.expires_at = time.time() - 1
                harness.reviewed_envelope.sign()
            with pytest.raises(HTTPException) as raised:
                await route.run_one_use_artifact_endpoint(request, _token="test")
            assert detail in str(raised.value.detail)
            assert harness.calls == []
            assert all(not item["deleted"] for item in harness.twin.documents.values())
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())
