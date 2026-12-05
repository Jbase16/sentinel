"""The operator route binds an exact native capture before active replay."""

from __future__ import annotations

import asyncio
import copy
import json
import socket
from dataclasses import dataclass, replace

import pytest
from fastapi import HTTPException

from core.behavior.normalize import stable_hash
from core.behavior.native_capture_store import NativeCaptureStoreError
from core.behavior.receipts import (
    BehavioralExecutionReceipt, BehavioralReceiptStore,
    ReceiptStoreError,
    redacted_derived_artifact_cleanup_terminal_evidence,
    redacted_derived_artifact_experiment_outcome,
)
from core.foundry.vault import ResearchPersona
from core.server.routers import derived_artifact as route
from core.server.routers.driver import PersonaSessionBinding
from core.wraith.bola_replay import ReplayResponse, SessionBoundReplayResponse
from tests.benchmarks.test_derived_artifact_experiment import (
    _bounty_safe_reversible_profile,
    _prepared_experiment,
)


@dataclass
class _Harness:
    request: route.RunDerivedArtifactExperimentRequest
    calls: list[tuple[str, str, str]]
    loaded_with: list[dict]
    client: object
    envelope: object


async def _harness(
    tmp_path, monkeypatch, *, vulnerable=True, wrong_identity=False,
    cleanup_status=None, cleanup_transport_error=False, independent=False,
    json_identity=False, swap_after_cleanup=False, volatile_identity=False,
) -> _Harness:
    twin, client, runner, original, envelope, ledger, _calls, _marker, _handle = (
        await _prepared_experiment(tmp_path, vulnerable=vulnerable)
    )
    _, plan = _bounty_safe_reversible_profile(
        original, runner=runner, envelope=envelope, ledger=ledger
    )
    envelope.provisioned_persona_ids_by_origin = {
        twin.base_url: ["owner", "member"]
    }
    envelope.sign()
    accounts = {
        "owner": ResearchPersona("owner", "owner", "owner@fixture.test"),
        "member": ResearchPersona("member", "member", "member@fixture.test"),
    }
    identity_url = twin.base_url + (
        "/api/account/me" if json_identity else "/settings"
    )

    class Vault:
        def get_persona(self, persona_id):
            return accounts.get(persona_id)

    discovery_records = tuple(
        ledger._records[item.source_ref] for item in ledger.observations
    )

    class Capture:
        ordered_records = discovery_records

        def ledger(self):
            return ledger

        def select_candidate(self, candidate_id):
            if candidate_id != plan.candidate.candidate_id:
                raise NativeCaptureStoreError("native_capture_candidate_unavailable")
            return plan.candidate

    loaded_with = []

    def load_capture(_ref, **kwargs):
        loaded_with.append(kwargs)
        return Capture()

    async def session_binding(persona_id):
        return PersonaSessionBinding(
            persona_id, f"session-{persona_id}", twin.base_url + "/settings"
        )

    calls: list[tuple[str, str, str]] = []
    identity_swapped = {"value": False}
    identity_reads = {"count": 0}

    class Transport:
        def __init__(self, *, scope_filter):
            self.scope_filter = scope_filter

        async def send_bound(self, persona_id, session_id, request):
            assert session_id == f"session-{persona_id}"
            assert request.redirect_mode == "manual"
            assert self.scope_filter(request.url)
            calls.append((persona_id, request.method, request.url))
            if request.url == identity_url:
                identity_reads["count"] += 1
                email = accounts["owner" if wrong_identity else persona_id].email
                if identity_swapped["value"] and persona_id == "member":
                    email = accounts["owner"].email
                body = (
                    json.dumps({
                        "account": {"email": email},
                        **({"volatile_nonce": identity_reads["count"]}
                           if volatile_identity else {}),
                    })
                    if json_identity else
                    "<html><dl><dt>Email</dt><dd>" + email + "</dd></dl></html>"
                )
                return SessionBoundReplayResponse(
                    ReplayResponse(200, body), persona_id, session_id
                )
            auth = twin.accounts[persona_id].authorization
            headers = dict(request.headers)
            headers["Authorization"] = auth
            response = await client.request(
                request.method,
                request.url,
                headers=headers,
                content=request.body,
            )
            if request.url == plan.cleanup.url and swap_after_cleanup:
                identity_swapped["value"] = True
            if request.url == plan.cleanup.url and cleanup_transport_error:
                raise OSError("cleanup response unavailable")
            if request.url == plan.cleanup.url and cleanup_status is not None:
                return SessionBoundReplayResponse(
                    ReplayResponse(cleanup_status, '{"detail":"cleanup response unavailable"}'),
                    persona_id, session_id,
                )
            return SessionBoundReplayResponse(
                ReplayResponse(response.status_code, response.text),
                persona_id,
                session_id,
            )

    profile = route.DerivedArtifactProfileInput(
        creation_source_ref=plan.creation_source_ref,
        creation_marker_locator=plan.creation_marker_locator.to_dict(),
        creation_resource_locator=plan.creation_resource_locator.to_dict(),
        producer_resource_locator=plan.producer_resource_locator.to_dict(),
        producer_member_locator=plan.producer_member_locator.to_dict(),
        producer_recipient_locator=plan.producer_recipient_locator.to_dict(),
        baseline_resource_locator=plan.baseline_resource_locator.to_dict(),
        revoke_resource_locator=plan.revoke_resource_locator.to_dict(),
        revoke_member_locator=plan.revoke_member_locator.to_dict(),
        direct_resource_locator=plan.direct_resource_locator.to_dict(),
        cleanup_resource_locator=plan.cleanup_resource_locator.to_dict(),
        member_handle=plan.member_handle,
        marker=plan.marker,
        effect_pointer=plan.effect_pointer,
        revoke_pointer=plan.revoke_pointer,
        cleanup_pointer=plan.cleanup_pointer,
        identity_response_format=(
            "json_email" if json_identity else "val_settings_html"
        ),
        identity_email_pointer="/account/email" if json_identity else None,
        independent_assertions=({
            "direct_denial": {
                "status": 403, "pointer": "/detail",
                "expected_value": "membership required",
            },
            "stale_denial": {
                "status": 403, "pointer": "/detail",
                "expected_value": "membership required",
            },
            "post_cleanup_denial": {
                "status": 404, "pointer": "/detail",
                "expected_value": "workspace not found",
            },
        } if independent else None),
        member_headers={},
        revoke=route.PhaseRequestInput(
            method="PATCH", url=plan.revoke.url,
            body=plan.revoke.body, headers={},
        ),
        direct_control=route.PhaseRequestInput(
            method="GET", url=plan.direct_control.url, headers={},
        ),
        cleanup=route.PhaseRequestInput(
            method="PATCH", url=plan.cleanup.url,
            body=plan.cleanup.body, headers={},
        ),
    )
    envelope.allowed_workflows.append(
        f"{route.DERIVED_ARTIFACT_WORKFLOW}:{profile.reference()}"
    )
    envelope.sign()
    request = route.RunDerivedArtifactExperimentRequest(
        envelope_id=envelope.envelope_id,
        target_origin=twin.base_url,
        capture_ref=stable_hash("native_ordered_capture", ledger.capture_digest),
        candidate_id=plan.candidate.candidate_id,
        owner_persona_id="owner",
        member_persona_id="member",
        identity_url=identity_url,
        credential_mode="native_cookie",
        reviewed_profile_ref=profile.reference(),
        profile=profile,
    )
    monkeypatch.setattr(route, "get_envelope", lambda _id: envelope)
    monkeypatch.setattr(route, "PersonaVault", Vault)
    monkeypatch.setattr(
        route, "claim_native_ordered_capture_operation",
        lambda _ref: "test-operation-claim",
    )
    monkeypatch.setattr(
        route, "release_native_ordered_capture_operation",
        lambda _ref, _token: None,
    )
    monkeypatch.setattr(route, "load_native_ordered_capture", load_capture)
    monkeypatch.setattr(route, "persona_session_binding", session_binding)
    monkeypatch.setattr(route, "SNDReplayTransport", Transport)
    monkeypatch.setattr(
        route, "BehavioralReceiptStore",
        lambda: BehavioralReceiptStore(root=tmp_path / "production-receipts"),
    )
    return _Harness(request, calls, loaded_with, client, envelope)


@pytest.mark.parametrize(
    ("vulnerable", "expected"),
    [
        (False, "secure_revocation_honored"),
        (True, "vulnerable_stale_artifact_effect"),
    ],
)
def test_operator_route_runs_one_session_bound_bounded_experiment(
    tmp_path, monkeypatch, vulnerable, expected
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch, vulnerable=vulnerable)
        try:
            response = await route.run_derived_artifact_experiment_endpoint(
                harness.request, _=True
            )
            assert response["verdict"] == expected
            assert response["cleanup_verified"] is True
            assert response["orphaned_owned_state_possible"] is False
            assert response["cleanup_attention_required"] is False
            assert response["phase_evidence_ref"].startswith("derived_artifact_phase_evidence:")
            assert response["native_binding_ref"].startswith("derived_native_binding:")
            assert response["finding_authority"] is False
            assert response["promotion_authority"] is False
            assert isinstance(response["provenance_root"], str)
            assert len(response["provenance_root"]) == 64
            assert len(harness.calls) == 13
            assert harness.calls[:2] == [
                ("owner", "GET", harness.request.identity_url),
                ("member", "GET", harness.request.identity_url),
            ]
            assert harness.loaded_with[0]["expected_envelope_signature"]
            assert harness.loaded_with[0]["expected_source_session_id"] == "session-owner"
            assert harness.loaded_with[0]["expected_peer_session_id"] == "session-member"
            second = await route.run_derived_artifact_experiment_endpoint(
                harness.request, _=True
            )
            assert second["receipt_id"] == response["receipt_id"]
            assert second["verdict"] == expected
            assert second["provenance_root"] == response["provenance_root"]
            assert len(harness.calls) == 15  # receipt replay sends no phase requests
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


@pytest.mark.parametrize("vulnerable,expected", [
    (True, "vulnerable_stale_artifact_effect"),
    (False, "secure_revocation_honored"),
])
def test_operator_route_persists_independent_native_evidence_with_bounded_recheck(
    tmp_path, monkeypatch, vulnerable, expected
):
    async def exercise():
        harness = await _harness(
            tmp_path, monkeypatch, vulnerable=vulnerable, independent=True
        )
        try:
            response = await route.run_derived_artifact_experiment_endpoint(
                harness.request, _=True
            )
            evidence = response["independent_evidence"]
            assert response["verdict"] == evidence["verdict"] == expected
            assert evidence["cleanup_verified"] is True
            assert evidence["finding_authority"] is False
            assert evidence["promotion_authority"] is False
            assert evidence["receipt_id"] == response["receipt_id"]
            assert evidence["phase_evidence_ref"] == response["phase_evidence_ref"]
            assert len(harness.calls) == 13
            stored = json.loads(next(
                (tmp_path / "production-receipts").glob("behavioral-*.json")
            ).read_text())
            assert stored["outcome"]["independent_evidence"] == evidence
            assert harness.request.profile.marker not in json.dumps(stored)
            replay = await route.run_derived_artifact_experiment_endpoint(
                harness.request, _=True
            )
            assert replay["independent_evidence"] == evidence
            assert len(harness.calls) == 15  # two fresh identity checks only
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_independent_receipt_rejects_changed_phase_capture_or_receipt_binding(
    tmp_path, monkeypatch
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch, independent=True)
        try:
            await route.run_derived_artifact_experiment_endpoint(
                harness.request, _=True
            )
            stored = json.loads(next(
                (tmp_path / "production-receipts").glob("behavioral-*.json")
            ).read_text())
            valid = stored["outcome"]
            assert redacted_derived_artifact_experiment_outcome(valid) == valid
            axes = valid["observed_constraints"]["axes"]
            assert axes["subject"]["state"] == "issue_context"
            assert axes["audience"]["state"] == "issue_context"
            assert axes["resource"]["state"] == "issue_context"
            assert axes["operation"]["state"] == "use_context"
            assert axes["origin"]["state"] == "use_context"
            assert axes["revocation"]["state"] == "effect_tested"
            assert all(axes[name]["state"] == "unknown" for name in (
                "issuer", "tenant", "lifetime", "use_count",
            ))

            invented_tenant = copy.deepcopy(valid)
            tenant = invented_tenant["observed_constraints"]["axes"]["tenant"]
            tenant.update({
                "state": "issue_context",
                "source_ref": axes["resource"]["source_ref"],
                "value_ref": stable_hash("tenant", "invented"),
            })
            invented_tenant["observed_constraints"]["evidence_ref"] = stable_hash(
                "observed_capability_constraints",
                invented_tenant["observed_constraints"]["axes"],
            )
            with pytest.raises(ReceiptStoreError, match="constraint effect"):
                redacted_derived_artifact_experiment_outcome(invented_tenant)
            changed_audience = copy.deepcopy(valid)
            changed_audience["observed_constraints"]["axes"]["audience"][
                "source_ref"
            ] = stable_hash("source_ref", "unrelated-issuer")
            changed_audience["observed_constraints"]["evidence_ref"] = stable_hash(
                "observed_capability_constraints",
                changed_audience["observed_constraints"]["axes"],
            )
            with pytest.raises(ReceiptStoreError, match="constraint effect"):
                redacted_derived_artifact_experiment_outcome(changed_audience)
            for field, replacement in (
                ("capture_ref", "native_ordered_capture:" + "0" * 64),
                ("phase_evidence_ref", "derived_artifact_phase_evidence:" + "0" * 64),
                ("evidence_ref", "derived_independent_evidence:" + "0" * 64),
            ):
                changed = copy.deepcopy(valid)
                changed["independent_evidence"][field] = replacement
                with pytest.raises(ReceiptStoreError, match="independent evidence"):
                    redacted_derived_artifact_experiment_outcome(changed)
            changed_receipt = copy.deepcopy(stored)
            changed_receipt["outcome"]["independent_evidence"]["receipt_id"] = (
                "behavioral-" + "0" * 64
            )
            changed_receipt["outcome"]["independent_evidence"]["evidence_ref"] = stable_hash(
                "derived_independent_evidence",
                {
                    key: changed_receipt["outcome"]["independent_evidence"][key]
                    for key in (
                        "receipt_id", "plan_ref", "capture_ref", "candidate_id",
                        "artifact_ref", "phase_evidence_ref", "assertions_ref",
                        "verdict", "cleanup_verified",
                    )
                },
            )
            with pytest.raises(ReceiptStoreError, match="receipt identity mismatch"):
                BehavioralExecutionReceipt.from_dict(changed_receipt)
            assert len(harness.calls) == 13
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_operator_route_surfaces_uncertain_cleanup_without_report_authority(
    tmp_path, monkeypatch
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch, cleanup_status=500)
        try:
            response = await route.run_derived_artifact_experiment_endpoint(
                harness.request, _=True
            )
            assert response["verdict"] == "inconclusive"
            assert response["cleanup_verified"] is False
            assert response["orphaned_owned_state_possible"] is True
            assert response["cleanup_attention_required"] is True
            assert response["finding_authority"] is False
            assert response["promotion_authority"] is False
            stored = json.loads(next(
                (tmp_path / "production-receipts").glob("behavioral-*.json")
            ).read_text())
            assert stored["outcome"]["native_binding"]["binding_ref"] == response["native_binding_ref"]
            assert "owner@fixture.test" not in json.dumps(stored)
            assert "member@fixture.test" not in json.dumps(stored)
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_operator_route_cleanup_transport_error_persists_terminal_attention(
    tmp_path, monkeypatch
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch, cleanup_transport_error=True)
        try:
            with pytest.raises(HTTPException, match="experiment_runtime_failed"):
                await route.run_derived_artifact_experiment_endpoint(
                    harness.request, _=True
                )
            stored = json.loads(next(
                (tmp_path / "production-receipts").glob("behavioral-*.json")
            ).read_text())
            assert stored["state"] == "aborted"
            evidence = redacted_derived_artifact_cleanup_terminal_evidence(
                stored["terminal_evidence"]
            )
            assert evidence["cleanup_attempted"] is True
            assert evidence["cleanup_acknowledged"] is False
            assert evidence["orphaned_owned_state_possible"] is True
            assert evidence["cleanup_attention_required"] is True
            assert evidence["finding_authority"] is False
            assert evidence["promotion_authority"] is False
            assert len(harness.calls) == 9
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_changed_native_identity_binding_refuses_completed_receipt_replay(
    tmp_path, monkeypatch
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch)
        original_verify = route.verify_native_persona_accounts
        identity_checks = 0

        async def changed_on_replay(**kwargs):
            nonlocal identity_checks
            binding = await original_verify(**kwargs)
            identity_checks += 1
            if identity_checks == 3:
                return replace(
                    binding,
                    source_identity_body_hash="sha256:" + "0" * 64,
                )
            return binding

        monkeypatch.setattr(route, "verify_native_persona_accounts", changed_on_replay)
        try:
            await route.run_derived_artifact_experiment_endpoint(harness.request, _=True)
            with pytest.raises(HTTPException, match="experiment_receipt_mismatch"):
                await route.run_derived_artifact_experiment_endpoint(harness.request, _=True)
            assert identity_checks == 3
            assert len(harness.calls) == 15  # two fresh identity reads, no phase replay
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_account_identity_mismatch_stops_before_experiment_traffic(
    tmp_path, monkeypatch
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch, wrong_identity=True)
        try:
            with pytest.raises(HTTPException, match="native_account_identity_mismatch"):
                await route.run_derived_artifact_experiment_endpoint(
                    harness.request, _=True
                )
            assert harness.calls == [
                ("owner", "GET", harness.request.identity_url),
                ("member", "GET", harness.request.identity_url),
            ]
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_mid_run_account_swap_aborts_before_receipt_or_promotion(
    tmp_path, monkeypatch
):
    async def exercise():
        harness = await _harness(
            tmp_path, monkeypatch, independent=True,
            swap_after_cleanup=True,
        )
        try:
            with pytest.raises(HTTPException, match="experiment_runtime_failed"):
                await route.run_derived_artifact_experiment_endpoint(
                    harness.request, _=True
                )
            assert len(harness.calls) == 13
            assert harness.calls[-2:] == [
                ("owner", "GET", harness.request.identity_url),
                ("member", "GET", harness.request.identity_url),
            ]
            stored = json.loads(next(
                (tmp_path / "production-receipts").glob("behavioral-*.json")
            ).read_text())
            assert stored["state"] == "aborted"
            assert stored.get("outcome") is None
            assert stored["terminal_evidence"]["promotion_authority"] is False
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_profile_digest_or_credential_header_denies_before_target_traffic(
    tmp_path, monkeypatch
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch)
        try:
            bad_digest = harness.request.model_copy(
                update={"reviewed_profile_ref": "derived_experiment_profile:" + "0" * 64}
            )
            with pytest.raises(HTTPException, match="derived_experiment_request_invalid"):
                await route.run_derived_artifact_experiment_endpoint(bad_digest, _=True)
            assert harness.calls == []
            profile = harness.request.profile.model_copy(
                update={"member_headers": {"Authorization": "Bearer wrong"}}
            )
            harness.envelope.allowed_workflows.append(
                f"{route.DERIVED_ARTIFACT_WORKFLOW}:{profile.reference()}"
            )
            harness.envelope.sign()
            credential = harness.request.model_copy(update={
                "profile": profile, "reviewed_profile_ref": profile.reference()
            })
            with pytest.raises(HTTPException, match="profile_credential_or_control_header_denied"):
                await route.run_derived_artifact_experiment_endpoint(credential, _=True)
            assert harness.calls == []
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_canonical_promotion_requires_independent_evidence_and_post_capture_review(
    tmp_path, monkeypatch
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch, independent=True)
        try:
            missing_review = harness.request.model_copy(
                update={"promote_confirmed_effect": True}
            )
            with pytest.raises(HTTPException, match="derived_experiment_request_invalid"):
                await route.run_derived_artifact_experiment_endpoint(
                    missing_review, _=True
                )
            no_assertions = harness.request.profile.model_copy(
                update={"independent_assertions": None}
            )
            missing_evidence = harness.request.model_copy(update={
                "profile": no_assertions,
                "reviewed_profile_ref": no_assertions.reference(),
                "reviewed_profile_envelope_id": "f" * 32,
                "promote_confirmed_effect": True,
            })
            with pytest.raises(HTTPException, match="derived_experiment_request_invalid"):
                await route.run_derived_artifact_experiment_endpoint(
                    missing_evidence, _=True
                )
            assert harness.calls == []
            assert harness.loaded_with == []
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_report_experiment_replay_refuses_before_target_identity_reads(
    tmp_path, monkeypatch
):
    async def exercise():
        harness = await _harness(
            tmp_path, monkeypatch, vulnerable=False, independent=True
        )
        reviewed = copy.deepcopy(harness.envelope)
        reviewed.envelope_id = "f" * 32
        reviewed.allowed_workflows.append(
            f"{route.DERIVED_ARTIFACT_WORKFLOW}:"
            f"{harness.request.capture_ref}:{harness.request.reviewed_profile_ref}"
        )
        reviewed.sign()
        monkeypatch.setattr(
            route, "get_envelope",
            lambda envelope_id: {
                harness.envelope.envelope_id: harness.envelope,
                reviewed.envelope_id: reviewed,
            }.get(envelope_id),
        )
        request = harness.request.model_copy(update={
            "reviewed_profile_envelope_id": reviewed.envelope_id,
            "promote_confirmed_effect": True,
        })
        try:
            first = await route.run_derived_artifact_experiment_endpoint(
                request, _=True
            )
            assert first["verdict"] == "secure_revocation_honored"
            assert len(harness.calls) == 13
            with pytest.raises(HTTPException, match="experiment_authority_already_spent"):
                await route.run_derived_artifact_experiment_endpoint(
                    request, _=True
                )
            assert len(harness.calls) == 13
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_wrong_artifact_actor_or_expired_authority_refuses_before_target_traffic(
    tmp_path, monkeypatch
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch)
        try:
            wrong_artifact = harness.request.model_copy(update={
                "candidate_id": "artifact_lineage_candidate:" + "0" * 64,
            })
            with pytest.raises(HTTPException, match="native_capture_candidate_unavailable"):
                await route.run_derived_artifact_experiment_endpoint(
                    wrong_artifact, _=True
                )
            wrong_actor = harness.request.model_copy(update={
                "owner_persona_id": "member", "member_persona_id": "owner",
            })
            with pytest.raises(HTTPException):
                await route.run_derived_artifact_experiment_endpoint(wrong_actor, _=True)
            assert harness.calls == []
            harness.envelope.expires_at = 0
            harness.envelope.sign()
            with pytest.raises(HTTPException):
                await route.run_derived_artifact_experiment_endpoint(
                    harness.request, _=True
                )
            assert harness.calls == []
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_changed_profile_requires_its_own_signed_envelope_binding(
    tmp_path, monkeypatch
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch)
        try:
            changed_revoke = harness.request.profile.revoke.model_copy(
                update={"body": {"member": "different"}}
            )
            changed_profile = harness.request.profile.model_copy(
                update={"revoke": changed_revoke}
            )
            changed = harness.request.model_copy(update={
                "profile": changed_profile,
                "reviewed_profile_ref": changed_profile.reference(),
            })
            with pytest.raises(HTTPException, match="reviewed_profile_not_envelope_bound"):
                await route.run_derived_artifact_experiment_endpoint(changed, _=True)
            assert harness.loaded_with == []
            assert harness.calls == []
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_post_capture_review_envelope_runs_without_mutating_capture_authority(
    tmp_path, monkeypatch
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch)
        capture_envelope = harness.envelope
        request = harness.request
        capture_envelope.allowed_workflows.remove(
            f"{route.DERIVED_ARTIFACT_WORKFLOW}:{request.reviewed_profile_ref}"
        )
        capture_envelope.sign()
        review_envelope = copy.deepcopy(capture_envelope)
        review_envelope.envelope_id = "f" * 32
        review_envelope.allowed_workflows.extend([
            f"{route.DERIVED_ARTIFACT_WORKFLOW}:{request.reviewed_profile_ref}",
            f"{route.DERIVED_ARTIFACT_WORKFLOW}:{request.capture_ref}:"
            f"{request.reviewed_profile_ref}",
        ])
        review_envelope.sign()
        monkeypatch.setattr(route, "get_envelope", lambda envelope_id: {
            capture_envelope.envelope_id: capture_envelope,
            review_envelope.envelope_id: review_envelope,
        }.get(envelope_id))
        reviewed_request = request.model_copy(update={
            "reviewed_profile_envelope_id": review_envelope.envelope_id,
        })
        try:
            response = await route.run_derived_artifact_experiment_endpoint(
                reviewed_request, _=True
            )
            assert response["verdict"] == "vulnerable_stale_artifact_effect"
            assert response["cleanup_verified"] is True
            assert len(harness.calls) == 13
            assert harness.loaded_with[0]["expected_envelope_signature"] == (
                capture_envelope.attestation_signature
            )
            assert review_envelope.attestation_signature != capture_envelope.attestation_signature
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_reviewed_json_account_identity_runs_through_exact_native_sessions(
    tmp_path, monkeypatch
):
    async def exercise():
        harness = await _harness(
            tmp_path, monkeypatch, json_identity=True, independent=True,
            volatile_identity=True,
        )
        capture_envelope = harness.envelope
        request = harness.request
        review_envelope = copy.deepcopy(capture_envelope)
        review_envelope.envelope_id = "f" * 32
        review_envelope.allowed_workflows.append(
            f"{route.DERIVED_ARTIFACT_WORKFLOW}:{request.capture_ref}:"
            f"{request.reviewed_profile_ref}"
        )
        review_envelope.sign()
        monkeypatch.setattr(route, "get_envelope", lambda envelope_id: {
            capture_envelope.envelope_id: capture_envelope,
            review_envelope.envelope_id: review_envelope,
        }.get(envelope_id))
        reviewed_request = request.model_copy(update={
            "reviewed_profile_envelope_id": review_envelope.envelope_id,
        })
        try:
            response = await route.run_derived_artifact_experiment_endpoint(
                reviewed_request, _=True
            )
            assert response["verdict"] == "vulnerable_stale_artifact_effect"
            assert response["cleanup_verified"] is True
            assert harness.calls[:2] == [
                ("owner", "GET", request.identity_url),
                ("member", "GET", request.identity_url),
            ]
            assert len(harness.calls) == 13
            changed_profile = request.profile.model_copy(update={
                "identity_email_pointer": "/account/alternate",
            })
            changed_request = reviewed_request.model_copy(update={
                "profile": changed_profile,
            })
            with pytest.raises(HTTPException, match="derived_experiment_request_invalid"):
                await route.run_derived_artifact_experiment_endpoint(
                    changed_request, _=True
                )
            assert len(harness.calls) == 13
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


@pytest.mark.parametrize("change", [
    "capture_ref", "profile_ref", "accounts", "origin", "researcher", "signature",
])
def test_post_capture_review_mismatch_denied_before_target_traffic(
    tmp_path, monkeypatch, change
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch)
        capture_envelope = harness.envelope
        request = harness.request
        capture_envelope.allowed_workflows.remove(
            f"{route.DERIVED_ARTIFACT_WORKFLOW}:{request.reviewed_profile_ref}"
        )
        capture_envelope.sign()
        review_envelope = copy.deepcopy(capture_envelope)
        review_envelope.envelope_id = "f" * 32
        review_envelope.allowed_workflows.extend([
            f"{route.DERIVED_ARTIFACT_WORKFLOW}:{request.reviewed_profile_ref}",
            f"{route.DERIVED_ARTIFACT_WORKFLOW}:{request.capture_ref}:"
            f"{request.reviewed_profile_ref}",
        ])
        review_envelope.sign()
        reviewed_request = request.model_copy(update={
            "reviewed_profile_envelope_id": review_envelope.envelope_id,
        })
        if change == "capture_ref":
            reviewed_request = reviewed_request.model_copy(update={
                "capture_ref": "native_ordered_capture:" + "0" * 64,
            })
        elif change == "profile_ref":
            review_envelope.allowed_workflows.remove(
                f"{route.DERIVED_ARTIFACT_WORKFLOW}:{request.reviewed_profile_ref}"
            )
            review_envelope.sign()
        elif change == "accounts":
            review_envelope.provisioned_persona_ids_by_origin[request.target_origin] = [
                "owner", "other"
            ]
            review_envelope.sign()
        elif change == "origin":
            review_envelope.authorized_origins.append("https://other.example")
            review_envelope.sign()
        elif change == "researcher":
            review_envelope.researcher_identity = "different researcher"
            review_envelope.sign()
        else:
            review_envelope.attestation_signature = "0" * 64
        monkeypatch.setattr(route, "get_envelope", lambda envelope_id: {
            capture_envelope.envelope_id: capture_envelope,
            review_envelope.envelope_id: review_envelope,
        }.get(envelope_id))
        try:
            with pytest.raises(HTTPException):
                await route.run_derived_artifact_experiment_endpoint(
                    reviewed_request, _=True
                )
            assert harness.calls == []
            assert harness.loaded_with == []
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_lab_hostname_must_resolve_only_to_loopback(monkeypatch):
    def addresses(*values):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (value, 0))
            for value in values
        ]

    monkeypatch.setattr(
        route.socket, "getaddrinfo", lambda *_args, **_kwargs: addresses("127.0.0.1")
    )
    assert route._controlled_origin("https://app.sentinel-lab.test")
    monkeypatch.setattr(
        route.socket, "getaddrinfo",
        lambda *_args, **_kwargs: addresses("127.0.0.1", "192.0.2.8"),
    )
    assert not route._controlled_origin("https://app.sentinel-lab.test")
    monkeypatch.setattr(
        route.socket, "getaddrinfo",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(socket.gaierror()),
    )
    assert not route._controlled_origin("https://app.sentinel-lab.test")


def test_out_of_scope_or_unbudgeted_profile_denies_before_identity_probe(
    tmp_path, monkeypatch
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch)
        try:
            action = harness.request.profile.revoke.model_copy(
                update={"url": "https://other.example/workspaces/1"}
            )
            profile = harness.request.profile.model_copy(update={"revoke": action})
            harness.envelope.allowed_workflows.append(
                f"{route.DERIVED_ARTIFACT_WORKFLOW}:{profile.reference()}"
            )
            harness.envelope.sign()
            outside = harness.request.model_copy(update={
                "profile": profile, "reviewed_profile_ref": profile.reference()
            })
            with pytest.raises(HTTPException, match="derived_experiment_profile_scope_invalid"):
                await route.run_derived_artifact_experiment_endpoint(outside, _=True)
            assert harness.calls == []

            action = harness.request.profile.revoke.model_copy(update={"method": "POST"})
            profile = harness.request.profile.model_copy(update={"revoke": action})
            harness.envelope.allowed_workflows.append(
                f"{route.DERIVED_ARTIFACT_WORKFLOW}:{profile.reference()}"
            )
            harness.envelope.sign()
            unbudgeted = harness.request.model_copy(update={
                "profile": profile, "reviewed_profile_ref": profile.reference()
            })
            with pytest.raises(HTTPException, match="experiment_preflight_policy_denied"):
                await route.run_derived_artifact_experiment_endpoint(unbudgeted, _=True)
            assert harness.calls == []
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_external_origin_cannot_use_controlled_lab_caller(tmp_path, monkeypatch):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch)
        try:
            external = harness.request.model_copy(update={
                "target_origin": "https://program.example",
                "identity_url": "https://program.example/settings",
            })
            with pytest.raises(HTTPException, match="derived_experiment_request_invalid"):
                await route.run_derived_artifact_experiment_endpoint(external, _=True)
            assert harness.loaded_with == []
            assert harness.calls == []
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_identity_endpoint_must_be_fixed_settings_page(tmp_path, monkeypatch):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch)
        try:
            reflected = harness.request.model_copy(update={
                "identity_url": harness.request.target_origin + "/echo?email=owner@fixture.test",
            })
            with pytest.raises(HTTPException, match="derived_experiment_request_invalid"):
                await route.run_derived_artifact_experiment_endpoint(reflected, _=True)
            assert harness.loaded_with == []
            assert harness.calls == []
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_durable_outcome_rejects_unverified_provenance_root():
    outcome = {
        "kind": "derived_artifact_experiment",
        "status": "completed",
        "plan_ref": "derived_artifact_experiment_plan:" + "a" * 64,
        "artifact_ref": "derived_artifact:" + "b" * 64,
        "owned_resource_ref": "owned_resource:" + "c" * 64,
        "resource_binding_ref": "derived_resource_bindings:" + "d" * 64,
        "verdict": "inconclusive",
        "baseline_valid": False,
        "direct_control_precondition_valid": False,
        "revocation_observed": False,
        "stale_effect_observed": False,
        "direct_control_denied": False,
        "cleanup_verified": False,
        "finding_authority": False,
        "promotion_authority": False,
        "provenance_root": "raw-session-secret",
    }
    with pytest.raises(ReceiptStoreError, match="provenance root"):
        redacted_derived_artifact_experiment_outcome(outcome)


def test_durable_receipt_rejects_forged_phase_flags_and_changed_native_binding(
    tmp_path, monkeypatch
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch)
        try:
            await route.run_derived_artifact_experiment_endpoint(harness.request, _=True)
            stored = json.loads(next(
                (tmp_path / "production-receipts").glob("behavioral-*.json")
            ).read_text())
            valid = stored["outcome"]
            assert redacted_derived_artifact_experiment_outcome(valid) == valid

            wrong_cleanup = copy.deepcopy(valid)
            wrong_cleanup["phase_evidence"]["steps"][6]["status"] = 500
            wrong_cleanup["phase_evidence"]["evidence_ref"] = stable_hash(
                "derived_artifact_phase_evidence",
                {"schema_version": 2, "steps": wrong_cleanup["phase_evidence"]["steps"]},
            )
            with pytest.raises(ReceiptStoreError, match="cleanup phase|verdict phases"):
                redacted_derived_artifact_experiment_outcome(wrong_cleanup)

            for index, status in ((5, 404), (8, 200)):
                wrong_owner = copy.deepcopy(valid)
                wrong_owner["phase_evidence"]["steps"][index]["status"] = status
                wrong_owner["phase_evidence"]["evidence_ref"] = stable_hash(
                    "derived_artifact_phase_evidence",
                    {"schema_version": 2, "steps": wrong_owner["phase_evidence"]["steps"]},
                )
                with pytest.raises(ReceiptStoreError, match="cleanup phase|verdict phases"):
                    redacted_derived_artifact_experiment_outcome(wrong_owner)

            wrong_attention = copy.deepcopy(valid)
            wrong_attention["verdict"] = "inconclusive"
            wrong_attention["cleanup_verified"] = False
            with pytest.raises(ReceiptStoreError, match="cleanup attention"):
                redacted_derived_artifact_experiment_outcome(wrong_attention)

            changed_binding = copy.deepcopy(valid)
            changed_binding["native_binding"]["source_session_ref"] = (
                "native_session:" + "0" * 64
            )
            with pytest.raises(ReceiptStoreError, match="native binding"):
                redacted_derived_artifact_experiment_outcome(changed_binding)

            raw_response = copy.deepcopy(valid)
            raw_response["phase_evidence"]["steps"][3]["response_body"] = "secret"
            with pytest.raises(ReceiptStoreError, match="phase evidence"):
                redacted_derived_artifact_experiment_outcome(raw_response)
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_terminal_cleanup_evidence_rejects_false_attention_and_bad_digest(
    tmp_path, monkeypatch
):
    async def exercise():
        harness = await _harness(tmp_path, monkeypatch, cleanup_transport_error=True)
        try:
            with pytest.raises(HTTPException, match="experiment_runtime_failed"):
                await route.run_derived_artifact_experiment_endpoint(harness.request, _=True)
            stored = json.loads(next(
                (tmp_path / "production-receipts").glob("behavioral-*.json")
            ).read_text())
            evidence = stored["terminal_evidence"]
            wrong_attention = copy.deepcopy(evidence)
            wrong_attention["cleanup_attention_required"] = False
            wrong_attention["terminal_evidence_ref"] = stable_hash(
                "derived_artifact_cleanup_terminal",
                {key: value for key, value in wrong_attention.items()
                 if key != "terminal_evidence_ref"},
            )
            with pytest.raises(ReceiptStoreError, match="terminal evidence"):
                redacted_derived_artifact_cleanup_terminal_evidence(wrong_attention)
            wrong_digest = copy.deepcopy(evidence)
            wrong_digest["cleanup_attempted"] = False
            with pytest.raises(ReceiptStoreError, match="terminal evidence"):
                redacted_derived_artifact_cleanup_terminal_evidence(wrong_digest)
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())
