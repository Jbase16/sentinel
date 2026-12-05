"""A private nine-phase witness is required for canonical artifact admission."""

from __future__ import annotations

import asyncio
import copy
import json
from dataclasses import replace

import pytest

from core.base.config import SentinelConfig, StorageConfig
from core.behavior.derived_artifact_experiment import DERIVED_ARTIFACT_WORKFLOW
from core.behavior.derived_artifact_canonical_evidence import (
    DerivedArtifactCanonicalEvidence,
    DerivedArtifactCanonicalEvidenceError,
    _root,
)
from core.behavior.derived_artifact_independent_evidence import DerivedArtifactPhaseRecorder
from core.behavior.derived_artifact_promotion import (
    DerivedArtifactPromotionDenied,
    DerivedArtifactPromotionService,
)
from core.behavior.derived_artifact_reproduction import (
    DerivedArtifactReproductionDenied,
    DerivedArtifactReproductionTemplate,
)
from core.behavior.normalize import stable_hash
from core.epistemic.ledger import EvidenceLedger
from core.reporting.submission_candidate import (
    build_submission_candidate, render_submission_candidate,
)
from core.safety.provenance import ProvenanceSink
from core.verify.workbench import CandidateWorkbenchStore
from tests.benchmarks.test_derived_artifact_experiment import (
    _bounty_safe_reversible_profile, _prepared_experiment,
)
from tests.unit.test_derived_artifact_independent_evidence import _assertions


def _native_binding(plan):
    material = {
        "schema_version": 1,
        "source_persona_ref": stable_hash("world", plan.owner_persona_id),
        "peer_persona_ref": stable_hash("world", plan.member_persona_id),
        "source_session_ref": stable_hash("native_session", "owner-test-session"),
        "peer_session_ref": stable_hash("native_session", "member-test-session"),
        "source_identity_body_hash": "sha256:" + "a" * 64,
        "peer_identity_body_hash": "sha256:" + "b" * 64,
        "identity_url_ref": stable_hash("native_identity_url", plan.target_origin + "/settings"),
        "capture_ref": stable_hash("native_ordered_capture", plan.capture_digest),
    }
    return {**material, "binding_ref": stable_hash("derived_native_binding", material)}


async def _run(tmp_path, *, vulnerable):
    twin, client, setup, original, envelope, lineage, calls, marker, handle = (
        await _prepared_experiment(tmp_path, vulnerable=vulnerable)
    )
    profile_ref = stable_hash("derived_experiment_profile", {"fixture": "revocation"})
    capture_ref = stable_hash("native_ordered_capture", lineage.capture_digest)
    envelope.allowed_workflows = [
        DERIVED_ARTIFACT_WORKFLOW,
        f"{DERIVED_ARTIFACT_WORKFLOW}:{profile_ref}",
        f"{DERIVED_ARTIFACT_WORKFLOW}:{capture_ref}:{profile_ref}",
    ]
    envelope.sign()
    runner, plan = _bounty_safe_reversible_profile(
        original, runner=setup, envelope=envelope, ledger=lineage,
    )
    provenance = ProvenanceSink()
    for route in runner.executors.values():
        route.executor.provenance = provenance
    discovery = tuple(lineage._records[item.source_ref] for item in lineage.observations)
    recorder = DerivedArtifactPhaseRecorder(discovery)
    for persona, route in runner.executors.items():
        route.executor.raw_send = recorder.wrap(route.executor.raw_send, persona_id=persona)
    recorder.start(plan, _assertions(plan))
    native_binding = _native_binding(plan)

    async def stable_test_identity():
        from core.behavior.native_account_binding import NativePersonaAccountBinding

        return NativePersonaAccountBinding(
            plan.owner_persona_id, plan.member_persona_id,
            plan.target_origin + "/settings",
            native_binding["source_identity_body_hash"],
            native_binding["peer_identity_body_hash"],
        )

    result = await runner.run(
        plan, envelope=envelope, ledger=lineage,
        native_binding=native_binding,
        native_identity_recheck=stable_test_identity,
        phase_recorder=recorder,
    )
    config = SentinelConfig(storage=StorageConfig(base_dir=tmp_path / "canonical"))
    canonical = EvidenceLedger(config, receipt_store=runner.receipts)
    service = DerivedArtifactPromotionService(canonical, runner.receipts)
    return {
        "client": client, "twin": twin, "plan": plan, "envelope": envelope,
        "profile_ref": profile_ref, "result": result, "recorder": recorder,
        "canonical": canonical, "config": config, "receipts": runner.receipts,
        "service": service, "calls": calls, "marker": marker, "handle": handle,
    }


def _promote(source, *, session_id="derived-artifact-owned-session", **changes):
    arguments = {
        "plan": source["plan"],
        "recorder": source["recorder"],
        "receipt_id": source["result"].receipt.receipt_id,
        "completed_receipt": source["result"].receipt,
        "assessment_session_id": session_id,
        "reviewed_envelope": source["envelope"],
        "reviewed_profile_ref": source["profile_ref"],
    }
    arguments.update(changes)
    return source["service"].promote(**arguments)


def _reviewed_template(source):
    prefix = source["twin"].route_prefix
    return DerivedArtifactReproductionTemplate.from_mapping({
        "schema_version": 1,
        "baseline": {
            "method": "GET", "route_template": f"{prefix}/exports/{{DERIVED_HANDLE}}",
        },
        "direct_control": {
            "method": "GET", "route_template": (
                f"{prefix}/workspaces/{{OWNED_RESOURCE_ID}}/private-note"
            ),
        },
        "revoke": {
            "method": "PATCH", "route_template": (
                f"{prefix}/workspaces/{{OWNED_RESOURCE_ID}}/members/{{MEMBER_ID}}"
            ),
        },
        "stale_read": {
            "method": "GET", "route_template": f"{prefix}/exports/{{DERIVED_HANDLE}}",
        },
        "cleanup": {
            "method": "PATCH", "route_template": f"{prefix}/workspaces/{{OWNED_RESOURCE_ID}}",
        },
    })


def test_vulnerable_owned_effect_becomes_one_redacted_draft(tmp_path):
    async def exercise():
        source = await _run(tmp_path, vulnerable=True)
        try:
            observation, finding = _promote(source)
            assert len(source["calls"]) == 9
            assert finding.metadata["finding_class"] == "derived_artifact_stale_effect_v1"
            assert finding.confirmation_level == "confirmed"
            assert source["result"].receipt.outcome["finding_authority"] is False
            assert source["result"].receipt.outcome["promotion_authority"] is False
            assert _promote(source) == (observation, finding)
            evidence = DerivedArtifactCanonicalEvidence.from_json_bytes(
                source["canonical"].cas.load(observation.blob_hash)
            )
            with pytest.raises(DerivedArtifactCanonicalEvidenceError):
                source["canonical"].admit_derived_artifact_finding(
                    evidence=evidence, plan=source["plan"], recorder=None,
                )

            restored = EvidenceLedger(source["config"], receipt_store=source["receipts"])
            read_model = restored.session_read_model("derived-artifact-owned-session")
            assert len(read_model.findings) == 1
            workbench_store = CandidateWorkbenchStore(
                tmp_path / "workbenches", receipt_store=source["receipts"],
                config=source["config"],
            )
            workbench = workbench_store.open(read_model, finding_id=finding.id)
            draft = build_submission_candidate(
                read_model, workbench_id=workbench.workbench_id,
                workbench_store=workbench_store,
            )
            rendered = render_submission_candidate(draft)
            assert draft.reproduction_kind == "evidence_attestation"
            assert draft.steps == ()
            assert draft.attestation["kind"] == "derived_artifact_stale_effect_attestation"
            assert draft.attestation["observed_constraints"] == evidence.observed_constraints
            report_axes = draft.attestation["observed_constraints"]["axes"]
            assert report_axes["revocation"]["state"] == "effect_tested"
            assert report_axes["audience"]["state"] == "issue_context"
            assert all(report_axes[name]["state"] == "unknown" for name in (
                "issuer", "tenant", "lifetime", "use_count",
            ))
            assert "Issue and use context do not establish enforced restrictions" in (
                draft.attestation["constraint_coverage_note"]
            )
            assert draft.attestation["observed_phase_statuses"][3] == 200
            assert draft.attestation["cleanup"]["owner_direct_readable_before_cleanup"] is True
            assert draft.attestation["cleanup"]["owner_direct_denied_after_cleanup"] is True
            assert "Reviewer Validation with Fresh Owned Objects" in rendered.markdown
            assert "previously captured artifact read" in rendered.markdown
            assert "Account A can still read the owned resource" in rendered.markdown
            assert "Account A's direct resource read are denied" in rendered.markdown
            assert "private document" not in rendered.markdown
            assert "export handle" not in rendered.markdown
            assert "broader impact were not tested" in rendered.markdown
            assert "revocation failure in derived artifact access" in rendered.markdown
            public = json.dumps({"draft": draft.to_dict(), "render": rendered.to_dict()})
            assert source["marker"] not in public
            assert source["handle"] not in public
            assert source["plan"].owned_resource not in public
            assert all(account.bearer not in public for account in source["twin"].accounts.values())
            assert source["plan"].member_email not in public
        finally:
            await source["client"].aclose()

    asyncio.run(exercise())


def test_reviewed_routes_are_bound_to_canonical_evidence_and_report(tmp_path):
    async def exercise():
        source = await _run(tmp_path, vulnerable=True)
        try:
            template = _reviewed_template(source)
            observation, finding = _promote(
                source, reproduction_template=template,
            )
            evidence = DerivedArtifactCanonicalEvidence.from_json_bytes(
                source["canonical"].cas.load(observation.blob_hash)
            )
            assert evidence.to_dict()["schema_version"] == 4
            assert evidence.observed_constraints == source["result"].receipt.outcome["observed_constraints"]
            assert evidence.reviewed_profile_ref == source["profile_ref"]
            assert evidence.reproduction_template == template
            restored = EvidenceLedger(source["config"], receipt_store=source["receipts"])
            read_model = restored.session_read_model("derived-artifact-owned-session")
            workbenches = CandidateWorkbenchStore(
                tmp_path / "template-workbenches", receipt_store=source["receipts"],
                config=source["config"],
            )
            workbench = workbenches.open(read_model, finding_id=finding.id)
            draft = build_submission_candidate(
                read_model, workbench_id=workbench.workbench_id,
                workbench_store=workbenches,
            )
            rendered = render_submission_candidate(draft)
            assert draft.reproduction_kind == "evidence_attestation"
            assert draft.steps == ()
            assert draft.attestation["reproduction_template"] == template.to_dict()
            assert "As A, repeat the same direct read and confirm it is denied" in rendered.markdown
            for phase in ("baseline", "direct_control", "revoke", "stale_read", "cleanup"):
                item = getattr(template, phase)
                assert f"{item.method} {item.route_template}" in rendered.markdown
            public = json.dumps({"draft": draft.to_dict(), "report": rendered.to_dict()})
            assert source["marker"] not in public
            assert source["handle"] not in public
            assert source["plan"].member_handle not in public
            assert source["plan"].owned_resource not in public
            assert all(account.bearer not in public for account in source["twin"].accounts.values())
            assert len(source["calls"]) == 9
        finally:
            await source["client"].aclose()

    asyncio.run(exercise())


@pytest.mark.parametrize("with_template", [False, True])
def test_constraint_evidence_is_receipt_bound_and_legacy_roots_still_parse(
    tmp_path, with_template
):
    async def exercise():
        source = await _run(tmp_path, vulnerable=True)
        try:
            template = _reviewed_template(source) if with_template else None
            observation, _ = _promote(source, reproduction_template=template)
            evidence = DerivedArtifactCanonicalEvidence.from_json_bytes(
                source["canonical"].cas.load(observation.blob_hash)
            )
            assert evidence.to_dict()["schema_version"] == (
                4 if with_template else 3
            )
            forged = copy.deepcopy(evidence.to_dict())
            forged["observed_constraints"]["axes"]["resource"]["value_ref"] = (
                stable_hash("owned_resource", "different")
            )
            forged["observed_constraints"]["evidence_ref"] = stable_hash(
                "observed_capability_constraints",
                forged["observed_constraints"]["axes"],
            )
            with pytest.raises(DerivedArtifactCanonicalEvidenceError, match="root"):
                DerivedArtifactCanonicalEvidence.from_mapping(forged)
            forged["evidence_root"] = _root({
                key: value for key, value in forged.items()
                if key != "evidence_root"
            })
            changed = DerivedArtifactCanonicalEvidence.from_mapping(forged)
            with pytest.raises(DerivedArtifactCanonicalEvidenceError, match="receipt"):
                changed.verify_receipt(source["result"].receipt)

            historical = copy.deepcopy(evidence.to_dict())
            del historical["observed_constraints"]
            historical["schema_version"] = 2 if with_template else 1
            historical["evidence_root"] = _root({
                key: value for key, value in historical.items()
                if key != "evidence_root"
            })
            legacy = DerivedArtifactCanonicalEvidence.from_mapping(historical)
            assert legacy.to_dict() == historical
            with pytest.raises(DerivedArtifactCanonicalEvidenceError, match="receipt"):
                legacy.verify_receipt(source["result"].receipt)
        finally:
            await source["client"].aclose()

    asyncio.run(exercise())


@pytest.mark.parametrize("change", [
    ("revoke", "method", "POST"),
    ("direct_control", "route_template", "/api/wrong/{OWNED_RESOURCE_ID}"),
    ("baseline", "route_template", "/api/exports/raw-handle"),
    ("cleanup", "route_template", "/api/documents/{OWNED_RESOURCE_ID}"),
])
def test_unmatched_reviewed_routes_cannot_be_promoted(tmp_path, change):
    async def exercise():
        source = await _run(tmp_path, vulnerable=True)
        try:
            payload = _reviewed_template(source).to_dict()
            phase, field, value = change
            payload[phase][field] = value
            template = DerivedArtifactReproductionTemplate.from_mapping(payload)
            with pytest.raises(
                DerivedArtifactPromotionDenied,
                match="derived artifact evidence is invalid or unavailable",
            ):
                _promote(source, reproduction_template=template)
            assert source["canonical"].session_read_model(
                "derived-artifact-owned-session"
            ).findings == ()
            assert len(source["calls"]) == 9
        finally:
            await source["client"].aclose()

    asyncio.run(exercise())


def test_private_handle_and_marker_cannot_be_retained_as_route_text(tmp_path):
    async def exercise():
        source = await _run(tmp_path, vulnerable=True)
        try:
            for raw in (source["handle"], source["marker"]):
                payload = _reviewed_template(source).to_dict()
                payload["baseline"]["route_template"] = (
                    source["twin"].route_prefix + "/exports/" + raw
                )
                try:
                    template = DerivedArtifactReproductionTemplate.from_mapping(payload)
                except DerivedArtifactReproductionDenied:
                    continue
                with pytest.raises(
                    DerivedArtifactPromotionDenied,
                    match="derived artifact evidence is invalid or unavailable",
                ):
                    _promote(source, reproduction_template=template)
            assert source["canonical"].session_read_model(
                "derived-artifact-owned-session"
            ).findings == ()
        finally:
            await source["client"].aclose()

    asyncio.run(exercise())


def test_secure_twin_cannot_be_promoted(tmp_path):
    async def exercise():
        source = await _run(tmp_path, vulnerable=False)
        try:
            with pytest.raises(DerivedArtifactPromotionDenied, match="not_confirmed_stale_effect"):
                _promote(source)
            assert source["canonical"].session_read_model("derived-artifact-owned-session").findings == ()
            assert len(source["calls"]) == 9
        finally:
            await source["client"].aclose()

    asyncio.run(exercise())


def test_changed_durable_receipt_and_private_witness_are_refused(tmp_path):
    async def exercise():
        source = await _run(tmp_path, vulnerable=True)
        try:
            receipt = source["result"].receipt
            path = source["receipts"]._path(receipt.fingerprint)
            changed = receipt.to_dict()
            changed["outcome"]["provenance_root"] = "0" * 64
            path.write_text(json.dumps(changed), encoding="utf-8")
            with pytest.raises(DerivedArtifactPromotionDenied, match="changed after execution"):
                _promote(source)
            path.write_text(json.dumps(receipt.to_dict()), encoding="utf-8")
            source["recorder"]._observations.pop()
            with pytest.raises(DerivedArtifactPromotionDenied, match="invalid or unavailable"):
                _promote(source)
            assert source["canonical"].session_read_model("derived-artifact-owned-session").findings == ()
        finally:
            await source["client"].aclose()

    asyncio.run(exercise())


def test_changed_receipt_after_promotion_refuses_restore_and_draft(tmp_path):
    async def exercise():
        source = await _run(tmp_path, vulnerable=True)
        try:
            _observation, finding = _promote(source)
            read_model = source["canonical"].session_read_model(
                "derived-artifact-owned-session"
            )
            workbench_store = CandidateWorkbenchStore(
                tmp_path / "workbenches", receipt_store=source["receipts"],
                config=source["config"],
            )
            workbench = workbench_store.open(read_model, finding_id=finding.id)
            receipt = source["result"].receipt
            changed = receipt.to_dict()
            changed["outcome"]["provenance_root"] = "0" * 64
            source["receipts"]._path(receipt.fingerprint).write_text(
                json.dumps(changed), encoding="utf-8"
            )
            with pytest.raises(ValueError, match="derived artifact active proof is invalid"):
                EvidenceLedger(source["config"], receipt_store=source["receipts"])
            with pytest.raises(ValueError, match="attestation is not eligible"):
                build_submission_candidate(
                    read_model, workbench_id=workbench.workbench_id,
                    workbench_store=workbench_store,
                )
        finally:
            await source["client"].aclose()

    asyncio.run(exercise())


def test_changed_reviewed_profile_envelope_and_target_are_refused(tmp_path):
    async def exercise():
        source = await _run(tmp_path, vulnerable=True)
        try:
            other_profile = stable_hash("derived_experiment_profile", {"fixture": "other"})
            with pytest.raises(DerivedArtifactPromotionDenied, match="authority no longer matches"):
                _promote(source, reviewed_profile_ref=other_profile)
            source["envelope"].allowed_workflows = [DERIVED_ARTIFACT_WORKFLOW]
            source["envelope"].sign()
            with pytest.raises(DerivedArtifactPromotionDenied, match="authority no longer matches"):
                _promote(source)
            with pytest.raises(DerivedArtifactPromotionDenied, match="promotion context is invalid"):
                _promote(source, plan=replace(source["plan"], target_origin="https://example.com"))
            assert source["canonical"].session_read_model("derived-artifact-owned-session").findings == ()
        finally:
            await source["client"].aclose()

    asyncio.run(exercise())
