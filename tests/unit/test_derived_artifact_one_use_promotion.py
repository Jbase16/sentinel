"""A one-use finding needs the exact private ten-phase replay witness."""

from __future__ import annotations

import copy
import json

import pytest

from core.base.config import SentinelConfig, StorageConfig
from core.behavior.derived_artifact_one_use import (
    ONE_USE_ARTIFACT_WORKFLOW,
    compile_one_use_artifact_experiment,
)
from core.behavior.derived_artifact_one_use_canonical_evidence import (
    OneUseCanonicalEvidence,
    OneUseCanonicalEvidenceError,
)
from core.behavior.derived_artifact_one_use_independent_evidence import (
    OneUsePhaseRecorder,
)
from core.behavior.derived_artifact_one_use_promotion import (
    OneUsePromotionDenied,
    OneUsePromotionService,
)
from core.behavior.native_account_binding import NativePersonaAccountBinding
from core.behavior.normalize import stable_hash
from core.epistemic.ledger import EvidenceLedger
from core.reporting.submission_candidate import (
    build_submission_candidate, render_submission_candidate,
)
from core.safety.provenance import ProvenanceSink
from core.verify.workbench import CandidateWorkbenchStore
from tests.benchmarks.test_derived_artifact_one_use import _prepared_one_use


def _native_binding(plan):
    material = {
        "schema_version": 1,
        "source_persona_ref": stable_hash("world", plan.owner_persona_id),
        "peer_persona_ref": stable_hash("world", plan.member_persona_id),
        "source_session_ref": stable_hash("native_session", "owner-test-session"),
        "peer_session_ref": stable_hash("native_session", "member-test-session"),
        "source_identity_body_hash": "sha256:" + "a" * 64,
        "peer_identity_body_hash": "sha256:" + "b" * 64,
        "identity_url_ref": stable_hash(
            "native_identity_url", plan.target_origin + "/settings",
        ),
        "capture_ref": stable_hash("native_ordered_capture", plan.capture_digest),
    }
    return {**material, "binding_ref": stable_hash("derived_native_binding", material)}


async def _run(tmp_path, *, vulnerable: bool):
    twin, client, runner, original, lineage, envelope, calls, kwargs = (
        await _prepared_one_use(tmp_path, vulnerable=vulnerable)
    )
    try:
        profile_ref = stable_hash("derived_one_use_profile", {"fixture": "one-use"})
        capture_ref = stable_hash("native_ordered_capture", lineage.capture_digest)
        envelope.allowed_workflows = [
            ONE_USE_ARTIFACT_WORKFLOW,
            f"{ONE_USE_ARTIFACT_WORKFLOW}:{profile_ref}",
            f"{ONE_USE_ARTIFACT_WORKFLOW}:{capture_ref}:{profile_ref}",
        ]
        envelope.sign()
        kwargs["envelope"] = envelope
        plan = compile_one_use_artifact_experiment(lineage, original.candidate, **kwargs)
        recorder = OneUsePhaseRecorder(tuple(
            lineage._record(item.source_ref) for item in lineage.observations
        ))
        for persona, route in runner.executors.items():
            route.executor.raw_send = recorder.wrap(
                route.executor.raw_send, persona_id=persona,
            )
        recorder.start(plan)
        provenance = ProvenanceSink()
        for route in runner.executors.values():
            route.executor.provenance = provenance
        binding = _native_binding(plan)

        async def stable_identity():
            return NativePersonaAccountBinding(
                plan.owner_persona_id, plan.member_persona_id,
                plan.target_origin + "/settings",
                binding["source_identity_body_hash"],
                binding["peer_identity_body_hash"],
            )

        result = await runner.run(
            plan, envelope=envelope, ledger=lineage,
            native_binding=binding, native_identity_recheck=stable_identity,
            phase_recorder=recorder,
        )
        config = SentinelConfig(storage=StorageConfig(base_dir=tmp_path / "canonical"))
        canonical = EvidenceLedger(config, receipt_store=runner.receipts)
        service = OneUsePromotionService(canonical, runner.receipts)
        return {
            "client": client, "twin": twin, "plan": plan,
            "envelope": envelope, "recorder": recorder,
            "profile_ref": profile_ref, "result": result,
            "canonical": canonical, "config": config,
            "receipts": runner.receipts, "service": service,
            "calls": calls,
        }
    except BaseException:
        await client.aclose()
        raise


def _promote(source, **changes):
    kwargs = {
        "plan": source["plan"],
        "recorder": source["recorder"],
        "receipt_id": source["result"].receipt.receipt_id,
        "completed_receipt": source["result"].receipt,
        "assessment_session_id": "one-use-owned-session",
        "reviewed_envelope": source["envelope"],
        "reviewed_profile_ref": source["profile_ref"],
    }
    kwargs.update(changes)
    return source["service"].promote(**kwargs)


@pytest.mark.asyncio
async def test_vulnerable_replay_promotes_once_and_survives_restore_without_raw_values(tmp_path):
    source = await _run(tmp_path, vulnerable=True)
    try:
        observation, finding = _promote(source)
        assert len(source["calls"]) == 10
        assert finding.metadata["finding_class"] == "derived_artifact_one_use_replay_v1"
        assert finding.confirmation_level == "confirmed"
        assert _promote(source) == (observation, finding)
        evidence_bytes = source["canonical"].cas.load(observation.blob_hash)
        evidence = OneUseCanonicalEvidence.from_json_bytes(evidence_bytes)
        assert evidence.to_dict()["schema_version"] == 1
        assert evidence.captured_first_use_ref == source["plan"].captured_first_use_ref
        assert evidence.observed_constraints == source["result"].receipt.outcome[
            "observed_constraints"
        ]
        axes = evidence.observed_constraints["axes"]
        assert axes["audience"] == {
            "state": "issue_context",
            "source_ref": source["plan"].candidate.producer_source_ref,
            "value_ref": source["plan"].member_email_ref,
        }
        assert axes["operation"]["value_ref"] == stable_hash(
            "derived_one_use_operation", {
                "method": source["plan"].replay.method,
                "url": source["plan"].replay.url,
            },
        )
        assert axes["operation"]["value_ref"] != stable_hash(
            "derived_one_use_operation", {
                "method": source["plan"].replay.method,
                "url": source["plan"].target_origin + "/api/other-operation",
            },
        )
        evidence.verify_receipt(source["result"].receipt)
        for raw in (
            source["plan"].marker, source["plan"].member_handle,
            source["plan"].member_email, source["plan"].owned_resource,
            source["plan"].control_resource,
        ):
            assert raw not in evidence_bytes.decode("utf-8")
            assert raw not in json.dumps(finding.to_dict())
        restored = EvidenceLedger(source["config"], receipt_store=source["receipts"])
        read_model = restored.session_read_model("one-use-owned-session")
        assert read_model.findings == (finding,)
        workbenches = CandidateWorkbenchStore(
            tmp_path / "workbenches", receipt_store=source["receipts"],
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
        assert draft.attestation["kind"] == "derived_artifact_one_use_attestation"
        assert draft.attestation["observed_constraints"] == evidence.observed_constraints
        assert draft.attestation["observed_constraints"]["axes"]["use_count"]["state"] == "effect_tested"
        assert len(draft.attestation["observed_phase_statuses"]) == 10
        assert draft.attestation["cleanup"]["both_owned_resources_retired"] is True
        assert "Reviewer Validation with Fresh Owned Objects" in rendered.markdown
        assert "repeat B's exact first read once" in rendered.markdown
        assert "one-use declaration" in rendered.markdown
        assert "exact request recipe" not in rendered.markdown
        report = json.dumps({"draft": draft.to_dict(), "render": rendered.to_dict()})
        assert source["result"].receipt.outcome["finding_authority"] is False
        assert source["result"].receipt.outcome["promotion_authority"] is False
        for raw in (
            source["plan"].marker, source["plan"].member_handle,
            source["plan"].member_email, source["plan"].owned_resource,
            source["plan"].control_resource,
        ):
            assert raw not in report
    finally:
        await source["client"].aclose()


@pytest.mark.asyncio
async def test_secure_one_use_result_cannot_be_promoted(tmp_path):
    source = await _run(tmp_path, vulnerable=False)
    try:
        assert source["result"].verdict == "secure_one_use_honored"
        with pytest.raises(OneUsePromotionDenied, match="effect not confirmed"):
            _promote(source)
        assert source["canonical"].session_read_model("one-use-owned-session").findings == ()
        assert len(source["calls"]) == 10
    finally:
        await source["client"].aclose()


@pytest.mark.asyncio
async def test_changed_receipt_envelope_or_private_witness_cannot_promote(tmp_path):
    source = await _run(tmp_path, vulnerable=True)
    try:
        receipt = source["result"].receipt
        altered = copy.deepcopy(receipt.to_dict())
        altered["outcome"]["phase_evidence"]["steps"][2]["status"] = 299
        from core.behavior.receipts import BehavioralExecutionReceipt, ReceiptStoreError

        with pytest.raises(ReceiptStoreError, match="phase evidence"):
            BehavioralExecutionReceipt.from_dict(altered)
        with pytest.raises(OneUsePromotionDenied, match="context invalid"):
            _promote(source, recorder=None)
        allowed = list(source["envelope"].allowed_workflows)
        source["envelope"].allowed_workflows = [ONE_USE_ARTIFACT_WORKFLOW]
        source["envelope"].sign()
        with pytest.raises(OneUsePromotionDenied, match="authority changed"):
            _promote(source)
        source["envelope"].allowed_workflows = allowed
        source["envelope"].sign()
        source["recorder"]._observations.pop()
        with pytest.raises(OneUsePromotionDenied, match="invalid or unavailable"):
            _promote(source)
        assert len(source["calls"]) == 10
    finally:
        await source["client"].aclose()


@pytest.mark.asyncio
async def test_canonical_bytes_reject_tampering_and_ledger_requires_private_witness(tmp_path):
    source = await _run(tmp_path, vulnerable=True)
    try:
        observation, _finding = _promote(source)
        evidence = OneUseCanonicalEvidence.from_json_bytes(
            source["canonical"].cas.load(observation.blob_hash)
        )
        altered = copy.deepcopy(evidence.to_dict())
        altered["phase_evidence_ref"] = "derived_one_use_phase_evidence:" + "0" * 64
        with pytest.raises(OneUseCanonicalEvidenceError, match="root mismatch"):
            OneUseCanonicalEvidence.from_mapping(altered)
        with pytest.raises(OneUseCanonicalEvidenceError):
            source["canonical"].admit_one_use_artifact_finding(
                evidence=evidence, plan=source["plan"], recorder=None,
                reviewed_profile_ref=source["profile_ref"],
            )
    finally:
        await source["client"].aclose()


@pytest.mark.asyncio
async def test_changed_durable_receipt_refuses_one_use_restore(tmp_path):
    source = await _run(tmp_path, vulnerable=True)
    try:
        _promote(source)
        receipt = source["result"].receipt
        changed = receipt.to_dict()
        changed["outcome"]["provenance_root"] = "0" * 64
        source["receipts"]._path(receipt.fingerprint).write_text(
            json.dumps(changed), encoding="utf-8",
        )
        with pytest.raises(ValueError, match="one-use active proof is invalid"):
            EvidenceLedger(source["config"], receipt_store=source["receipts"])
    finally:
        await source["client"].aclose()
