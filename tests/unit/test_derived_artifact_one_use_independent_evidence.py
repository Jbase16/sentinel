"""Independent S25 witness binds native first use and ten governed responses."""

from __future__ import annotations

from copy import deepcopy

import pytest

from core.behavior.derived_artifact_experiment import PersonaExecutorRoute
from core.behavior.derived_artifact_one_use import (
    OneUseArtifactRunner,
    compile_one_use_artifact_experiment,
    one_use_receipt_fingerprint,
)
from core.behavior.derived_artifact_one_use_independent_evidence import (
    OneUseIndependentEvidenceDenied,
    OneUsePhaseRecorder,
)
from core.cortex.execution_policy import PolicyExecutor
from core.behavior.lineage import ValueLineageLedger
from tests.benchmarks.test_derived_artifact_one_use import _prepared_one_use


def _discovery(ledger):
    return tuple(ledger._record(item.source_ref) for item in ledger.observations)


def _wrapped_runner(runner, recorder):
    routes = {}
    for persona_id, route in runner.executors.items():
        original = route.executor
        wrapped = PolicyExecutor(
            recorder.wrap(original.raw_send, persona_id=persona_id),
            original.policy,
            original.provenance,
        )
        routes[persona_id] = PersonaExecutorRoute(persona_id, wrapped)
    return OneUseArtifactRunner(routes, runner.receipts)


@pytest.mark.asyncio
@pytest.mark.parametrize("vulnerable", [False, True])
async def test_private_witness_rechecks_exact_receipt_and_redacts_values(tmp_path, vulnerable):
    twin, client, runner, plan, ledger, envelope, calls, _ = await _prepared_one_use(
        tmp_path, vulnerable=vulnerable,
    )
    try:
        recorder = OneUsePhaseRecorder(_discovery(ledger))
        recorder.start(plan)
        result = await _wrapped_runner(runner, recorder).run(
            plan, envelope=envelope, ledger=ledger, phase_recorder=recorder,
        )
        independent = recorder.evaluate(result.receipt)
        outcome = result.receipt.outcome
        assert outcome is not None
        assert independent.to_dict() == outcome["independent_evidence"]
        assert independent.verdict == (
            "vulnerable_one_use_replay_effect" if vulnerable
            else "secure_one_use_honored"
        )
        assert independent.cleanup_verified is True
        assert len(calls) == 10
        assert twin.documents[plan.owned_resource]["deleted"] is True
        assert twin.documents[plan.control_resource]["deleted"] is True
        public = str(independent.to_dict()) + repr(recorder)
        for raw in (
            plan.marker, plan.member_handle, plan.member_email,
            plan.owned_resource, plan.control_resource,
        ):
            assert raw not in public
        assert independent.finding_authority is False
        assert independent.promotion_authority is False

        altered = deepcopy(outcome)
        altered["phase_evidence"]["steps"][2]["status"] = 299
        with pytest.raises(OneUseIndependentEvidenceDenied, match="phase_receipt"):
            recorder.evaluate_outcome(altered, receipt_id=result.receipt.receipt_id)
        altered = deepcopy(outcome)
        altered["phase_evidence"]["captured_first_use_ref"] = (
            "derived_one_use_captured_first_use:" + "0" * 64
        )
        with pytest.raises(OneUseIndependentEvidenceDenied, match="phase_receipt"):
            recorder.evaluate_outcome(altered, receipt_id=result.receipt.receipt_id)
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_witness_refuses_changed_native_first_use_before_proof(tmp_path):
    _twin, client, runner, plan, ledger, _envelope, calls, _ = await _prepared_one_use(
        tmp_path, vulnerable=True,
    )
    try:
        discovery = list(_discovery(ledger))
        discovery[-1] = dict(discovery[-1], response_status=299)
        recorder = OneUsePhaseRecorder(tuple(discovery))
        with pytest.raises(OneUseIndependentEvidenceDenied, match="discovery_capture_changed"):
            recorder.start(plan)
        assert calls == []
        assert runner.receipts.load(one_use_receipt_fingerprint(plan)) is None
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_idless_native_capture_first_use_is_bound_and_changed_read_refused(tmp_path):
    twin, client, runner, _plan, ledger, envelope, calls, compile_kwargs = (
        await _prepared_one_use(tmp_path, vulnerable=True)
    )
    try:
        records = [dict(item) for item in _discovery(ledger)]
        for item in records:
            item.pop("id", None)
        native_ledger = ValueLineageLedger(records)
        candidate = next(
            item for item in native_ledger.artifact_candidates
            if item.producer_capability.name == "export_handle"
        )
        kwargs = dict(compile_kwargs)
        kwargs["creation_a_source_ref"] = native_ledger.observations[0].source_ref
        kwargs["creation_b_source_ref"] = native_ledger.observations[1].source_ref
        plan = compile_one_use_artifact_experiment(
            native_ledger, candidate, **kwargs,
        )

        changed = [dict(item) for item in records]
        changed[-1]["response_status"] = 299
        with pytest.raises(OneUseIndependentEvidenceDenied, match="discovery_capture_changed"):
            OneUsePhaseRecorder(tuple(changed)).start(plan)
        assert calls == []

        recorder = OneUsePhaseRecorder(tuple(records))
        recorder.start(plan)
        result = await _wrapped_runner(runner, recorder).run(
            plan, envelope=envelope, ledger=native_ledger,
            phase_recorder=recorder,
        )
        assert result.verdict == "vulnerable_one_use_replay_effect"
        assert recorder.evaluate(result.receipt).to_dict() == (
            result.receipt.outcome or {}
        )["independent_evidence"]
        assert len(calls) == 10
        assert twin.documents[plan.owned_resource]["deleted"] is True
        assert twin.documents[plan.control_resource]["deleted"] is True
    finally:
        await client.aclose()


def test_witness_rejects_invalid_capture_and_sender():
    with pytest.raises(OneUseIndependentEvidenceDenied, match="discovery_capture_invalid"):
        OneUsePhaseRecorder(())
    recorder = OneUsePhaseRecorder(tuple({"id": str(index)} for index in range(4)))
    with pytest.raises(OneUseIndependentEvidenceDenied, match="phase_sender_invalid"):
        recorder.wrap(None, persona_id="owner")
