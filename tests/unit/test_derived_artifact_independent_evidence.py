"""Independent phase replay uses the same nine governed target requests."""

from __future__ import annotations

import asyncio
import copy
import json

import pytest

from core.behavior.derived_artifact_evaluation import ResponseAssertion
from core.behavior.derived_artifact_independent_evidence import (
    DerivedArtifactPhaseRecorder,
    DerivedArtifactResponseAssertions,
    DerivedIndependentEvidenceDenied,
)
from core.behavior.lineage import LocatorKind, ValueLocator
from core.behavior.receipts import BehavioralExecutionReceipt
from tests.benchmarks.test_derived_artifact_experiment import (
    _bounty_safe_reversible_profile,
    _prepared_experiment,
)


def _assertions(plan):
    def response(pointer):
        return ValueLocator(LocatorKind.RESPONSE_JSON, pointer)

    return DerivedArtifactResponseAssertions(
        revocation_ack=ResponseAssertion(200, response(plan.revoke_pointer), plan.member_handle),
        direct_denial=ResponseAssertion(403, response("/detail"), "membership required"),
        stale_denial=ResponseAssertion(403, response("/detail"), "membership required"),
        cleanup_ack=ResponseAssertion(200, response(plan.cleanup_pointer), True),
        post_cleanup_denial=ResponseAssertion(404, response("/detail"), "workspace not found"),
    )


@pytest.mark.parametrize("vulnerable,expected", [
    (True, "vulnerable_stale_artifact_effect"),
    (False, "secure_revocation_honored"),
])
def test_independent_replay_matches_both_owned_twins_without_extra_requests(
    tmp_path, vulnerable, expected
):
    async def exercise():
        twin, client, setup, original, envelope, ledger, calls, marker, handle = (
            await _prepared_experiment(tmp_path, vulnerable=vulnerable)
        )
        try:
            runner, plan = _bounty_safe_reversible_profile(
                original, runner=setup, envelope=envelope, ledger=ledger
            )
            discovery = tuple(ledger._records[item.source_ref] for item in ledger.observations)
            recorder = DerivedArtifactPhaseRecorder(discovery)
            for persona, route in runner.executors.items():
                route.executor.raw_send = recorder.wrap(
                    route.executor.raw_send, persona_id=persona
                )
            recorder.start(plan, _assertions(plan))
            result = await runner.run(plan, envelope=envelope, ledger=ledger)
            evidence = recorder.evaluate(result.receipt)
            assert recorder.evaluate_outcome(
                result.receipt.outcome, receipt_id=result.receipt.receipt_id
            ) == evidence
            public = json.dumps(evidence.to_dict()) + repr(recorder)
            assert result.verdict == evidence.verdict == expected
            assert evidence.cleanup_verified is True
            assert evidence.finding_authority is False
            assert evidence.promotion_authority is False
            assert evidence.evidence_ref.startswith("derived_independent_evidence:")
            assert evidence.assertions_ref.startswith("derived_response_assertions:")
            assert marker not in public and handle not in public
            assert plan.owned_resource not in public
            assert all(account.bearer not in public for account in twin.accounts.values())
            assert len(calls) == 9
            assert twin.requests_sent == len(discovery) + 9
        finally:
            await client.aclose()

    asyncio.run(exercise())


@pytest.mark.parametrize("vulnerable,expected", [
    (True, "vulnerable_stale_artifact_effect"),
    (False, "inconclusive"),
])
def test_vulnerable_exemplar_replay_never_borrows_stale_denial(
    tmp_path, vulnerable, expected,
):
    async def exercise():
        twin, client, setup, original, envelope, ledger, calls, marker, handle = (
            await _prepared_experiment(tmp_path, vulnerable=vulnerable)
        )
        try:
            runner, plan = _bounty_safe_reversible_profile(
                original, runner=setup, envelope=envelope, ledger=ledger
            )
            discovery = tuple(ledger._records[item.source_ref] for item in ledger.observations)
            recorder = DerivedArtifactPhaseRecorder(discovery)
            for persona, route in runner.executors.items():
                route.executor.raw_send = recorder.wrap(
                    route.executor.raw_send, persona_id=persona
                )
            secure = _assertions(plan)
            recorder.start(plan, DerivedArtifactResponseAssertions(
                revocation_ack=secure.revocation_ack,
                direct_denial=secure.direct_denial,
                stale_denial=None,
                cleanup_ack=secure.cleanup_ack,
                post_cleanup_denial=secure.post_cleanup_denial,
                exemplar_kind="vulnerable_exemplar",
            ))
            result = await runner.run(
                plan, envelope=envelope, ledger=ledger,
                exemplar_kind="vulnerable_exemplar",
            )
            restored = BehavioralExecutionReceipt.from_dict(result.receipt.to_dict())
            evidence = recorder.evaluate(restored)
            assert result.verdict == evidence.verdict == expected
            assert evidence.to_dict()["schema_version"] == 2
            assert evidence.to_dict()["exemplar_kind"] == "vulnerable_exemplar"
            assert len(calls) == 9
            assert twin.requests_sent == len(discovery) + 9
            public = json.dumps(evidence.to_dict())
            assert marker not in public and handle not in public
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_changed_predeclared_denial_refuses_independent_evidence(tmp_path):
    async def exercise():
        twin, client, setup, original, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(tmp_path, vulnerable=True)
        )
        try:
            runner, plan = _bounty_safe_reversible_profile(
                original, runner=setup, envelope=envelope, ledger=ledger
            )
            discovery = tuple(ledger._records[item.source_ref] for item in ledger.observations)
            recorder = DerivedArtifactPhaseRecorder(discovery)
            for persona, route in runner.executors.items():
                route.executor.raw_send = recorder.wrap(
                    route.executor.raw_send, persona_id=persona
                )
            assertions = _assertions(plan)
            wrong = DerivedArtifactResponseAssertions(
                assertions.revocation_ack,
                ResponseAssertion(
                    403, ValueLocator(LocatorKind.RESPONSE_JSON, "/detail"),
                    "different denial",
                ),
                assertions.stale_denial,
                assertions.cleanup_ack,
                assertions.post_cleanup_denial,
            )
            recorder.start(plan, wrong)
            result = await runner.run(plan, envelope=envelope, ledger=ledger)
            with pytest.raises(DerivedIndependentEvidenceDenied, match="independent_evaluation_mismatch"):
                recorder.evaluate(result.receipt)
            assert len(calls) == 9
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_recording_refuses_incomplete_phase_sequence(tmp_path):
    async def exercise():
        _twin, client, setup, original, envelope, ledger, _calls, _marker, _handle = (
            await _prepared_experiment(tmp_path, vulnerable=True)
        )
        try:
            runner, plan = _bounty_safe_reversible_profile(
                original, runner=setup, envelope=envelope, ledger=ledger
            )
            discovery = tuple(ledger._records[item.source_ref] for item in ledger.observations)
            recorder = DerivedArtifactPhaseRecorder(discovery)
            for persona, route in runner.executors.items():
                route.executor.raw_send = recorder.wrap(
                    route.executor.raw_send, persona_id=persona
                )
            recorder.start(plan, _assertions(plan))
            result = await runner.run(plan, envelope=envelope, ledger=ledger)
            recorder._observations.pop()
            with pytest.raises(DerivedIndependentEvidenceDenied, match="completed_phase_capture_unavailable"):
                recorder.evaluate(result.receipt)
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_changed_durable_phase_hash_refuses_independent_evidence(tmp_path):
    async def exercise():
        _twin, client, setup, original, envelope, ledger, _calls, _marker, _handle = (
            await _prepared_experiment(tmp_path, vulnerable=True)
        )
        try:
            runner, plan = _bounty_safe_reversible_profile(
                original, runner=setup, envelope=envelope, ledger=ledger
            )
            discovery = tuple(ledger._records[item.source_ref] for item in ledger.observations)
            recorder = DerivedArtifactPhaseRecorder(discovery)
            for persona, route in runner.executors.items():
                route.executor.raw_send = recorder.wrap(
                    route.executor.raw_send, persona_id=persona
                )
            recorder.start(plan, _assertions(plan))
            result = await runner.run(plan, envelope=envelope, ledger=ledger)
            changed = copy.deepcopy(result.receipt.outcome)
            changed["phase_evidence"]["steps"][3]["response_body_hash"] = (
                "sha256:" + "0" * 64
            )
            with pytest.raises(DerivedIndependentEvidenceDenied, match="phase_receipt_binding_mismatch"):
                recorder.evaluate_outcome(changed, receipt_id=result.receipt.receipt_id)
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_discovery_policy_denial_cannot_be_relabelled_as_target_response():
    records = (
        {"id": "owner", "transport_state": "policy_denied"},
        {"id": "member"},
    )
    with pytest.raises(DerivedIndependentEvidenceDenied, match="discovery_transport_state_invalid"):
        DerivedArtifactPhaseRecorder(records)
