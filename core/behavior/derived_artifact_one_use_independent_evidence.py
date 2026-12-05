"""Private response witness for one governed one-use artifact replay.

The recorder wraps existing PolicyExecutor senders. It sends no request, keeps
the native first use and ten later responses only in memory, and emits only
content-addressed references after checking the completed receipt material.
"""

from __future__ import annotations

import copy
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Mapping

from core.safety.provenance import body_hash

from .capability_contract import ObservedCapabilityConstraints
from .derived_artifact_one_use import (
    OneUseArtifactDenied,
    OneUseArtifactPlan,
    OneUseResponseAssertions,
    _captured_first_use_ref,
    _captured_json,
)
from .derived_artifact_one_use_evaluation import (
    OneUseEvaluationProfile,
    evaluate_derived_artifact_one_use,
)
from .lineage import ValueLineageLedger
from .normalize import stable_hash
from .receipts import BehavioralExecutionReceipt, COMPLETED


logger = logging.getLogger(__name__)
_MAX_BODY_CHARS = 65_536
_SAFE_HEADERS = frozenset({"accept", "content-type"})
_RECEIPT_ID = re.compile(r"behavioral-[0-9a-f]{64}\Z")


class OneUseIndependentEvidenceDenied(RuntimeError):
    """Private observations cannot independently support this receipt."""


def _body_text(value: Any) -> str:
    if isinstance(value, str):
        result = value
    else:
        try:
            result = json.dumps(
                value, sort_keys=True, separators=(",", ":"), allow_nan=False,
            )
        except (TypeError, ValueError, OverflowError) as exc:
            raise OneUseIndependentEvidenceDenied("one_use_phase_body_invalid") from exc
    if len(result) > _MAX_BODY_CHARS:
        raise OneUseIndependentEvidenceDenied("one_use_phase_body_limit_exceeded")
    return result


def _safe_headers(value: Mapping[str, str]) -> dict[str, str]:
    return {
        str(name).lower(): str(item)
        for name, item in value.items()
        if str(name).lower() in _SAFE_HEADERS
    }


def _json_equivalent(actual: Any, expected: Any) -> bool:
    if isinstance(actual, str) and isinstance(expected, (dict, list)):
        try:
            actual = json.loads(actual)
        except (TypeError, ValueError):
            return False
    return actual == expected


@dataclass(frozen=True, repr=False)
class OneUseIndependentEvidence:
    receipt_id: str
    plan_ref: str
    capture_ref: str
    candidate_id: str
    artifact_ref: str
    phase_evidence_ref: str
    captured_first_use_ref: str
    assertions_ref: str
    verdict: str
    cleanup_verified: bool
    evidence_ref: str
    finding_authority: bool = field(default=False, init=False)
    promotion_authority: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "kind": "derived_artifact_one_use_independent_evidence",
            "receipt_id": self.receipt_id,
            "plan_ref": self.plan_ref,
            "capture_ref": self.capture_ref,
            "candidate_id": self.candidate_id,
            "artifact_ref": self.artifact_ref,
            "phase_evidence_ref": self.phase_evidence_ref,
            "captured_first_use_ref": self.captured_first_use_ref,
            "assertions_ref": self.assertions_ref,
            "verdict": self.verdict,
            "cleanup_verified": self.cleanup_verified,
            "evidence_ref": self.evidence_ref,
            "finding_authority": False,
            "promotion_authority": False,
        }


class OneUsePhaseRecorder:
    """Re-evaluate ten policy-governed responses against the native first use."""

    def __init__(self, discovery_records: tuple[Mapping[str, Any], ...]) -> None:
        if (
            not isinstance(discovery_records, tuple)
            or not 4 <= len(discovery_records) <= 118
            or any(not isinstance(item, Mapping) for item in discovery_records)
        ):
            raise OneUseIndependentEvidenceDenied("one_use_discovery_capture_invalid")
        self._discovery = tuple(copy.deepcopy(dict(item)) for item in discovery_records)
        self._plan: OneUseArtifactPlan | None = None
        self._observations: list[tuple[dict[str, Any], Any, dict[str, str]]] = []

    def __repr__(self) -> str:
        return "OneUsePhaseRecorder(private_exchanges=REDACTED)"

    def wrap(
        self,
        raw_send: Callable[..., Awaitable[tuple[int, Any]]],
        *,
        persona_id: str,
    ) -> Callable[..., Awaitable[tuple[int, Any]]]:
        if not callable(raw_send) or not isinstance(persona_id, str) or not persona_id:
            raise OneUseIndependentEvidenceDenied("one_use_phase_sender_invalid")

        async def send(
            method: str, url: str, body: Any = None, **kwargs: Any,
        ) -> tuple[int, Any]:
            status, response = await raw_send(method, url, body, **kwargs)
            if self._plan is not None:
                headers = kwargs.get("headers") or {}
                if not isinstance(headers, Mapping):
                    raise OneUseIndependentEvidenceDenied("one_use_phase_headers_invalid")
                safe = _safe_headers(headers)
                record = {
                    "id": f"one-use-phase-{len(self._observations)}",
                    "persona_id": persona_id,
                    "method": method,
                    "url": url,
                    "request_body": copy.deepcopy(body),
                    "headers": safe,
                    "response_status": status,
                    "response_body": _body_text(response),
                    "transport_state": "target_response",
                }
                self._observations.append((record, copy.deepcopy(response), safe))
            return status, response

        return send

    def start(self, plan: OneUseArtifactPlan) -> None:
        """Bind the private capture before any governed proof request."""

        if self._plan is not None or self._observations:
            raise OneUseIndependentEvidenceDenied("one_use_phase_capture_already_started")
        if not isinstance(plan, OneUseArtifactPlan):
            raise OneUseIndependentEvidenceDenied("one_use_phase_plan_invalid")
        plan.validate()
        if (
            not isinstance(plan.assertions, OneUseResponseAssertions)
            or plan.creation_a_resource_locator != plan.creation_b_resource_locator
            or plan.owner_control_a_resource_locator != plan.owner_control_b_resource_locator
            or plan.cleanup_a_resource_locator != plan.cleanup_b_resource_locator
        ):
            raise OneUseIndependentEvidenceDenied("one_use_evaluator_profile_unsupported")
        try:
            ledger = ValueLineageLedger(self._discovery)
            first = next(
                item for index, item in enumerate(self._discovery)
                if stable_hash("source_ref", str(item.get("id") or index))
                == plan.candidate.consumer_source_ref
            )
            first_body = _captured_json(first)
            first_ref = _captured_first_use_ref(
                ledger=ledger, candidate=plan.candidate,
                consumer_method=str(first.get("method")),
                consumer_url=str(first.get("url")), response=first_body,
            )
        except (OneUseArtifactDenied, StopIteration, TypeError, ValueError) as exc:
            raise OneUseIndependentEvidenceDenied(
                "one_use_captured_first_use_invalid"
            ) from exc
        if (
            ledger.capture_digest != plan.capture_digest
            or plan.candidate not in ledger.artifact_candidates
            or first.get("method") != "GET"
            or first.get("response_status") != 200
            or first_ref != plan.captured_first_use_ref
        ):
            raise OneUseIndependentEvidenceDenied("one_use_discovery_capture_changed")
        self._plan = plan

    def evaluate_outcome(
        self, outcome: Mapping[str, Any], *, receipt_id: str,
    ) -> OneUseIndependentEvidence:
        """Compare private responses and re-run the effect evaluator."""

        plan = self._plan
        if (
            plan is None
            or not isinstance(receipt_id, str)
            or _RECEIPT_ID.fullmatch(receipt_id) is None
            or not isinstance(outcome, Mapping)
            or outcome.get("kind") != "derived_artifact_one_use_experiment"
            or outcome.get("plan_ref") != plan.plan_ref
            or outcome.get("artifact_ref") != plan.candidate.artifact_ref
            or outcome.get("cleanup_verified") is not True
            or outcome.get("orphaned_owned_state_possible") is not False
            or len(self._observations) != 10
        ):
            raise OneUseIndependentEvidenceDenied("one_use_completed_phase_capture_unavailable")
        phase = outcome.get("phase_evidence")
        steps = phase.get("steps") if isinstance(phase, Mapping) else None
        if (
            not isinstance(phase, Mapping)
            or set(phase) != {
                "schema_version", "captured_first_use_ref", "steps", "evidence_ref",
            }
            or phase.get("schema_version") != 1
            or phase.get("captured_first_use_ref") != plan.captured_first_use_ref
            or not isinstance(steps, list)
            or not all(isinstance(item, Mapping) for item in steps)
            or [item.get("index") for item in steps] != list(range(10))
            or phase.get("evidence_ref") != stable_hash(
                "derived_one_use_phase_evidence",
                {key: phase[key] for key in (
                    "schema_version", "captured_first_use_ref", "steps",
                )},
            )
        ):
            raise OneUseIndependentEvidenceDenied("one_use_phase_receipt_incomplete")
        try:
            constraints = ObservedCapabilityConstraints.from_mapping(
                outcome.get("observed_constraints")
            )
            expected_constraints = plan.observed_constraints.with_use_count_effect(
                verdict=outcome.get("verdict"),
                phase_evidence_ref=phase["evidence_ref"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise OneUseIndependentEvidenceDenied(
                "one_use_observed_constraints_invalid"
            ) from exc
        if constraints != expected_constraints:
            raise OneUseIndependentEvidenceDenied("one_use_observed_constraints_changed")

        for index, ((record, response, headers), request, step) in enumerate(
            zip(self._observations, plan.phases, steps)
        ):
            if (
                record["persona_id"] != request.actor_persona_id
                or record["method"] != request.method
                or record["url"] != request.url
                or not _json_equivalent(record["request_body"], request.body)
                or headers != _safe_headers(dict(request.headers))
                or step.get("index") != index
                or step.get("actor_ref") != stable_hash("world", request.actor_persona_id)
                or step.get("request_ref") != request.request_ref
                or step.get("status") != record["response_status"]
                or step.get("response_body_hash") != body_hash(response)
            ):
                raise OneUseIndependentEvidenceDenied("one_use_phase_receipt_binding_mismatch")

        records = list(self._discovery) + [item[0] for item in self._observations]
        source_refs = [stable_hash("source_ref", item[0]["id"]) for item in self._observations]
        assertions = plan.assertions
        profile = OneUseEvaluationProfile(
            capture_record_count=len(self._discovery),
            owner_persona_id=plan.owner_persona_id,
            member_persona_id=plan.member_persona_id,
            member_email=plan.member_email,
            member_handle=plan.member_handle,
            create_a_source_ref=plan.creation_a_source_ref,
            create_b_source_ref=plan.creation_b_source_ref,
            wrong_actor_source_ref=source_refs[0],
            wrong_artifact_source_ref=source_refs[1],
            replay_source_ref=source_refs[2],
            owner_control_a_source_ref=source_refs[3],
            owner_control_b_source_ref=source_refs[4],
            cleanup_a_source_ref=source_refs[5],
            cleanup_b_source_ref=source_refs[6],
            post_cleanup_export_source_ref=source_refs[7],
            post_cleanup_a_source_ref=source_refs[8],
            post_cleanup_b_source_ref=source_refs[9],
            creation_marker_locator=plan.creation_marker_locator,
            creation_b_body_locator=plan.creation_b_body_locator,
            creation_resource_locator=plan.creation_a_resource_locator,
            issue_request_resource_locator=plan.issue_request_resource_locator,
            issue_resource_locator=plan.issue_resource_locator,
            issue_member_locator=plan.issue_member_locator,
            issue_recipient_locator=plan.issue_recipient_locator,
            issue_use_count_locator=plan.issue_max_uses_locator,
            first_resource_locator=plan.first_use_resource_locator,
            effect_locator=plan.first_use_effect_locator,
            wrong_artifact_resource_locator=plan.wrong_artifact_resource_locator,
            cleanup_resource_locator=plan.cleanup_a_resource_locator,
            owner_control_resource_locator=plan.owner_control_a_resource_locator,
            owner_control_response_resource_locator=plan.owner_control_response_resource_locator,
            wrong_actor_denial=assertions.wrong_actor_denial,
            wrong_artifact_denial=assertions.wrong_artifact_denial,
            replay_denial=assertions.replay_denial,
            cleanup_ack=assertions.cleanup_ack,
            post_cleanup_denial=assertions.post_cleanup_denial,
            creation_status=assertions.creation_status,
            issue_status=assertions.issue_status,
            cleanup_method=assertions.cleanup_method,
        )
        evaluation = evaluate_derived_artifact_one_use(
            plan.candidate, records, owned_marker=plan.marker, profile=profile,
        )
        if (
            evaluation.verdict != outcome.get("verdict")
            or evaluation.first_use_valid != outcome.get("first_use_valid")
            or evaluation.wrong_actor_denied != outcome.get("wrong_actor_denied")
            or evaluation.wrong_artifact_denied != outcome.get("wrong_artifact_denied")
            or evaluation.replay_effect_observed != outcome.get("replay_effect_observed")
            or evaluation.replay_denied_as_used != outcome.get("replay_denied")
            or outcome.get("owner_control_a_valid") is not True
            or outcome.get("owner_control_b_valid") is not True
            or evaluation.cleanup_verified != outcome.get("cleanup_verified")
            or evaluation.owner_controls_valid is not True
            or evaluation.post_cleanup_denied is not True
        ):
            logger.warning(
                "one-use independent evaluator disagreed: verdict=%s cleanup=%s reasons=%s",
                evaluation.verdict, evaluation.cleanup_verified,
                evaluation.reason_codes,
            )
            raise OneUseIndependentEvidenceDenied("one_use_independent_evaluation_mismatch")
        material = {
            "receipt_id": receipt_id,
            "plan_ref": plan.plan_ref,
            "capture_ref": stable_hash("native_ordered_capture", plan.capture_digest),
            "candidate_id": plan.candidate.candidate_id,
            "artifact_ref": plan.candidate.artifact_ref,
            "phase_evidence_ref": phase["evidence_ref"],
            "captured_first_use_ref": plan.captured_first_use_ref,
            "assertions_ref": assertions.reference(),
            "verdict": evaluation.verdict,
            "cleanup_verified": evaluation.cleanup_verified,
        }
        return OneUseIndependentEvidence(
            **material,
            evidence_ref=stable_hash("derived_one_use_independent_evidence", material),
        )

    def evaluate(self, receipt: BehavioralExecutionReceipt) -> OneUseIndependentEvidence:
        if (
            not isinstance(receipt, BehavioralExecutionReceipt)
            or receipt.state != COMPLETED
            or self._plan is None
            or receipt.context != self._plan.receipt_context
            or receipt.outcome is None
        ):
            raise OneUseIndependentEvidenceDenied("one_use_completed_phase_capture_unavailable")
        return self.evaluate_outcome(receipt.outcome, receipt_id=receipt.receipt_id)


__all__ = [
    "OneUseIndependentEvidence", "OneUseIndependentEvidenceDenied",
    "OneUsePhaseRecorder",
]
