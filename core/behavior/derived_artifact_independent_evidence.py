"""Re-evaluate a derived-artifact experiment from privately observed exchanges.

The policy executor remains the only sender. This recorder wraps its raw
transport after account identity checks, retaining the nine exact phase
responses in memory. A completed receipt is cross-checked against those
responses before the independent, transport-free evaluator runs. Only
content-addressed, redacted evidence leaves this module.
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

from .derived_artifact_evaluation import (
    DerivedArtifactEvaluationProfile,
    ResponseAssertion,
    evaluate_derived_artifact_revocation,
)
from .derived_artifact_experiment import DerivedArtifactExperimentPlan, _json_value
from .lineage import LocatorKind, ValueLineageLedger, ValueLocator
from .normalize import stable_hash
from .receipts import BehavioralExecutionReceipt, COMPLETED


class DerivedIndependentEvidenceDenied(RuntimeError):
    """The private exchanges do not support an independent evaluation."""


_MAX_BODY_CHARS = 65_536
_SAFE_HEADERS = frozenset({"accept", "content-type"})
logger = logging.getLogger(__name__)


def _body_text(value: Any) -> str:
    if isinstance(value, str):
        result = value
    else:
        try:
            result = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError, OverflowError) as exc:
            raise DerivedIndependentEvidenceDenied("phase_body_invalid") from exc
    if len(result) > _MAX_BODY_CHARS:
        raise DerivedIndependentEvidenceDenied("phase_body_limit_exceeded")
    return result


def _json_equivalent(actual: Any, expected: Any) -> bool:
    if isinstance(actual, str) and isinstance(expected, (dict, list)):
        try:
            actual = json.loads(actual)
        except (TypeError, ValueError):
            return False
    return actual == expected


def _safe_headers(value: Mapping[str, str]) -> dict[str, str]:
    return {
        str(key).lower(): str(item)
        for key, item in value.items()
        if str(key).lower() in _SAFE_HEADERS
    }


@dataclass(frozen=True)
class DerivedArtifactResponseAssertions:
    """Reviewed response contracts fixed before the nine replay requests."""

    revocation_ack: ResponseAssertion
    direct_denial: ResponseAssertion
    stale_denial: ResponseAssertion | None
    cleanup_ack: ResponseAssertion
    post_cleanup_denial: ResponseAssertion
    exemplar_kind: str = "secure_exemplar"

    def validate(self, plan: DerivedArtifactExperimentPlan) -> None:
        if (
            self.exemplar_kind not in {"secure_exemplar", "vulnerable_exemplar"}
            or (self.exemplar_kind == "secure_exemplar"
                and not isinstance(self.stale_denial, ResponseAssertion))
            or (self.exemplar_kind == "vulnerable_exemplar"
                and self.stale_denial is not None)
            or not all(isinstance(item, ResponseAssertion) for item in (
                self.revocation_ack, self.direct_denial,
                self.cleanup_ack, self.post_cleanup_denial,
            ))
            or self.revocation_ack.locator.pointer != plan.revoke_pointer
            or self.revocation_ack.expected_value != plan.member_handle
            or self.cleanup_ack.locator.pointer != plan.cleanup_pointer
            or self.cleanup_ack.expected_value is not True
            or not 200 <= self.revocation_ack.status < 300
            or not 200 <= self.cleanup_ack.status < 300
            or any(item.status not in {401, 403, 404} for item in (
                self.direct_denial, self.post_cleanup_denial,
                *([self.stale_denial] if self.stale_denial is not None else []),
            ))
        ):
            raise DerivedIndependentEvidenceDenied("reviewed_assertions_invalid")


@dataclass(frozen=True, repr=False)
class DerivedIndependentEvidence:
    receipt_id: str
    plan_ref: str
    capture_ref: str
    candidate_id: str
    artifact_ref: str
    phase_evidence_ref: str
    assertions_ref: str
    verdict: str
    cleanup_verified: bool
    evidence_ref: str
    exemplar_kind: str = "secure_exemplar"
    finding_authority: bool = field(default=False, init=False)
    promotion_authority: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, Any]:
        value = {
            "schema_version": 1,
            "kind": "derived_artifact_independent_evidence",
            "receipt_id": self.receipt_id,
            "plan_ref": self.plan_ref,
            "capture_ref": self.capture_ref,
            "candidate_id": self.candidate_id,
            "artifact_ref": self.artifact_ref,
            "phase_evidence_ref": self.phase_evidence_ref,
            "assertions_ref": self.assertions_ref,
            "verdict": self.verdict,
            "cleanup_verified": self.cleanup_verified,
            "evidence_ref": self.evidence_ref,
            "finding_authority": False,
            "promotion_authority": False,
        }
        if self.exemplar_kind == "vulnerable_exemplar":
            value["schema_version"] = 2
            value["exemplar_kind"] = self.exemplar_kind
        return value


class DerivedArtifactPhaseRecorder:
    """Private nine-phase capture around already policy-governed sends."""

    def __init__(self, discovery_records: tuple[Mapping[str, Any], ...]) -> None:
        if not isinstance(discovery_records, tuple) or not 2 <= len(discovery_records) <= 57:
            raise DerivedIndependentEvidenceDenied("discovery_capture_invalid")
        if any(
            not isinstance(item, Mapping)
            or item.get("transport_state", "target_response") != "target_response"
            for item in discovery_records
        ):
            raise DerivedIndependentEvidenceDenied("discovery_transport_state_invalid")
        self._discovery = tuple(copy.deepcopy(dict(item)) for item in discovery_records)
        self._plan: DerivedArtifactExperimentPlan | None = None
        self._assertions: DerivedArtifactResponseAssertions | None = None
        self._observations: list[tuple[dict[str, Any], Any, dict[str, str]]] = []

    def __repr__(self) -> str:
        return "DerivedArtifactPhaseRecorder(private_exchanges=REDACTED)"

    @property
    def exemplar_kind(self) -> str:
        return (
            self._assertions.exemplar_kind
            if self._assertions is not None else "secure_exemplar"
        )

    def wrap(
        self,
        raw_send: Callable[..., Awaitable[tuple[int, Any]]],
        *,
        persona_id: str,
    ) -> Callable[..., Awaitable[tuple[int, Any]]]:
        """Observe one existing transport call; never send an extra request."""

        if not callable(raw_send) or not isinstance(persona_id, str) or not persona_id:
            raise DerivedIndependentEvidenceDenied("phase_sender_invalid")

        async def send(method: str, url: str, body: Any = None, **kwargs: Any) -> tuple[int, Any]:
            status, response = await raw_send(method, url, body, **kwargs)
            if self._plan is not None:
                headers = kwargs.get("headers") or {}
                if not isinstance(headers, Mapping):
                    raise DerivedIndependentEvidenceDenied("phase_headers_invalid")
                record = {
                    "id": f"derived-phase-{len(self._observations)}",
                    "persona_id": persona_id,
                    "method": method,
                    "url": url,
                    "request_body": copy.deepcopy(body),
                    "headers": _safe_headers(headers),
                    "response_status": status,
                    "response_body": _body_text(response),
                    "transport_state": "target_response",
                }
                self._observations.append((record, copy.deepcopy(response), _safe_headers(headers)))
            return status, response

        return send

    def start(
        self, plan: DerivedArtifactExperimentPlan,
        assertions: DerivedArtifactResponseAssertions,
    ) -> None:
        """Call after capture/session and native account identity are validated."""

        if self._plan is not None or self._observations:
            raise DerivedIndependentEvidenceDenied("phase_capture_already_started")
        if not isinstance(plan, DerivedArtifactExperimentPlan):
            raise DerivedIndependentEvidenceDenied("phase_plan_invalid")
        plan.validate()
        if not isinstance(assertions, DerivedArtifactResponseAssertions):
            raise DerivedIndependentEvidenceDenied("reviewed_assertions_invalid")
        assertions.validate(plan)
        if ValueLineageLedger(self._discovery).capture_digest != plan.capture_digest:
            raise DerivedIndependentEvidenceDenied("discovery_capture_changed")
        self._plan = plan
        self._assertions = assertions

    def evaluate_outcome(
        self, outcome: Mapping[str, Any], *, receipt_id: str,
    ) -> DerivedIndependentEvidence:
        """Re-evaluate before the result is committed to its durable receipt."""

        plan = self._plan
        assertions = self._assertions
        if (
            plan is None
            or not isinstance(receipt_id, str)
            or re.fullmatch(r"behavioral-[0-9a-f]{64}", receipt_id) is None
        ):
            raise DerivedIndependentEvidenceDenied("completed_phase_capture_unavailable")
        if assertions is None:
            raise DerivedIndependentEvidenceDenied("reviewed_assertions_invalid")
        if (
            not isinstance(outcome, Mapping)
            or outcome.get("kind") != "derived_artifact_experiment"
            or outcome.get("plan_ref") != plan.plan_ref
            or outcome.get("artifact_ref") != plan.candidate.artifact_ref
            or outcome.get("cleanup_verified") is not True
            or outcome.get("orphaned_owned_state_possible") is not False
            or len(self._observations) != 9
        ):
            raise DerivedIndependentEvidenceDenied("completed_phase_capture_unavailable")
        phase_evidence = outcome.get("phase_evidence")
        steps = phase_evidence.get("steps") if isinstance(phase_evidence, Mapping) else None
        if (
            not isinstance(phase_evidence, Mapping)
            or phase_evidence.get("schema_version") != 2
            or not isinstance(steps, list)
            or [step.get("index") for step in steps] != list(range(9))
        ):
            raise DerivedIndependentEvidenceDenied("phase_receipt_incomplete")
        try:
            constraints = ObservedCapabilityConstraints.from_mapping(
                outcome.get("observed_constraints")
            )
            expected_constraints = plan.observed_constraints.with_revocation_effect(
                verdict=outcome.get("verdict"),
                phase_evidence_ref=phase_evidence["evidence_ref"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise DerivedIndependentEvidenceDenied(
                "observed_constraints_invalid"
            ) from exc
        if constraints != expected_constraints:
            raise DerivedIndependentEvidenceDenied("observed_constraints_changed")
        expected = (
            plan.baseline, plan.direct_control, plan.revoke, plan.stale_read,
            plan.direct_control, plan.owner_control, plan.cleanup,
            plan.cleanup_verify,
            plan.owner_cleanup_verify,
        )
        for index, ((record, response, headers), phase, step) in enumerate(
            zip(self._observations, expected, steps)
        ):
            if (
                record["persona_id"] != phase.actor_persona_id
                or record["method"] != phase.method
                or record["url"] != phase.url
                or not _json_equivalent(record["request_body"], phase.body)
                or headers != _safe_headers(dict(phase.headers))
                or step.get("index") != index
                or step.get("actor_ref") != stable_hash("world", phase.actor_persona_id)
                or step.get("request_ref") != phase.request_ref
                or step.get("status") != record["response_status"]
                or step.get("response_body_hash") != body_hash(response)
            ):
                raise DerivedIndependentEvidenceDenied("phase_receipt_binding_mismatch")

        owner_before, before_response, _ = self._observations[5]
        owner_after, after_response, _ = self._observations[8]
        if (
            not 200 <= owner_before["response_status"] < 300
            or _json_value(before_response, plan.effect_pointer) != plan.marker
            or owner_after["response_status"] != 404
            or _json_value(after_response, plan.effect_pointer) == plan.marker
        ):
            raise DerivedIndependentEvidenceDenied("owner_cleanup_absence_unobserved")

        discovery = [dict(item, transport_state="target_response") for item in self._discovery]
        if any(
            {key: value for key, value in annotated.items() if key != "transport_state"}
            != {key: value for key, value in original.items() if key != "transport_state"}
            for annotated, original in zip(discovery, self._discovery)
        ):
            raise DerivedIndependentEvidenceDenied("discovery_annotation_changed")
        records = discovery + [item[0] for item in self._observations]
        annotated_candidates = [
            item for item in ValueLineageLedger(discovery).artifact_candidates
            if {
                key: value for key, value in item.to_dict().items()
                if key not in {"candidate_id", "artifact_ref"}
            } == {
                key: value for key, value in plan.candidate.to_dict().items()
                if key not in {"candidate_id", "artifact_ref"}
            }
        ]
        if len(annotated_candidates) != 1:
            raise DerivedIndependentEvidenceDenied("annotated_candidate_mismatch")
        source_refs = [stable_hash("source_ref", item[0]["id"]) for item in self._observations]
        producer_world = plan.candidate.producer_world_ref
        producer = next((persona for persona in (
            plan.owner_persona_id, plan.member_persona_id,
        ) if stable_hash("world", persona) == producer_world), None)
        if producer is None:
            raise DerivedIndependentEvidenceDenied("producer_persona_unavailable")
        profile = DerivedArtifactEvaluationProfile(
            discovery_record_count=len(discovery),
            creation_source_ref=plan.creation_source_ref,
            direct_baseline_source_ref=source_refs[1],
            revocation_source_ref=source_refs[2],
            direct_control_source_ref=source_refs[4],
            stale_read_source_ref=source_refs[3],
            cleanup_source_ref=source_refs[6],
            post_cleanup_source_ref=source_refs[7],
            owner_persona_id=plan.owner_persona_id,
            producer_persona_id=producer,
            consumer_persona_id=plan.member_persona_id,
            creation_marker_locator=plan.creation_marker_locator,
            creation_resource_locator=plan.creation_resource_locator,
            issue_resource_locator=plan.producer_resource_locator,
            revocation_resource_locator=plan.revoke_resource_locator,
            direct_resource_locator=plan.direct_resource_locator,
            cleanup_resource_locator=plan.cleanup_resource_locator,
            effect_locator=ValueLocator(LocatorKind.RESPONSE_JSON, plan.effect_pointer),
            revocation_ack=assertions.revocation_ack,
            direct_denial=assertions.direct_denial,
            stale_denial=assertions.stale_denial,
            cleanup_ack=assertions.cleanup_ack,
            post_cleanup_denial=assertions.post_cleanup_denial,
            exemplar_kind=assertions.exemplar_kind,
        )
        evaluation = evaluate_derived_artifact_revocation(
            annotated_candidates[0], records, owned_marker=plan.marker, profile=profile
        )
        if (
            evaluation.verdict != outcome.get("verdict")
            or evaluation.cleanup_verified is not True
            or evaluation.stale_effect_observed != outcome.get("stale_effect_observed")
            or evaluation.direct_control_denied != outcome.get("direct_control_denied")
        ):
            logger.warning(
                "derived evaluator disagreed: verdict=%s cleanup=%s stale=%s "
                "direct=%s reasons=%s",
                evaluation.verdict, evaluation.cleanup_verified,
                evaluation.stale_effect_observed,
                evaluation.direct_control_denied,
                evaluation.reason_codes,
            )
            raise DerivedIndependentEvidenceDenied("independent_evaluation_mismatch")
        assertion_items = (
            ("revocation_ack", assertions.revocation_ack),
            ("direct_denial", assertions.direct_denial),
            ("cleanup_ack", assertions.cleanup_ack),
            ("post_cleanup_denial", assertions.post_cleanup_denial),
        )
        if assertions.stale_denial is not None:
            assertion_items = (*assertion_items, ("stale_denial", assertions.stale_denial))
        assertion_material = {
            name: {
                "status": item.status,
                "locator": item.locator.to_dict(),
                "expected_value": item.expected_value,
            }
            for name, item in assertion_items
        }
        if assertions.exemplar_kind == "vulnerable_exemplar":
            assertion_material = {
                "schema_version": 2,
                "exemplar_kind": assertions.exemplar_kind,
                "assertions": assertion_material,
            }
        material = {
            "receipt_id": receipt_id,
            "plan_ref": plan.plan_ref,
            "capture_ref": stable_hash("native_ordered_capture", plan.capture_digest),
            "candidate_id": plan.candidate.candidate_id,
            "artifact_ref": plan.candidate.artifact_ref,
            "phase_evidence_ref": phase_evidence["evidence_ref"],
            "assertions_ref": stable_hash("derived_response_assertions", assertion_material),
            "verdict": evaluation.verdict,
            "cleanup_verified": evaluation.cleanup_verified,
        }
        if assertions.exemplar_kind == "vulnerable_exemplar":
            material["exemplar_kind"] = assertions.exemplar_kind
        return DerivedIndependentEvidence(
            **material,
            evidence_ref=stable_hash("derived_independent_evidence", material),
        )

    def evaluate(self, receipt: BehavioralExecutionReceipt) -> DerivedIndependentEvidence:
        """Recheck a completed receipt against retained private observations."""

        if (
            not isinstance(receipt, BehavioralExecutionReceipt)
            or receipt.state != COMPLETED
            or self._plan is None
            or receipt.context != self._plan.receipt_context
            or receipt.outcome is None
        ):
            raise DerivedIndependentEvidenceDenied("completed_phase_capture_unavailable")
        return self.evaluate_outcome(receipt.outcome, receipt_id=receipt.receipt_id)


__all__ = [
    "DerivedArtifactPhaseRecorder", "DerivedArtifactResponseAssertions",
    "DerivedIndependentEvidence",
    "DerivedIndependentEvidenceDenied",
]
