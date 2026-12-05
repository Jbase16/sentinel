"""One-use derived-artifact experiment bound to an already captured first read.

The captured read consumes the permitted use. This workflow never sends another
baseline read: only a reviewed replay and controls pass through PolicyExecutor.
The plan and evaluator do not grant execution, finding, or promotion authority.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Awaitable, Callable, Mapping, Optional
from urllib.parse import urlsplit

from core.cortex.execution_policy import DENIED_STATUS, PolicyExecutor
from core.foundry.authorization import AuthorizationEnvelope
from core.safety.proof_budget import endpoint_key
from core.safety.provenance import ProvenanceSink, body_hash

from .capability_contract import ObservedCapabilityConstraints, ObservedConstraintAxis
from .derived_artifact_experiment import (
    DerivedArtifactExperimentDenied,
    PersonaExecutorRoute,
    ProfileRequest,
    _json_value,
    _locator_value,
    _member_email_ref,
    _member_handle_ref,
    _origin,
    _unambiguous_locator_value,
)
from .derived_artifact_evaluation import ResponseAssertion
from .lineage import ArtifactLineageCandidate, LocatorKind, ValueLineageLedger, ValueLocator
from .native_account_binding import NativePersonaAccountBinding
from .normalize import stable_hash
from .receipts import (
    BehavioralExecutionReceipt,
    BehavioralReceiptContext,
    BehavioralReceiptStore,
    ReceiptReservation,
    RESERVED,
    redacted_derived_artifact_native_binding,
    redacted_receipt_context,
    request_fingerprint,
)


ONE_USE_ARTIFACT_WORKFLOW = "derived_artifact_one_use_v1"
_SOURCE_REF = re.compile(r"source_ref:[0-9a-f]{64}\Z")
_HASH_REF = re.compile(r"[a-z][a-z0-9_]*:[0-9a-f]{64}\Z")
class OneUseArtifactDenied(RuntimeError):
    """An exact capture, review, policy, or runtime prerequisite is unavailable."""


def _captured_json(record: Mapping[str, Any], *, request: bool = False) -> Any:
    """Decode signed capture JSON while refusing duplicate-key ambiguity."""

    field_name = "request_body" if request else "response_body"
    raw = record.get(field_name)
    if not isinstance(raw, str) or len(raw) > 65_536:
        raise OneUseArtifactDenied("one_use_capture_json_missing")

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate captured JSON key")
            result[key] = value
        return result

    import json

    try:
        value = json.loads(raw, object_pairs_hook=unique)
    except (TypeError, ValueError) as exc:
        raise OneUseArtifactDenied("one_use_capture_json_ambiguous") from exc
    if not isinstance(value, dict):
        raise OneUseArtifactDenied("one_use_capture_json_invalid")
    return value


def _captured_first_use_ref(
    *, ledger: ValueLineageLedger, candidate: ArtifactLineageCandidate,
    consumer_method: str, consumer_url: str, response: Mapping[str, Any],
) -> str:
    return stable_hash("derived_one_use_captured_first_use", {
        "capture_digest": ledger.capture_digest,
        "source_ref": candidate.consumer_source_ref,
        "method": consumer_method,
        "url_ref": stable_hash("derived_one_use_url", consumer_url),
        "status": 200,
        "response_body_hash": body_hash(dict(response)),
    })


def _owned_ref(resource: str, marker: str, *, control: bool = False) -> str:
    return stable_hash(
        "one_use_control_resource" if control else "one_use_owned_resource",
        {"marker": marker, "resource": resource},
    )


def _constraints(
    candidate: ArtifactLineageCandidate, *,
    owned_resource_ref: str, member_handle_ref: str, member_email_ref: str,
    target_origin: str, method: str, url: str,
) -> ObservedCapabilityConstraints:
    unknown = ObservedConstraintAxis("unknown")
    return ObservedCapabilityConstraints.build({
        "issuer": unknown,
        "subject": ObservedConstraintAxis(
            "issue_context", candidate.producer_source_ref, member_handle_ref,
        ),
        "audience": ObservedConstraintAxis(
            "issue_context", candidate.producer_source_ref, member_email_ref,
        ),
        "resource": ObservedConstraintAxis(
            "issue_context", candidate.producer_source_ref, owned_resource_ref,
        ),
        "tenant": unknown,
        "operation": ObservedConstraintAxis(
            "use_context", candidate.consumer_source_ref,
            stable_hash("derived_one_use_operation", {
                "method": method, "url": url,
            }),
        ),
        "origin": ObservedConstraintAxis(
            "use_context", candidate.consumer_source_ref,
            stable_hash("derived_one_use_origin", target_origin),
        ),
        "lifetime": unknown,
        "use_count": ObservedConstraintAxis(
            "issue_context", candidate.producer_source_ref,
            stable_hash("derived_one_use_max_uses", 1),
        ),
        "revocation": unknown,
    })


def _capture_bindings(
    ledger: ValueLineageLedger, candidate: ArtifactLineageCandidate, *,
    target_origin: str, owner_persona_id: str, member_persona_id: str,
    creation_a_source_ref: str, creation_b_source_ref: str,
    creation_marker_locator: ValueLocator,
    creation_a_resource_locator: ValueLocator,
    creation_b_body_locator: ValueLocator,
    creation_b_resource_locator: ValueLocator,
    issue_request_resource_locator: ValueLocator,
    issue_resource_locator: ValueLocator,
    issue_member_locator: ValueLocator,
    issue_recipient_locator: ValueLocator,
    issue_max_uses_locator: ValueLocator,
    first_use_request_resource_locator: ValueLocator,
    first_use_resource_locator: ValueLocator,
    first_use_effect_locator: ValueLocator,
    member_handle: str, member_email: str, marker: str, control_body: str,
    assertions: OneUseResponseAssertions,
) -> tuple[str, str, str]:
    """Bind two fresh owned resources, issuance, and the consumed first read."""

    observations = {item.source_ref: item for item in ledger.observations}
    source_a = observations.get(creation_a_source_ref)
    source_b = observations.get(creation_b_source_ref)
    issue = observations.get(candidate.producer_source_ref)
    first = observations.get(candidate.consumer_source_ref)
    if (
        any(item is None for item in (source_a, source_b, issue, first))
        or len({creation_a_source_ref, creation_b_source_ref,
                candidate.producer_source_ref, candidate.consumer_source_ref}) != 4
        or not source_a.record_index < source_b.record_index < issue.record_index < first.record_index
        or any(item.world_ref != stable_hash("world", owner_persona_id)
               for item in (source_a, source_b, issue))
        or first.world_ref != stable_hash("world", member_persona_id)
        or candidate.producer_locator.kind is not LocatorKind.RESPONSE_JSON
        or candidate.consumer_locator.kind is LocatorKind.RESPONSE_JSON
    ):
        raise OneUseArtifactDenied("one_use_capture_order_or_actor_invalid")
    records = (
        ledger._record(creation_a_source_ref),
        ledger._record(creation_b_source_ref),
        ledger._record(candidate.producer_source_ref),
        ledger._record(candidate.consumer_source_ref),
    )
    create_a, create_b, producer, first_use = records
    if (
        any(_origin(str(record.get("url") or "")) != target_origin for record in records)
        or any(bool(record.get(flag)) for record in records for flag in (
            "request_truncated", "request_body_truncated",
            "response_truncated", "response_body_truncated",
        ))
        or any(str(record.get("method") or "").upper() != "POST"
               for record in (create_a, create_b, producer))
        or str(first_use.get("method") or "").upper() != "GET"
        or create_a.get("url") != create_b.get("url")
        or any(type(record.get("response_status")) is not int for record in records)
        or create_a["response_status"] != assertions.creation_status
        or create_b["response_status"] != assertions.creation_status
        or producer["response_status"] != assertions.issue_status
        or first_use["response_status"] != 200
    ):
        raise OneUseArtifactDenied("one_use_capture_response_invalid")
    # Decode all JSON-bearing records once with duplicate-key rejection, even
    # if a selected locator names only one field of each object.
    for record in (create_a, create_b, producer):
        _captured_json(record, request=True)
        _captured_json(record)
    first_body = _captured_json(first_use)
    if (
        _unambiguous_locator_value(create_a, creation_marker_locator) != marker
        or _unambiguous_locator_value(create_b, creation_b_body_locator) != control_body
    ):
        raise OneUseArtifactDenied("one_use_owned_marker_unconfirmed")
    owned_resource = _unambiguous_locator_value(create_a, creation_a_resource_locator)
    control_resource = _unambiguous_locator_value(create_b, creation_b_resource_locator)
    if (
        type(owned_resource) is not str or not 1 <= len(owned_resource) <= 256
        or type(control_resource) is not str or not 1 <= len(control_resource) <= 256
        or owned_resource == control_resource
        or _unambiguous_locator_value(producer, issue_request_resource_locator) != owned_resource
        or _unambiguous_locator_value(producer, issue_resource_locator) != owned_resource
        or _unambiguous_locator_value(first_use, first_use_request_resource_locator) != owned_resource
        or _unambiguous_locator_value(first_use, first_use_resource_locator) != owned_resource
    ):
        raise OneUseArtifactDenied("one_use_resource_binding_invalid")
    issued_member = _unambiguous_locator_value(producer, issue_member_locator)
    issued_recipient = _unambiguous_locator_value(producer, issue_recipient_locator)
    issued_max_uses = _unambiguous_locator_value(producer, issue_max_uses_locator)
    observed_handle = _unambiguous_locator_value(producer, candidate.producer_locator)
    consumed_handle = _unambiguous_locator_value(first_use, candidate.consumer_locator)
    if (
        type(issued_member) is not str or issued_member != member_handle
        or type(issued_recipient) is not str
        or issued_recipient.strip().casefold() != member_email.strip().casefold()
        or type(issued_max_uses) is not int or issued_max_uses != 1
        or type(observed_handle) is not str or len(observed_handle) < 16
        or consumed_handle != observed_handle
        or observed_handle in {owned_resource, control_resource, member_handle, marker}
        or _unambiguous_locator_value(first_use, first_use_effect_locator) != marker
        or _json_value(first_body, first_use_effect_locator.pointer) != marker
    ):
        raise OneUseArtifactDenied("one_use_issue_or_first_read_unconfirmed")
    try:
        required = ledger.artifact_required_sources(candidate)
    except Exception as exc:
        raise OneUseArtifactDenied("one_use_source_closure_ambiguous") from exc
    if creation_a_source_ref not in required:
        raise OneUseArtifactDenied("one_use_owned_creation_not_required")
    consumer = ledger.rehydrate_artifact_consumer(candidate)
    return owned_resource, control_resource, _captured_first_use_ref(
        ledger=ledger, candidate=candidate, consumer_method=consumer.method,
        consumer_url=consumer.url, response=first_body,
    )


@dataclass(frozen=True, repr=False)
class OneUseResponseAssertions:
    """Reviewed target-specific statuses and JSON signals, never authority."""

    wrong_actor_denial: ResponseAssertion
    wrong_artifact_denial: ResponseAssertion
    replay_denial: ResponseAssertion
    cleanup_ack: ResponseAssertion
    post_cleanup_denial: ResponseAssertion
    creation_status: int
    issue_status: int
    cleanup_method: str

    def __post_init__(self) -> None:
        assertions = (
            self.wrong_actor_denial, self.wrong_artifact_denial,
            self.replay_denial, self.cleanup_ack, self.post_cleanup_denial,
        )
        if (
            any(not isinstance(item, ResponseAssertion) for item in assertions)
            or any(item.status not in {401, 403, 404} for item in (
                self.wrong_actor_denial, self.wrong_artifact_denial,
                self.replay_denial, self.post_cleanup_denial,
            ))
            or not 200 <= self.cleanup_ack.status < 300
            or type(self.creation_status) is not int
            or not 200 <= self.creation_status < 300
            or type(self.issue_status) is not int
            or not 200 <= self.issue_status < 300
            or self.cleanup_method not in {"PATCH", "DELETE", "POST"}
        ):
            raise ValueError("one-use reviewed response assertions are invalid")

    def reference(self) -> str:
        return stable_hash("one_use_response_assertions", {
            "assertions": [
                {"status": item.status, "locator": item.locator.to_dict(),
                 "expected_value": item.expected_value}
                for item in (
                    self.wrong_actor_denial, self.wrong_artifact_denial,
                    self.replay_denial, self.cleanup_ack,
                    self.post_cleanup_denial,
                )
            ],
            "creation_status": self.creation_status,
            "issue_status": self.issue_status,
            "cleanup_method": self.cleanup_method,
        })


def _resource_binding_ref(plan: OneUseArtifactPlan) -> str:
    return stable_hash("one_use_resource_bindings", {
        "creation_a_source_ref": plan.creation_a_source_ref,
        "creation_b_source_ref": plan.creation_b_source_ref,
        "locators": {
            name: getattr(plan, name).to_dict()
            for name in (
                "creation_marker_locator", "creation_a_resource_locator",
                "creation_b_body_locator", "creation_b_resource_locator",
                "issue_request_resource_locator", "issue_resource_locator",
                "issue_member_locator", "issue_recipient_locator",
                "issue_max_uses_locator", "first_use_request_resource_locator",
                "first_use_resource_locator", "first_use_effect_locator",
                "wrong_artifact_resource_locator",
                "owner_control_a_resource_locator",
                "owner_control_b_resource_locator",
                "owner_control_response_resource_locator",
                "cleanup_a_resource_locator", "cleanup_b_resource_locator",
            )
        },
        "owned_resource_ref": plan.owned_resource_ref,
        "control_resource_ref": plan.control_resource_ref,
        "member_handle_ref": plan.member_handle_ref,
        "member_email_ref": plan.member_email_ref,
    })


@dataclass(frozen=True, repr=False)
class OneUseArtifactPlan:
    plan_ref: str
    candidate: ArtifactLineageCandidate
    capture_digest: str
    target_origin: str
    owner_persona_id: str
    member_persona_id: str
    creation_a_source_ref: str
    creation_b_source_ref: str
    owned_resource_ref: str
    control_resource_ref: str
    resource_binding_ref: str
    observed_constraints: ObservedCapabilityConstraints
    captured_first_use_ref: str
    owned_resource: str = field(repr=False, compare=False)
    control_resource: str = field(repr=False, compare=False)
    marker: str = field(repr=False, compare=False)
    control_body: str = field(repr=False, compare=False)
    member_handle: str = field(repr=False, compare=False)
    member_email: str = field(repr=False, compare=False)
    marker_ref: str
    control_body_ref: str
    member_handle_ref: str
    member_email_ref: str
    creation_marker_locator: ValueLocator
    creation_a_resource_locator: ValueLocator
    creation_b_body_locator: ValueLocator
    creation_b_resource_locator: ValueLocator
    issue_request_resource_locator: ValueLocator
    issue_resource_locator: ValueLocator
    issue_member_locator: ValueLocator
    issue_recipient_locator: ValueLocator
    issue_max_uses_locator: ValueLocator
    first_use_request_resource_locator: ValueLocator
    first_use_resource_locator: ValueLocator
    first_use_effect_locator: ValueLocator
    wrong_artifact_resource_locator: ValueLocator
    owner_control_a_resource_locator: ValueLocator
    owner_control_b_resource_locator: ValueLocator
    owner_control_response_resource_locator: ValueLocator
    cleanup_a_resource_locator: ValueLocator
    cleanup_b_resource_locator: ValueLocator
    assertions: OneUseResponseAssertions = field(repr=False, compare=False)
    wrong_actor: ProfileRequest = field(repr=False, compare=False)
    wrong_artifact: ProfileRequest = field(repr=False, compare=False)
    replay: ProfileRequest = field(repr=False, compare=False)
    owner_control_a: ProfileRequest = field(repr=False, compare=False)
    owner_control_b: ProfileRequest = field(repr=False, compare=False)
    cleanup_a: ProfileRequest = field(repr=False, compare=False)
    cleanup_b: ProfileRequest = field(repr=False, compare=False)
    post_cleanup_export: ProfileRequest = field(repr=False, compare=False)
    post_cleanup_a: ProfileRequest = field(repr=False, compare=False)
    post_cleanup_b: ProfileRequest = field(repr=False, compare=False)
    envelope_id: str
    envelope_signature: str
    policy_digest: str
    scope_ref: str
    receipt_context: BehavioralReceiptContext
    executable: bool = False
    finding_authority: bool = False

    @property
    def phases(self) -> tuple[ProfileRequest, ...]:
        return (
            self.wrong_actor, self.wrong_artifact, self.replay,
            self.owner_control_a, self.owner_control_b,
            self.cleanup_a, self.cleanup_b,
            self.post_cleanup_export, self.post_cleanup_a, self.post_cleanup_b,
        )

    def _identity(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate.candidate_id,
            "artifact_ref": self.candidate.artifact_ref,
            "capture_digest": self.capture_digest,
            "target_origin": self.target_origin,
            "owner_ref": stable_hash("world", self.owner_persona_id),
            "member_ref": stable_hash("world", self.member_persona_id),
            "creation_a_source_ref": self.creation_a_source_ref,
            "creation_b_source_ref": self.creation_b_source_ref,
            "owned_resource_ref": self.owned_resource_ref,
            "control_resource_ref": self.control_resource_ref,
            "resource_binding_ref": self.resource_binding_ref,
            "observed_constraints_ref": self.observed_constraints.evidence_ref,
            "captured_first_use_ref": self.captured_first_use_ref,
            "marker_ref": self.marker_ref,
            "control_body_ref": self.control_body_ref,
            "member_handle_ref": self.member_handle_ref,
            "member_email_ref": self.member_email_ref,
            "assertions_ref": self.assertions.reference(),
            "requests": [item.request_ref for item in self.phases],
            "envelope_id": self.envelope_id,
            "envelope_signature": self.envelope_signature,
            "policy_digest": self.policy_digest,
            "scope_ref": self.scope_ref,
            "receipt_context": self.receipt_context.to_dict(),
        }

    def validate(self) -> None:
        for item in self.phases:
            item.validate()
        if (
            not isinstance(self.assertions, OneUseResponseAssertions)
            or any(not isinstance(getattr(self, name), ValueLocator) for name in (
                "creation_marker_locator", "creation_a_resource_locator",
                "creation_b_body_locator", "creation_b_resource_locator",
                "issue_request_resource_locator", "issue_resource_locator",
                "issue_member_locator", "issue_recipient_locator",
                "issue_max_uses_locator", "first_use_request_resource_locator",
                "first_use_resource_locator", "first_use_effect_locator",
                "wrong_artifact_resource_locator",
                "owner_control_a_resource_locator",
                "owner_control_b_resource_locator",
                "owner_control_response_resource_locator",
                "cleanup_a_resource_locator", "cleanup_b_resource_locator",
            ))
        ):
            raise OneUseArtifactDenied("one_use_plan_changed")
        if (
            self.plan_ref != stable_hash("derived_artifact_one_use_plan", self._identity())
            or self.candidate.consumer_world_ref != stable_hash("world", self.member_persona_id)
            or self.candidate.producer_world_ref != stable_hash("world", self.owner_persona_id)
            or self.owner_persona_id == self.member_persona_id
            or self.owned_resource == self.control_resource
            or self.owned_resource_ref != _owned_ref(self.owned_resource, self.marker)
            or self.control_resource_ref != _owned_ref(self.control_resource, self.marker, control=True)
            or self.resource_binding_ref != _resource_binding_ref(self)
            or self.creation_a_resource_locator != self.creation_b_resource_locator
            or self.owner_control_a_resource_locator != self.owner_control_b_resource_locator
            or self.owner_control_response_resource_locator.kind is not LocatorKind.RESPONSE_JSON
            or self.cleanup_a_resource_locator != self.cleanup_b_resource_locator
            or self.member_handle_ref != _member_handle_ref(self.member_handle, self.marker)
            or self.member_email_ref != _member_email_ref(self.member_email, self.marker)
            or self.marker_ref != stable_hash("one_use_marker", self.marker)
            or self.control_body_ref != stable_hash("one_use_control_body", {
                "marker": self.marker, "body": self.control_body,
            })
            or self.observed_constraints != _constraints(
                self.candidate, owned_resource_ref=self.owned_resource_ref,
                member_handle_ref=self.member_handle_ref,
                member_email_ref=self.member_email_ref,
                target_origin=self.target_origin, method=self.replay.method,
                url=self.replay.url,
            )
            or self.receipt_context != redacted_receipt_context(
                target_origin=self.target_origin, envelope_id=self.envelope_id,
                source_persona_id=self.owner_persona_id,
                peer_persona_id=self.member_persona_id,
            )
            or self.replay.method != "GET"
            or self.replay.actor_persona_id != self.member_persona_id
            or self.wrong_actor.method != self.replay.method
            or self.wrong_actor.url != self.replay.url
            or self.wrong_actor.actor_persona_id != self.owner_persona_id
            or self.wrong_artifact.method != self.replay.method
            or self.wrong_artifact.actor_persona_id != self.member_persona_id
            or self.owner_control_a.method != "GET"
            or self.owner_control_b.method != "GET"
            or self.owner_control_a.actor_persona_id != self.owner_persona_id
            or self.owner_control_b.actor_persona_id != self.owner_persona_id
            or self.cleanup_a.actor_persona_id != self.owner_persona_id
            or self.cleanup_b.actor_persona_id != self.owner_persona_id
            or self.cleanup_a.method != self.assertions.cleanup_method
            or self.cleanup_b.method != self.assertions.cleanup_method
            or self.post_cleanup_export.url != self.replay.url
            or self.post_cleanup_export.method != self.replay.method
            or self.post_cleanup_export.actor_persona_id != self.member_persona_id
            or self.post_cleanup_a.url != self.owner_control_a.url
            or self.post_cleanup_b.url != self.owner_control_b.url
            or self.post_cleanup_a.actor_persona_id != self.owner_persona_id
            or self.post_cleanup_b.actor_persona_id != self.owner_persona_id
            or any(_origin(item.url) != self.target_origin for item in self.phases)
            or self.executable or self.finding_authority
        ):
            raise OneUseArtifactDenied("one_use_plan_changed")

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return {
            "mode": ONE_USE_ARTIFACT_WORKFLOW,
            "plan_ref": self.plan_ref,
            "candidate_id": self.candidate.candidate_id,
            "artifact_ref": self.candidate.artifact_ref,
            "owned_resource_ref": self.owned_resource_ref,
            "control_resource_ref": self.control_resource_ref,
            "resource_binding_ref": self.resource_binding_ref,
            "observed_constraints": self.observed_constraints.to_dict(),
            "captured_first_use_ref": self.captured_first_use_ref,
            "assertions_ref": self.assertions.reference(),
            "requests": [item.redacted_summary() for item in self.phases],
            "executable": False,
            "finding_authority": False,
            "promotion_authority": False,
        }


def _wrong_artifact_url(first_url: str, other_url: str, first_id: str, other_id: str) -> bool:
    try:
        first, other = urlsplit(first_url), urlsplit(other_url)
    except ValueError:
        return False
    if (
        first.scheme != other.scheme or first.netloc != other.netloc
        or first.query != other.query or first.fragment or other.fragment
    ):
        return False
    from urllib.parse import unquote

    first_parts = [unquote(part) for part in first.path.split("/") if part]
    other_parts = [unquote(part) for part in other.path.split("/") if part]
    changed = [index for index, (a, b) in enumerate(zip(first_parts, other_parts)) if a != b]
    return bool(
        len(first_parts) == len(other_parts) and len(changed) == 1
        and first_parts[changed[0]] == first_id
        and other_parts[changed[0]] == other_id
    )


def compile_one_use_artifact_experiment(
    ledger: ValueLineageLedger,
    candidate: ArtifactLineageCandidate,
    *,
    target_origin: str,
    owner_persona_id: str,
    member_persona_id: str,
    creation_a_source_ref: str,
    creation_b_source_ref: str,
    creation_marker_locator: ValueLocator,
    creation_a_resource_locator: ValueLocator,
    creation_b_body_locator: ValueLocator,
    creation_b_resource_locator: ValueLocator,
    issue_request_resource_locator: ValueLocator,
    issue_resource_locator: ValueLocator,
    issue_member_locator: ValueLocator,
    issue_recipient_locator: ValueLocator,
    issue_max_uses_locator: ValueLocator,
    first_use_request_resource_locator: ValueLocator,
    first_use_resource_locator: ValueLocator,
    first_use_effect_locator: ValueLocator,
    wrong_artifact_resource_locator: ValueLocator,
    owner_control_a_resource_locator: ValueLocator,
    owner_control_b_resource_locator: ValueLocator,
    owner_control_response_resource_locator: ValueLocator,
    cleanup_a_resource_locator: ValueLocator,
    cleanup_b_resource_locator: ValueLocator,
    member_handle: str,
    member_email: str,
    marker: str,
    control_body: str,
    member_headers: Mapping[str, str],
    wrong_actor: ProfileRequest,
    wrong_artifact: ProfileRequest,
    owner_control_a: ProfileRequest,
    owner_control_b: ProfileRequest,
    cleanup_a: ProfileRequest,
    cleanup_b: ProfileRequest,
    assertions: OneUseResponseAssertions,
    envelope: AuthorizationEnvelope,
    executor: PolicyExecutor,
    scope_ref: str,
) -> OneUseArtifactPlan:
    """Compile exact first-use lineage and reviewed requests without target I/O."""

    if (
        not isinstance(ledger, ValueLineageLedger)
        or not isinstance(candidate, ArtifactLineageCandidate)
        or not isinstance(envelope, AuthorizationEnvelope)
        or not isinstance(executor, PolicyExecutor)
        or not isinstance(assertions, OneUseResponseAssertions)
    ):
        raise OneUseArtifactDenied("one_use_compiler_dependencies_invalid")
    origin = _origin(target_origin)
    if origin is None or target_origin != origin:
        raise OneUseArtifactDenied("one_use_target_origin_invalid")
    try:
        envelope.authorize_action(target_origin=origin, workflow=ONE_USE_ARTIFACT_WORKFLOW)
        consumer = ledger.rehydrate_artifact_consumer(candidate)
    except Exception as exc:
        raise OneUseArtifactDenied("one_use_artifact_or_envelope_unavailable") from exc
    if (
        owner_persona_id == member_persona_id
        or candidate.producer_world_ref != stable_hash("world", owner_persona_id)
        or candidate.consumer_world_ref != stable_hash("world", member_persona_id)
        or consumer.method != "GET"
        or _origin(consumer.url) != origin
        or not isinstance(marker, str)
        or re.fullmatch(r"owned(?:-one-use)?-canary-[0-9a-f]{24,64}", marker) is None
        or not isinstance(control_body, str) or not control_body or control_body == marker
        or not isinstance(member_handle, str) or not 1 <= len(member_handle) <= 128
        or not isinstance(member_email, str) or not 3 <= len(member_email) <= 320
        or "@" not in member_email
        or not isinstance(scope_ref, str) or _HASH_REF.fullmatch(scope_ref) is None
        or any(not isinstance(item, ValueLocator) for item in (
            creation_marker_locator, creation_a_resource_locator,
            creation_b_body_locator, creation_b_resource_locator,
            issue_request_resource_locator, issue_resource_locator,
            issue_member_locator, issue_recipient_locator, issue_max_uses_locator,
            first_use_request_resource_locator, first_use_resource_locator,
            first_use_effect_locator, wrong_artifact_resource_locator,
            owner_control_a_resource_locator, owner_control_b_resource_locator,
            owner_control_response_resource_locator,
            cleanup_a_resource_locator, cleanup_b_resource_locator,
        ))
        or not isinstance(creation_a_source_ref, str)
        or _SOURCE_REF.fullmatch(creation_a_source_ref) is None
        or not isinstance(creation_b_source_ref, str)
        or _SOURCE_REF.fullmatch(creation_b_source_ref) is None
    ):
        raise OneUseArtifactDenied("one_use_capture_or_profile_invalid")
    if (
        creation_marker_locator.kind is not LocatorKind.REQUEST_JSON
        or creation_b_body_locator.kind is not LocatorKind.REQUEST_JSON
        or creation_a_resource_locator.kind is not LocatorKind.RESPONSE_JSON
        or creation_b_resource_locator.kind is not LocatorKind.RESPONSE_JSON
        or issue_request_resource_locator.kind is LocatorKind.RESPONSE_JSON
        or issue_resource_locator.kind is not LocatorKind.RESPONSE_JSON
        or issue_member_locator.kind is not LocatorKind.RESPONSE_JSON
        or issue_recipient_locator.kind is not LocatorKind.REQUEST_JSON
        or issue_max_uses_locator.kind is not LocatorKind.RESPONSE_JSON
        or first_use_request_resource_locator.kind is LocatorKind.RESPONSE_JSON
        or first_use_resource_locator.kind is not LocatorKind.RESPONSE_JSON
        or first_use_effect_locator.kind is not LocatorKind.RESPONSE_JSON
        or creation_a_resource_locator != creation_b_resource_locator
        or owner_control_a_resource_locator != owner_control_b_resource_locator
        or owner_control_response_resource_locator.kind is not LocatorKind.RESPONSE_JSON
        or cleanup_a_resource_locator != cleanup_b_resource_locator
        or any(locator.kind is LocatorKind.RESPONSE_JSON for locator in (
            wrong_artifact_resource_locator, owner_control_a_resource_locator,
            owner_control_b_resource_locator, cleanup_a_resource_locator,
            cleanup_b_resource_locator,
        ))
    ):
        raise OneUseArtifactDenied("one_use_locator_kind_invalid")
    try:
        owned_resource, control_resource, first_ref = _capture_bindings(
            ledger, candidate, target_origin=origin,
        owner_persona_id=owner_persona_id,
        member_persona_id=member_persona_id,
        creation_a_source_ref=creation_a_source_ref,
        creation_b_source_ref=creation_b_source_ref,
        creation_marker_locator=creation_marker_locator,
        creation_a_resource_locator=creation_a_resource_locator,
        creation_b_body_locator=creation_b_body_locator,
        creation_b_resource_locator=creation_b_resource_locator,
        issue_request_resource_locator=issue_request_resource_locator,
        issue_resource_locator=issue_resource_locator,
        issue_member_locator=issue_member_locator,
        issue_recipient_locator=issue_recipient_locator,
        issue_max_uses_locator=issue_max_uses_locator,
        first_use_request_resource_locator=first_use_request_resource_locator,
        first_use_resource_locator=first_use_resource_locator,
        first_use_effect_locator=first_use_effect_locator,
        member_handle=member_handle, member_email=member_email,
            marker=marker, control_body=control_body, assertions=assertions,
        )
    except DerivedArtifactExperimentDenied as exc:
        raise OneUseArtifactDenied("one_use_capture_json_ambiguous") from exc
    for item in (
        wrong_actor, wrong_artifact, owner_control_a, owner_control_b,
        cleanup_a, cleanup_b,
    ):
        if not isinstance(item, ProfileRequest):
            raise OneUseArtifactDenied("one_use_profile_request_invalid")
        item.validate()
        if _origin(item.url) != origin:
            raise OneUseArtifactDenied("one_use_profile_scope_invalid")
    observed_headers = {str(key).lower(): str(value) for key, value in consumer.headers.items()}
    supplied_headers = {str(key).lower(): str(value) for key, value in member_headers.items()}
    if any(supplied_headers.get(key) != value for key, value in observed_headers.items()):
        raise OneUseArtifactDenied("one_use_captured_headers_changed")
    try:
        handle = _unambiguous_locator_value(
            ledger._record(candidate.producer_source_ref), candidate.producer_locator
        )
    except DerivedArtifactExperimentDenied as exc:
        raise OneUseArtifactDenied("one_use_capture_json_ambiguous") from exc
    profile_source = stable_hash("one_use_profile", scope_ref)
    # Native browser capture represents a bodyless GET as an empty string;
    # ProfileRequest uses None for the same wire request.
    replay_body = None if consumer.body == "" else consumer.body
    replay = ProfileRequest.build(
        method=consumer.method, url=consumer.url, body=replay_body,
        headers=member_headers,
        actor_persona_id=member_persona_id,
        target_owner_persona_id=owner_persona_id,
        expected_side_effect="read_owned_marker", proof_goal="replay_one_use_handle",
        source_ref=consumer.source_ref,
    )
    def post_read(source: ProfileRequest, *, goal: str) -> ProfileRequest:
        return ProfileRequest.build(
            method=source.method, url=source.url, body=source.body,
            headers=dict(source.headers), actor_persona_id=source.actor_persona_id,
            target_owner_persona_id=owner_persona_id,
            expected_side_effect="observe_owned_cleanup", proof_goal=goal,
            source_ref=profile_source,
        )
    post_cleanup_export = post_read(replay, goal="post_cleanup_export_denial")
    post_cleanup_a = post_read(owner_control_a, goal="post_cleanup_a_denial")
    post_cleanup_b = post_read(owner_control_b, goal="post_cleanup_b_denial")
    if (
        wrong_actor.method != replay.method or wrong_actor.url != replay.url
        or wrong_actor.body != replay.body
        or wrong_actor.headers != replay.headers
        or wrong_actor.actor_persona_id != owner_persona_id
        or wrong_artifact.method != replay.method
        or wrong_artifact.actor_persona_id != member_persona_id
        or wrong_artifact.body != replay.body
        or wrong_artifact.headers != replay.headers
        or not _wrong_artifact_url(
            replay.url, wrong_artifact.url, owned_resource, control_resource
        )
        or _locator_value(
            {"url": wrong_artifact.url, "request_body": wrong_artifact.body},
            wrong_artifact_resource_locator,
        ) != control_resource
        or _locator_value(
            {"url": wrong_artifact.url, "request_body": wrong_artifact.body},
            candidate.consumer_locator,
        ) != handle
        or any(item.method != "GET" or item.actor_persona_id != owner_persona_id
               for item in (owner_control_a, owner_control_b))
        or _locator_value(
            {"url": owner_control_a.url, "request_body": owner_control_a.body},
            owner_control_a_resource_locator,
        ) != owned_resource
        or _locator_value(
            {"url": owner_control_b.url, "request_body": owner_control_b.body},
            owner_control_b_resource_locator,
        ) != control_resource
        or any(item.actor_persona_id != owner_persona_id
               or item.method != assertions.cleanup_method
               for item in (cleanup_a, cleanup_b))
        or _locator_value(
            {"url": cleanup_a.url, "request_body": cleanup_a.body},
            cleanup_a_resource_locator,
        ) != owned_resource
        or _locator_value(
            {"url": cleanup_b.url, "request_body": cleanup_b.body},
            cleanup_b_resource_locator,
        ) != control_resource
    ):
        raise OneUseArtifactDenied("one_use_profile_resource_or_actor_mismatch")
    values: dict[str, Any] = {
        "plan_ref": "",
        "candidate": candidate, "capture_digest": ledger.capture_digest,
        "target_origin": origin, "owner_persona_id": owner_persona_id,
        "member_persona_id": member_persona_id,
        "creation_a_source_ref": creation_a_source_ref,
        "creation_b_source_ref": creation_b_source_ref,
        "owned_resource_ref": _owned_ref(owned_resource, marker),
        "control_resource_ref": _owned_ref(control_resource, marker, control=True),
        "resource_binding_ref": "",
        "observed_constraints": _constraints(
            candidate, owned_resource_ref=_owned_ref(owned_resource, marker),
            member_handle_ref=_member_handle_ref(member_handle, marker),
            member_email_ref=_member_email_ref(member_email, marker),
            target_origin=origin, method=replay.method, url=replay.url,
        ),
        "captured_first_use_ref": first_ref,
        "owned_resource": owned_resource,
        "control_resource": control_resource,
        "marker": marker, "control_body": control_body,
        "member_handle": member_handle, "member_email": member_email,
        "marker_ref": stable_hash("one_use_marker", marker),
        "control_body_ref": stable_hash("one_use_control_body", {
            "marker": marker, "body": control_body,
        }),
        "member_handle_ref": _member_handle_ref(member_handle, marker),
        "member_email_ref": _member_email_ref(member_email, marker),
        "creation_marker_locator": creation_marker_locator,
        "creation_a_resource_locator": creation_a_resource_locator,
        "creation_b_body_locator": creation_b_body_locator,
        "creation_b_resource_locator": creation_b_resource_locator,
        "issue_request_resource_locator": issue_request_resource_locator,
        "issue_resource_locator": issue_resource_locator,
        "issue_member_locator": issue_member_locator,
        "issue_recipient_locator": issue_recipient_locator,
        "issue_max_uses_locator": issue_max_uses_locator,
        "first_use_request_resource_locator": first_use_request_resource_locator,
        "first_use_resource_locator": first_use_resource_locator,
        "first_use_effect_locator": first_use_effect_locator,
        "wrong_artifact_resource_locator": wrong_artifact_resource_locator,
        "owner_control_a_resource_locator": owner_control_a_resource_locator,
        "owner_control_b_resource_locator": owner_control_b_resource_locator,
        "owner_control_response_resource_locator": owner_control_response_resource_locator,
        "cleanup_a_resource_locator": cleanup_a_resource_locator,
        "cleanup_b_resource_locator": cleanup_b_resource_locator,
        "assertions": assertions,
        "wrong_actor": wrong_actor, "wrong_artifact": wrong_artifact,
        "replay": replay, "owner_control_a": owner_control_a,
        "owner_control_b": owner_control_b,
        "cleanup_a": cleanup_a, "cleanup_b": cleanup_b,
        "post_cleanup_export": post_cleanup_export,
        "post_cleanup_a": post_cleanup_a, "post_cleanup_b": post_cleanup_b,
        "envelope_id": envelope.envelope_id,
        "envelope_signature": envelope.attestation_signature,
        "policy_digest": executor.policy.digest(),
        "scope_ref": scope_ref,
        "receipt_context": redacted_receipt_context(
            target_origin=origin, envelope_id=envelope.envelope_id,
            source_persona_id=owner_persona_id, peer_persona_id=member_persona_id,
        ),
    }
    draft = OneUseArtifactPlan(**values)
    values["resource_binding_ref"] = _resource_binding_ref(draft)
    draft = OneUseArtifactPlan(**values)
    values["plan_ref"] = stable_hash("derived_artifact_one_use_plan", draft._identity())
    plan = OneUseArtifactPlan(**values)
    plan.validate()
    return plan


@dataclass(frozen=True)
class OneUseArtifactResult:
    receipt: BehavioralExecutionReceipt
    verdict: str
    first_use_valid: bool
    wrong_actor_denied: bool
    wrong_artifact_denied: bool
    replay_effect_observed: bool
    replay_denied: bool
    cleanup_verified: bool
    finding_authority: bool = False
    promotion_authority: bool = False


def one_use_receipt_fingerprint(plan: OneUseArtifactPlan) -> str:
    plan.validate()
    return request_fingerprint({
        "mode": ONE_USE_ARTIFACT_WORKFLOW,
        "plan_ref": plan.plan_ref,
        "context": plan.receipt_context.to_dict(),
        "policy_digest": plan.policy_digest,
        "envelope_signature": plan.envelope_signature,
        "scope_ref": plan.scope_ref,
    })


def _matches_assertion(status: int, body: Any, assertion: ResponseAssertion) -> bool:
    actual = _locator_value({"response_body": body}, assertion.locator)
    return bool(
        status == assertion.status
        and type(actual) is type(assertion.expected_value)
        and actual == assertion.expected_value
    )


class OneUseArtifactRunner:
    """Spend one reviewed ten-request proof sequence and persist a redacted receipt."""

    def __init__(
        self,
        executors: Mapping[str, PersonaExecutorRoute],
        receipts: BehavioralReceiptStore,
    ) -> None:
        routes = dict(executors) if isinstance(executors, Mapping) else {}
        if (
            len(routes) != 2 or not isinstance(receipts, BehavioralReceiptStore)
            or any(not isinstance(persona_id, str) or not persona_id for persona_id in routes)
            or any(
                not isinstance(route, PersonaExecutorRoute)
                or route.persona_id != persona_id
                or not isinstance(route.executor, PolicyExecutor)
                for persona_id, route in routes.items()
            )
        ):
            raise OneUseArtifactDenied("one_use_persona_routes_invalid")
        owner, member = (route.executor for route in routes.values())
        if (
            owner is member or owner.raw_send is member.raw_send
            or owner.policy is not member.policy
        ):
            raise OneUseArtifactDenied("one_use_persona_routes_not_independent")
        self.executors = MappingProxyType(routes)
        self.policy = owner.policy
        self.receipts = receipts

    async def run(
        self,
        plan: OneUseArtifactPlan,
        *,
        envelope: AuthorizationEnvelope,
        ledger: ValueLineageLedger,
        native_binding: Optional[Mapping[str, Any]] = None,
        identity_url: Optional[str] = None,
        native_identity_recheck: Optional[
            Callable[[], Awaitable[NativePersonaAccountBinding]]
        ] = None,
        phase_recorder: Any = None,
        pre_reserved_receipt: ReceiptReservation | None = None,
    ) -> OneUseArtifactResult:
        if not isinstance(plan, OneUseArtifactPlan):
            raise OneUseArtifactDenied("one_use_plan_unavailable")
        plan.validate()
        if (
            set(self.executors) != {plan.owner_persona_id, plan.member_persona_id}
            or any(route.executor.policy is not self.policy for route in self.executors.values())
            or self.policy.digest() != plan.policy_digest
            or not isinstance(ledger, ValueLineageLedger)
            or ledger.capture_digest != plan.capture_digest
        ):
            raise OneUseArtifactDenied("one_use_runtime_or_capture_changed")
        if (
            not isinstance(envelope, AuthorizationEnvelope)
            or envelope.envelope_id != plan.envelope_id
            or envelope.attestation_signature != plan.envelope_signature
        ):
            raise OneUseArtifactDenied("one_use_authority_changed")
        try:
            envelope.authorize_action(
                target_origin=plan.target_origin, workflow=ONE_USE_ARTIFACT_WORKFLOW,
            )
            rebuilt = compile_one_use_artifact_experiment(
                ledger, plan.candidate,
                target_origin=plan.target_origin,
                owner_persona_id=plan.owner_persona_id,
                member_persona_id=plan.member_persona_id,
                creation_a_source_ref=plan.creation_a_source_ref,
                creation_b_source_ref=plan.creation_b_source_ref,
                creation_marker_locator=plan.creation_marker_locator,
                creation_a_resource_locator=plan.creation_a_resource_locator,
                creation_b_body_locator=plan.creation_b_body_locator,
                creation_b_resource_locator=plan.creation_b_resource_locator,
                issue_request_resource_locator=plan.issue_request_resource_locator,
                issue_resource_locator=plan.issue_resource_locator,
                issue_member_locator=plan.issue_member_locator,
                issue_recipient_locator=plan.issue_recipient_locator,
                issue_max_uses_locator=plan.issue_max_uses_locator,
                first_use_request_resource_locator=plan.first_use_request_resource_locator,
                first_use_resource_locator=plan.first_use_resource_locator,
                first_use_effect_locator=plan.first_use_effect_locator,
                wrong_artifact_resource_locator=plan.wrong_artifact_resource_locator,
                owner_control_a_resource_locator=plan.owner_control_a_resource_locator,
                owner_control_b_resource_locator=plan.owner_control_b_resource_locator,
                owner_control_response_resource_locator=plan.owner_control_response_resource_locator,
                cleanup_a_resource_locator=plan.cleanup_a_resource_locator,
                cleanup_b_resource_locator=plan.cleanup_b_resource_locator,
                member_handle=plan.member_handle, member_email=plan.member_email,
                marker=plan.marker, control_body=plan.control_body,
                member_headers=dict(plan.replay.headers),
                wrong_actor=plan.wrong_actor,
                wrong_artifact=plan.wrong_artifact,
                owner_control_a=plan.owner_control_a,
                owner_control_b=plan.owner_control_b,
                cleanup_a=plan.cleanup_a, cleanup_b=plan.cleanup_b,
                assertions=plan.assertions, envelope=envelope,
                executor=self.executors[plan.member_persona_id].executor,
                scope_ref=plan.scope_ref,
            )
        except OneUseArtifactDenied:
            raise
        except Exception as exc:
            raise OneUseArtifactDenied("one_use_capture_recheck_failed") from exc
        if rebuilt.plan_ref != plan.plan_ref or rebuilt.to_dict() != plan.to_dict():
            raise OneUseArtifactDenied("one_use_plan_recheck_changed")
        if native_binding is not None:
            if not callable(native_identity_recheck):
                raise OneUseArtifactDenied("one_use_native_identity_recheck_required")
            expected_url = identity_url or plan.target_origin + "/settings"
            try:
                parts = urlsplit(expected_url)
            except (TypeError, ValueError) as exc:
                raise OneUseArtifactDenied("one_use_native_identity_url_invalid") from exc
            if (
                _origin(expected_url) != plan.target_origin
                or parts.query or parts.fragment
                or parts.username is not None or parts.password is not None
            ):
                raise OneUseArtifactDenied("one_use_native_identity_url_invalid")
            native_binding = redacted_derived_artifact_native_binding(native_binding)
            if (
                native_binding["source_persona_ref"]
                != stable_hash("world", plan.owner_persona_id)
                or native_binding["peer_persona_ref"]
                != stable_hash("world", plan.member_persona_id)
                or native_binding["identity_url_ref"]
                != stable_hash("native_identity_url", expected_url)
                or native_binding["capture_ref"]
                != stable_hash("native_ordered_capture", ledger.capture_digest)
            ):
                raise OneUseArtifactDenied("one_use_native_binding_mismatch")
        if phase_recorder is not None:
            from .derived_artifact_one_use_independent_evidence import OneUsePhaseRecorder

            if not isinstance(phase_recorder, OneUsePhaseRecorder):
                raise OneUseArtifactDenied("one_use_phase_recorder_invalid")

        fingerprint = one_use_receipt_fingerprint(plan)
        if pre_reserved_receipt is None and self.receipts.load(fingerprint) is not None:
            raise OneUseArtifactDenied("one_use_receipt_already_spent")
        reserved_actions = []
        for item in plan.phases:
            decision = self.policy.evaluate_action(item.action())
            if not decision.allowed:
                raise OneUseArtifactDenied("one_use_preflight_policy_denied")
            reserved_actions.append((decision.action_class, endpoint_key(item.url)))
        budget = self.policy.budget
        budget_reservation_id, _reason = budget.try_reserve(reserved_actions)
        if budget_reservation_id is None:
            raise OneUseArtifactDenied("one_use_budget_unavailable")
        try:
            if pre_reserved_receipt is None:
                reservation = self.receipts.reserve(
                    fingerprint, context=plan.receipt_context,
                )
            else:
                reservation = pre_reserved_receipt
                stored = self.receipts.load(fingerprint)
                if (
                    not reservation.created
                    or not reservation.reservation_token
                    or reservation.receipt.fingerprint != fingerprint
                    or reservation.receipt.context != plan.receipt_context
                    or reservation.receipt.state != RESERVED
                    or stored is None
                    or stored.to_dict() != reservation.receipt.to_dict()
                ):
                    raise OneUseArtifactDenied("one_use_receipt_reservation_changed")
        except Exception:
            budget.release_reservation(budget_reservation_id)
            raise
        if not reservation.created:
            budget.release_reservation(budget_reservation_id)
            raise OneUseArtifactDenied("one_use_receipt_already_spent")

        next_phase = 0
        phase_steps: list[dict[str, Any]] = []

        async def send(index: int, item: ProfileRequest) -> tuple[int, Any]:
            nonlocal next_phase
            if index < next_phase:
                raise OneUseArtifactDenied("one_use_phase_repeated")
            if index > next_phase:
                budget.skip_reservation_entries(
                    budget_reservation_id, index - next_phase,
                )
            action = item.action()
            action.budget_reservation_id = budget_reservation_id
            before = budget.reservation_remaining(budget_reservation_id)
            try:
                status, response = await self.executors[
                    item.actor_persona_id
                ].executor.send_action(action, headers=dict(item.headers))
            except BaseException:
                next_phase = index + 1
                if budget.reservation_remaining(budget_reservation_id) == before:
                    # A failed transport may still have changed the target.
                    budget.record(
                        reserved_actions[index][0], endpoint_key(item.url),
                        reservation_id=budget_reservation_id,
                    )
                raise
            if status == DENIED_STATUS:
                budget.skip_reservation_entries(budget_reservation_id, 1)
            phase_steps.append({
                "index": index,
                "request_ref": item.request_ref,
                "actor_ref": stable_hash("world", item.actor_persona_id),
                "status": status,
                "response_body_hash": body_hash(response),
            })
            next_phase = index + 1
            return status, response

        cleanup_attempted = False
        cleanup_acknowledged = False
        cleanup_verified = False
        owner_a_valid = False
        owner_b_valid = False
        try:
            try:
                wrong_actor_status, wrong_actor_body = await send(0, plan.wrong_actor)
                wrong_artifact_status, wrong_artifact_body = await send(1, plan.wrong_artifact)
                replay_status, replay_body = await send(2, plan.replay)
                owner_a_status, owner_a_body = await send(3, plan.owner_control_a)
                owner_b_status, owner_b_body = await send(4, plan.owner_control_b)
                owner_a_valid = (
                    owner_a_status == 200
                    and _locator_value(
                        {"response_body": owner_a_body},
                        plan.owner_control_response_resource_locator,
                    ) == plan.owned_resource
                    and _locator_value(
                        {"response_body": owner_a_body},
                        plan.first_use_effect_locator,
                    ) == plan.marker
                )
                owner_b_valid = (
                    owner_b_status == 200
                    and _locator_value(
                        {"response_body": owner_b_body},
                        plan.owner_control_response_resource_locator,
                    ) == plan.control_resource
                    and _locator_value(
                        {"response_body": owner_b_body},
                        plan.first_use_effect_locator,
                    ) == plan.control_body
                )
            finally:
                cleanup_attempted = True
                try:
                    cleanup_a_status, cleanup_a_body = await send(5, plan.cleanup_a)
                finally:
                    cleanup_b_status, cleanup_b_body = await send(6, plan.cleanup_b)
            cleanup_acknowledged = (
                _matches_assertion(cleanup_a_status, cleanup_a_body, plan.assertions.cleanup_ack)
                and _matches_assertion(cleanup_b_status, cleanup_b_body, plan.assertions.cleanup_ack)
            )
            post_export_status, post_export_body = await send(7, plan.post_cleanup_export)
            post_a_status, post_a_body = await send(8, plan.post_cleanup_a)
            post_b_status, post_b_body = await send(9, plan.post_cleanup_b)
            wrong_actor_denied = (
                _matches_assertion(
                    wrong_actor_status, wrong_actor_body, plan.assertions.wrong_actor_denial,
                ) and _locator_value(
                    {"response_body": wrong_actor_body}, plan.first_use_effect_locator,
                ) != plan.marker
            )
            wrong_artifact_denied = (
                _matches_assertion(
                    wrong_artifact_status, wrong_artifact_body,
                    plan.assertions.wrong_artifact_denial,
                ) and _locator_value(
                    {"response_body": wrong_artifact_body}, plan.first_use_effect_locator,
                ) != plan.marker
            )
            replay_effect = (
                replay_status == 200
                and _locator_value(
                    {"response_body": replay_body}, plan.first_use_resource_locator,
                ) == plan.owned_resource
                and _locator_value(
                    {"response_body": replay_body}, plan.first_use_effect_locator,
                ) == plan.marker
            )
            replay_denied = (
                _matches_assertion(
                    replay_status, replay_body, plan.assertions.replay_denial,
                ) and _locator_value(
                    {"response_body": replay_body}, plan.first_use_effect_locator,
                ) != plan.marker
            )
            post_denied = all(
                _matches_assertion(status, body, plan.assertions.post_cleanup_denial)
                and _locator_value(
                    {"response_body": body}, plan.first_use_effect_locator,
                ) != plan.marker
                for status, body in (
                    (post_export_status, post_export_body),
                    (post_a_status, post_a_body), (post_b_status, post_b_body),
                )
            )
            cleanup_verified = bool(
                owner_a_valid and owner_b_valid and cleanup_acknowledged and post_denied
            )
            controls = bool(wrong_actor_denied and wrong_artifact_denied and cleanup_verified)
            verdict = (
                "vulnerable_one_use_replay_effect"
                if controls and replay_effect else
                "secure_one_use_honored"
                if controls and replay_denied else "inconclusive"
            )
            if native_binding is not None:
                continuity = await native_identity_recheck()
                if (
                    not isinstance(continuity, NativePersonaAccountBinding)
                    or continuity.source_persona_id != plan.owner_persona_id
                    or continuity.peer_persona_id != plan.member_persona_id
                    or stable_hash("native_identity_url", continuity.identity_url)
                    != native_binding["identity_url_ref"]
                ):
                    raise OneUseArtifactDenied("one_use_native_identity_changed")
            phase_evidence = {
                "schema_version": 1,
                "captured_first_use_ref": plan.captured_first_use_ref,
                "steps": phase_steps,
            }
            phase_evidence["evidence_ref"] = stable_hash(
                "derived_one_use_phase_evidence", phase_evidence,
            )
            outcome: dict[str, Any] = {
                "kind": "derived_artifact_one_use_experiment",
                "status": "completed",
                "plan_ref": plan.plan_ref,
                "artifact_ref": plan.candidate.artifact_ref,
                "owned_resource_ref": plan.owned_resource_ref,
                "control_resource_ref": plan.control_resource_ref,
                "resource_binding_ref": plan.resource_binding_ref,
                "observed_constraints": plan.observed_constraints.with_use_count_effect(
                    verdict=verdict,
                    phase_evidence_ref=phase_evidence["evidence_ref"],
                ).to_dict(),
                "verdict": verdict,
                "first_use_valid": True,
                "wrong_actor_denied": wrong_actor_denied,
                "wrong_artifact_denied": wrong_artifact_denied,
                "replay_effect_observed": replay_effect,
                "replay_denied": replay_denied,
                "owner_control_a_valid": owner_a_valid,
                "owner_control_b_valid": owner_b_valid,
                "cleanup_verified": cleanup_verified,
                "orphaned_owned_state_possible": not cleanup_verified,
                "cleanup_attention_required": not cleanup_verified,
                "phase_evidence": phase_evidence,
                "finding_authority": False,
                "promotion_authority": False,
            }
            if native_binding is not None:
                outcome["native_binding"] = dict(native_binding)
            owner_provenance = self.executors[plan.owner_persona_id].executor.provenance
            member_provenance = self.executors[plan.member_persona_id].executor.provenance
            if (
                isinstance(owner_provenance, ProvenanceSink)
                and owner_provenance is member_provenance
                and owner_provenance.action_blocks
                and owner_provenance.verify()
            ):
                outcome["provenance_root"] = owner_provenance.root()
            if phase_recorder is not None:
                independent = phase_recorder.evaluate_outcome(
                    outcome, receipt_id=reservation.receipt.receipt_id,
                )
                outcome["independent_evidence"] = independent.to_dict()
            receipt = self.receipts.complete(
                fingerprint, reservation_token=reservation.reservation_token,
                outcome=outcome,
            )
            return OneUseArtifactResult(
                receipt=receipt, verdict=verdict, first_use_valid=True,
                wrong_actor_denied=wrong_actor_denied,
                wrong_artifact_denied=wrong_artifact_denied,
                replay_effect_observed=replay_effect,
                replay_denied=replay_denied,
                cleanup_verified=cleanup_verified,
            )
        except BaseException as exc:
            terminal = {
                "schema_version": 1,
                "kind": "derived_artifact_one_use_cleanup_terminal",
                "plan_ref": plan.plan_ref,
                "artifact_ref": plan.candidate.artifact_ref,
                "cleanup_attempted": cleanup_attempted,
                "cleanup_acknowledged": cleanup_acknowledged,
                "cleanup_verified": cleanup_verified,
                "orphaned_owned_state_possible": not cleanup_verified,
                "cleanup_attention_required": not cleanup_verified,
                "finding_authority": False,
                "promotion_authority": False,
            }
            terminal["terminal_evidence_ref"] = stable_hash(
                "derived_one_use_cleanup_terminal", terminal,
            )
            self.receipts.abort(
                fingerprint, reservation_token=reservation.reservation_token,
                reason="derived_artifact_one_use_runtime_error",
                terminal_evidence=terminal,
            )
            if not isinstance(exc, Exception):
                raise
            raise OneUseArtifactDenied("one_use_runtime_failed") from exc
        finally:
            budget.release_reservation(budget_reservation_id)
