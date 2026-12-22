"""Explicit, receipt-bound experiment for an already observed derived handle.

This module does not discover a revocation route or grant execution authority.
An operator-supplied profile provides the owner transition and cleanup requests;
the old-handle read is recovered from exact captured value lineage. Every replay
request still passes through the signed envelope and ``PolicyExecutor``.
"""

from __future__ import annotations

import copy
import json
import logging
import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Awaitable, Callable, Mapping, Optional
from urllib.parse import parse_qsl, unquote, urlsplit

from core.cortex.execution_policy import CandidateAction, DENIED_STATUS, PolicyExecutor
from core.foundry.authorization import AuthorizationEnvelope
from core.safety.proof_budget import endpoint_key
from core.safety.provenance import ProvenanceSink, body_hash
from .capability_contract import (
    ObservedCapabilityConstraints, ObservedConstraintAxis,
)
from .native_account_binding import NativePersonaAccountBinding

from .lineage import ArtifactLineageCandidate, LocatorKind, ValueLineageLedger, ValueLocator
from .normalize import stable_hash
from .receipts import (
    BehavioralExecutionReceipt,
    BehavioralReceiptContext,
    BehavioralReceiptStore,
    request_fingerprint,
    redacted_derived_artifact_native_binding,
    redacted_receipt_context,
)


DERIVED_ARTIFACT_WORKFLOW = "derived_artifact_revocation_v1"
logger = logging.getLogger(__name__)
_DENIAL_STATUSES = frozenset({401, 403, 404})


class DerivedArtifactExperimentDenied(RuntimeError):
    """A profile, authority, or runtime prerequisite is unavailable."""


def _origin(url: str) -> Optional[str]:
    try:
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            return None
        if parts.username is not None or parts.password is not None:
            return None
        port = parts.port
        default = (parts.scheme == "http" and port in {None, 80}) or (
            parts.scheme == "https" and port in {None, 443}
        )
        return (
            f"{parts.scheme}://{parts.hostname}"
            if default
            else f"{parts.scheme}://{parts.hostname}:{port}"
        )
    except ValueError:
        return None


def _json_value(payload: Any, pointer: str) -> Any:
    if not isinstance(pointer, str) or not pointer.startswith("/"):
        return None
    current = payload
    for part in pointer[1:].split("/"):
        key = part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, Mapping):
            current = current.get(key)
        elif isinstance(current, list) and key.isdigit():
            index = int(key)
            current = current[index] if index < len(current) else None
        else:
            return None
    return current


def _parsed_response(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return None
    return value


def _locator_value(record: Mapping[str, Any], locator: ValueLocator) -> Any:
    """Read one explicit capture/profile locator without inferring a route."""

    if not isinstance(locator, ValueLocator):
        return None
    parts = tuple(part.replace("~1", "/").replace("~0", "~") for part in locator.pointer[1:].split("/"))
    if locator.kind in {LocatorKind.REQUEST_JSON, LocatorKind.RESPONSE_JSON}:
        field_name = "request_body" if locator.kind is LocatorKind.REQUEST_JSON else "response_body"
        current = _parsed_response(record.get(field_name))
    elif locator.kind is LocatorKind.REQUEST_PATH:
        current = {"segments": [unquote(part) for part in urlsplit(str(record.get("url") or "")).path.split("/") if part]}
    elif locator.kind in {LocatorKind.REQUEST_QUERY, LocatorKind.REQUEST_FORM}:
        raw = (
            urlsplit(str(record.get("url") or "")).query
            if locator.kind is LocatorKind.REQUEST_QUERY
            else record.get("request_body")
        )
        pairs = parse_qsl(raw, keep_blank_values=True) if isinstance(raw, str) else []
        values: dict[str, list[str]] = {}
        for key, value in pairs:
            values.setdefault(key, []).append(value)
        current = values
    else:
        return None
    for part in parts:
        if isinstance(current, Mapping):
            current = current.get(part)
        elif isinstance(current, list) and part.isdecimal() and int(part) < len(current):
            current = current[int(part)]
        else:
            return None
    return current


def _unambiguous_locator_value(record: Mapping[str, Any], locator: ValueLocator) -> Any:
    """Reject duplicate JSON keys before treating a capture field as a binding."""

    if locator.kind not in {LocatorKind.REQUEST_JSON, LocatorKind.RESPONSE_JSON}:
        return _locator_value(record, locator)
    field_name = (
        "request_body" if locator.kind is LocatorKind.REQUEST_JSON
        else "response_body"
    )
    raw = record.get(field_name)
    if isinstance(raw, str):
        def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate captured JSON key")
                result[key] = value
            return result

        try:
            raw = json.loads(raw, object_pairs_hook=unique)
        except (TypeError, ValueError) as exc:
            raise DerivedArtifactExperimentDenied(
                "owned_resource_binding_ambiguous"
            ) from exc
    return _json_value(raw, locator.pointer)


def _profile_record(item: ProfileRequest) -> dict[str, Any]:
    return {"url": item.url, "request_body": item.body}


def _resource_binding_ref(
    *,
    creation_source_ref: str,
    creation_marker_locator: ValueLocator,
    creation_resource_locator: ValueLocator,
    producer_resource_locator: ValueLocator,
    producer_member_locator: ValueLocator,
    producer_recipient_locator: ValueLocator,
    baseline_resource_locator: ValueLocator,
    revoke_resource_locator: ValueLocator,
    revoke_member_locator: ValueLocator,
    direct_resource_locator: ValueLocator,
    cleanup_resource_locator: ValueLocator,
    member_handle_ref: str,
    member_email_ref: str,
) -> str:
    return stable_hash("derived_resource_bindings", {
        "creation_source_ref": creation_source_ref,
        "creation_marker_locator": creation_marker_locator.to_dict(),
        "creation_resource_locator": creation_resource_locator.to_dict(),
        "producer_resource_locator": producer_resource_locator.to_dict(),
        "producer_member_locator": producer_member_locator.to_dict(),
        "producer_recipient_locator": producer_recipient_locator.to_dict(),
        "baseline_resource_locator": baseline_resource_locator.to_dict(),
        "revoke_resource_locator": revoke_resource_locator.to_dict(),
        "revoke_member_locator": revoke_member_locator.to_dict(),
        "direct_resource_locator": direct_resource_locator.to_dict(),
        "cleanup_resource_locator": cleanup_resource_locator.to_dict(),
        "member_handle_ref": member_handle_ref,
        "member_email_ref": member_email_ref,
    })


def _owned_resource_ref(resource: str, marker: str) -> str:
    # The in-memory researcher canary salts low-entropy resource IDs (including
    # sequential IDs) without changing the plan reference on a recompile.
    return stable_hash("owned_resource", {"marker": marker, "resource": resource})


def _member_email_ref(member_email: str, marker: str) -> str:
    return stable_hash("derived_member_email", {
        "marker": marker, "email": member_email.strip().casefold(),
    })


def _member_handle_ref(member_handle: str, marker: str) -> str:
    # Member IDs may be short or sequential. Keep their public reference tied
    # to the private, per-run researcher canary used for resource references.
    return stable_hash("member_handle", {
        "marker": marker, "member_handle": member_handle,
    })


def _observed_constraints(
    *, candidate: ArtifactLineageCandidate, owned_resource_ref: str,
    member_handle_ref: str, member_email_ref: str, target_origin: str,
    consumer_method: str, consumer_url: str,
) -> ObservedCapabilityConstraints:
    """Project checked capture context without inferring artifact restrictions."""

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
            stable_hash("derived_artifact_operation", {
                "method": consumer_method, "url": consumer_url,
            }),
        ),
        "origin": ObservedConstraintAxis(
            "use_context", candidate.consumer_source_ref,
            stable_hash("derived_artifact_origin", target_origin),
        ),
        "lifetime": unknown,
        "use_count": unknown,
        "revocation": unknown,
    })


def _captured_owned_resource(
    ledger: ValueLineageLedger,
    candidate: ArtifactLineageCandidate,
    *,
    target_origin: str,
    owner_persona_id: str,
    marker: str,
    creation_source_ref: str,
    creation_marker_locator: ValueLocator,
    creation_resource_locator: ValueLocator,
    producer_resource_locator: ValueLocator,
    baseline_resource_locator: ValueLocator,
) -> str:
    observations = {item.source_ref: item for item in ledger.observations}
    creation_observation = observations.get(creation_source_ref)
    producer_observation = observations.get(candidate.producer_source_ref)
    consumer_observation = observations.get(candidate.consumer_source_ref)
    if (
        creation_observation is None
        or producer_observation is None
        or consumer_observation is None
        or creation_observation.world_ref != stable_hash("world", owner_persona_id)
        or not creation_observation.record_index < producer_observation.record_index < consumer_observation.record_index
        or creation_marker_locator.kind is LocatorKind.RESPONSE_JSON
        or creation_resource_locator.kind is not LocatorKind.RESPONSE_JSON
        or producer_resource_locator.kind is LocatorKind.RESPONSE_JSON
        or baseline_resource_locator.kind is not LocatorKind.RESPONSE_JSON
    ):
        raise DerivedArtifactExperimentDenied("owned_creation_binding_invalid")
    creation = ledger._record(creation_source_ref)
    producer = ledger._record(candidate.producer_source_ref)
    baseline = ledger._record(candidate.consumer_source_ref)
    if (
        any(
            bool(item.get(flag))
            for item in (creation, producer, baseline)
            for flag in (
                "request_truncated", "request_body_truncated",
                "response_truncated", "response_body_truncated",
            )
        )
        or
        any(_origin(str(item.get("url") or "")) != target_origin for item in (creation, producer, baseline))
        or str(creation.get("method") or "").upper() != "POST"
        or type(creation.get("response_status")) is not int
        or not 200 <= creation["response_status"] < 300
        or _unambiguous_locator_value(creation, creation_marker_locator) != marker
    ):
        raise DerivedArtifactExperimentDenied("owned_creation_unconfirmed")
    resource = _unambiguous_locator_value(creation, creation_resource_locator)
    if (
        type(resource) is not str
        or not 1 <= len(resource) <= 256
        or _unambiguous_locator_value(producer, producer_resource_locator) != resource
        or _unambiguous_locator_value(baseline, baseline_resource_locator) != resource
    ):
        raise DerivedArtifactExperimentDenied("owned_resource_binding_missing")
    return resource


def _captured_member_binding(
    ledger: ValueLineageLedger,
    candidate: ArtifactLineageCandidate,
    *,
    member_handle: str,
    member_email: str,
    producer_member_locator: ValueLocator,
    producer_recipient_locator: ValueLocator,
    revoke_member_locator: ValueLocator,
    revoke: ProfileRequest,
    owned_resource: str,
    marker: str,
) -> None:
    """Require the issued handle and reviewed revocation to name one member."""

    if (
        not isinstance(revoke, ProfileRequest)
        or producer_member_locator.kind is not LocatorKind.RESPONSE_JSON
        or producer_recipient_locator.kind not in {
            LocatorKind.REQUEST_JSON, LocatorKind.RESPONSE_JSON,
        }
        or producer_member_locator == candidate.producer_locator
        or revoke_member_locator.kind is LocatorKind.RESPONSE_JSON
        or member_handle in {owned_resource, marker}
        or not isinstance(member_email, str)
        or not 3 <= len(member_email) <= 320
        or "@" not in member_email
    ):
        raise DerivedArtifactExperimentDenied("artifact_member_binding_invalid")
    producer = ledger._record(candidate.producer_source_ref)
    def observed(locator: ValueLocator) -> Any:
        field = (
            "request_body" if locator.kind is LocatorKind.REQUEST_JSON
            else "response_body"
        )
        raw = producer.get(field)
        if not isinstance(raw, str):
            raise DerivedArtifactExperimentDenied("artifact_member_binding_unobserved")

        def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate producer subject field")
                result[key] = value
            return result

        try:
            decoded = json.loads(raw, object_pairs_hook=unique)
        except (TypeError, ValueError) as exc:
            raise DerivedArtifactExperimentDenied("artifact_member_binding_ambiguous") from exc
        return _json_value(decoded, locator.pointer)

    issued_member = observed(producer_member_locator)
    issued_recipient = observed(producer_recipient_locator)
    if (
        type(issued_member) is not str
        or issued_member != member_handle
        or type(issued_recipient) is not str
        or issued_recipient.strip().casefold() != member_email.strip().casefold()
        or _locator_value(producer, candidate.producer_locator) == member_handle
        or _locator_value(_profile_record(revoke), revoke_member_locator) != member_handle
    ):
        raise DerivedArtifactExperimentDenied("artifact_member_binding_mismatch")


@dataclass(frozen=True, repr=False)
class ProfileRequest:
    """One exact request supplied by a reviewed local experiment profile.

    This object is request material, not authorization. Its redacted reference
    commits to all fields, including credentials, without storing them in a
    receipt or public plan.
    """

    method: str
    url: str
    body: Any = field(default=None, repr=False, compare=False)
    headers: tuple[tuple[str, str], ...] = field(default=(), repr=False, compare=False)
    actor_persona_id: str = ""
    target_owner_persona_id: str = ""
    target_is_researcher_owned: bool = True
    expected_side_effect: str = ""
    proof_goal: str = ""
    source_ref: str = ""
    request_ref: str = ""

    @classmethod
    def build(
        cls,
        *,
        method: str,
        url: str,
        body: Any = None,
        headers: Mapping[str, str],
        actor_persona_id: str,
        target_owner_persona_id: str,
        expected_side_effect: str,
        proof_goal: str,
        source_ref: str,
    ) -> "ProfileRequest":
        normalized_headers = tuple(
            sorted((str(key), str(value)) for key, value in headers.items())
        )
        payload = {
            "method": method.upper(),
            "url": url,
            "body": body,
            "headers": normalized_headers,
            "actor_persona_id": actor_persona_id,
            "target_owner_persona_id": target_owner_persona_id,
            "target_is_researcher_owned": True,
            "expected_side_effect": expected_side_effect,
            "proof_goal": proof_goal,
            "source_ref": source_ref,
        }
        return cls(
            method=method.upper(),
            url=url,
            body=copy.deepcopy(body),
            headers=normalized_headers,
            actor_persona_id=actor_persona_id,
            target_owner_persona_id=target_owner_persona_id,
            target_is_researcher_owned=True,
            expected_side_effect=expected_side_effect,
            proof_goal=proof_goal,
            source_ref=source_ref,
            request_ref=stable_hash("derived_experiment_request", payload),
        )

    def _material(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "url": self.url,
            "body": self.body,
            "headers": self.headers,
            "actor_persona_id": self.actor_persona_id,
            "target_owner_persona_id": self.target_owner_persona_id,
            "target_is_researcher_owned": self.target_is_researcher_owned,
            "expected_side_effect": self.expected_side_effect,
            "proof_goal": self.proof_goal,
            "source_ref": self.source_ref,
        }

    def validate(self) -> None:
        if (
            self.request_ref != stable_hash("derived_experiment_request", self._material())
            or self.method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}
            or _origin(self.url) is None
            or not self.actor_persona_id
            or not self.target_owner_persona_id
            or self.target_is_researcher_owned is not True
            or not self.expected_side_effect
            or not self.proof_goal
            or re.fullmatch(r"[a-z][a-z0-9_]*:[0-9a-f]{64}", self.source_ref) is None
            or len(self.headers) != len({key.lower() for key, _ in self.headers})
            or any(
                not key or "\r" in key or "\n" in key or "\r" in value or "\n" in value
                for key, value in self.headers
            )
        ):
            raise DerivedArtifactExperimentDenied("profile_request_invalid")

    def action(self) -> CandidateAction:
        self.validate()
        return CandidateAction(
            method=self.method,
            url=self.url,
            body=copy.deepcopy(self.body),
            actor_persona_id=self.actor_persona_id,
            target_owner_persona_id=self.target_owner_persona_id,
            target_is_researcher_owned=True,
            expected_side_effect=self.expected_side_effect,
            proof_goal=self.proof_goal,
        )

    def redacted_summary(self) -> dict[str, str]:
        return {
            "request_ref": self.request_ref,
            "source_ref": self.source_ref,
            "method": self.method,
            "url_ref": stable_hash("derived_experiment_url", self.url),
            "actor_ref": stable_hash("world", self.actor_persona_id),
        }


@dataclass(frozen=True, repr=False)
class DerivedArtifactExperimentPlan:
    plan_ref: str
    candidate: ArtifactLineageCandidate
    capture_digest: str
    target_origin: str
    owner_persona_id: str
    member_persona_id: str
    creation_source_ref: str
    owned_resource_ref: str
    resource_binding_ref: str
    observed_constraints: ObservedCapabilityConstraints
    owned_resource: str = field(repr=False, compare=False)
    creation_marker_locator: ValueLocator
    creation_resource_locator: ValueLocator
    producer_resource_locator: ValueLocator
    producer_member_locator: ValueLocator
    producer_recipient_locator: ValueLocator
    baseline_resource_locator: ValueLocator
    revoke_resource_locator: ValueLocator
    revoke_member_locator: ValueLocator
    direct_resource_locator: ValueLocator
    cleanup_resource_locator: ValueLocator
    member_handle_ref: str
    member_email_ref: str
    marker_ref: str
    marker: str = field(repr=False, compare=False)
    member_handle: str = field(repr=False, compare=False)
    member_email: str = field(repr=False, compare=False)
    effect_pointer: str
    revoke_pointer: str
    cleanup_pointer: str
    baseline: ProfileRequest = field(repr=False, compare=False)
    revoke: ProfileRequest = field(repr=False, compare=False)
    stale_read: ProfileRequest = field(repr=False, compare=False)
    direct_control: ProfileRequest = field(repr=False, compare=False)
    owner_control: ProfileRequest = field(repr=False, compare=False)
    cleanup: ProfileRequest = field(repr=False, compare=False)
    cleanup_verify: ProfileRequest = field(repr=False, compare=False)
    owner_cleanup_verify: ProfileRequest = field(repr=False, compare=False)
    envelope_id: str
    envelope_signature: str
    policy_digest: str
    scope_ref: str
    receipt_context: BehavioralReceiptContext
    executable: bool = False
    finding_authority: bool = False

    def _identity(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate.candidate_id,
            "artifact_ref": self.candidate.artifact_ref,
            "capture_digest": self.capture_digest,
            "target_origin": self.target_origin,
            "owner_ref": stable_hash("world", self.owner_persona_id),
            "member_ref": stable_hash("world", self.member_persona_id),
            "creation_source_ref": self.creation_source_ref,
            "owned_resource_ref": self.owned_resource_ref,
            "resource_binding_ref": self.resource_binding_ref,
            "observed_constraints_ref": self.observed_constraints.evidence_ref,
            "member_handle_ref": self.member_handle_ref,
            "member_email_ref": self.member_email_ref,
            "marker_ref": self.marker_ref,
            "effect_pointer": self.effect_pointer,
            "revoke_pointer": self.revoke_pointer,
            "cleanup_pointer": self.cleanup_pointer,
            "requests": [
                item.request_ref
                for item in (
                    self.baseline, self.direct_control,
                    self.revoke,
                    self.stale_read,
                    self.direct_control,
                    self.owner_control,
                    self.cleanup,
                    self.cleanup_verify,
                    self.owner_cleanup_verify,
                )
            ],
            "envelope_id": self.envelope_id,
            "envelope_signature": self.envelope_signature,
            "policy_digest": self.policy_digest,
            "scope_ref": self.scope_ref,
            "receipt_context": self.receipt_context.to_dict(),
        }

    def validate(self) -> None:
        for item in (
            self.baseline, self.revoke, self.stale_read,
            self.direct_control, self.owner_control, self.cleanup, self.cleanup_verify,
            self.owner_cleanup_verify,
        ):
            item.validate()
        if (
            self.plan_ref != stable_hash("derived_artifact_experiment_plan", self._identity())
            or any(not isinstance(locator, ValueLocator) for locator in (
                self.creation_marker_locator, self.creation_resource_locator,
                self.producer_resource_locator, self.producer_member_locator,
                self.producer_recipient_locator,
                self.baseline_resource_locator, self.revoke_resource_locator,
                self.revoke_member_locator, self.direct_resource_locator,
                self.cleanup_resource_locator,
            ))
            or self.owned_resource_ref != _owned_resource_ref(self.owned_resource, self.marker)
            or self.resource_binding_ref != _resource_binding_ref(
                creation_source_ref=self.creation_source_ref,
                creation_marker_locator=self.creation_marker_locator,
                creation_resource_locator=self.creation_resource_locator,
                producer_resource_locator=self.producer_resource_locator,
                producer_member_locator=self.producer_member_locator,
                producer_recipient_locator=self.producer_recipient_locator,
                baseline_resource_locator=self.baseline_resource_locator,
                revoke_resource_locator=self.revoke_resource_locator,
                revoke_member_locator=self.revoke_member_locator,
                direct_resource_locator=self.direct_resource_locator,
                cleanup_resource_locator=self.cleanup_resource_locator,
                member_handle_ref=self.member_handle_ref,
                member_email_ref=self.member_email_ref,
            )
            or not isinstance(self.observed_constraints, ObservedCapabilityConstraints)
            or self.observed_constraints != _observed_constraints(
                candidate=self.candidate,
                owned_resource_ref=self.owned_resource_ref,
                member_handle_ref=self.member_handle_ref,
                member_email_ref=self.member_email_ref,
                target_origin=self.target_origin,
                consumer_method=self.baseline.method,
                consumer_url=self.baseline.url,
            )
            or re.fullmatch(r"source_ref:[0-9a-f]{64}", self.creation_source_ref) is None
            or self.owner_persona_id == self.member_persona_id
            or self.marker_ref != stable_hash("owned_marker", self.marker)
            or self.member_handle_ref != _member_handle_ref(self.member_handle, self.marker)
            or type(self.member_email) is not str
            or not 3 <= len(self.member_email) <= 320
            or "@" not in self.member_email
            or self.member_email_ref != _member_email_ref(self.member_email, self.marker)
            or self.producer_member_locator.kind is not LocatorKind.RESPONSE_JSON
            or self.producer_recipient_locator.kind not in {
                LocatorKind.REQUEST_JSON, LocatorKind.RESPONSE_JSON,
            }
            or self.revoke_member_locator.kind is LocatorKind.RESPONSE_JSON
            or self.producer_member_locator == self.candidate.producer_locator
            or self.revoke_member_locator == self.revoke_resource_locator
            or _locator_value(
                _profile_record(self.revoke), self.revoke_member_locator
            ) != self.member_handle
            or re.fullmatch(r"owned-canary-[0-9a-f]{24,64}", self.marker) is None
            or not 1 <= len(self.member_handle) <= 128
            or re.fullmatch(r"[a-z][a-z0-9_]*:[0-9a-f]{64}", self.scope_ref) is None
            or self.receipt_context != redacted_receipt_context(
                target_origin=self.target_origin,
                envelope_id=self.envelope_id,
                source_persona_id=self.owner_persona_id,
                peer_persona_id=self.member_persona_id,
            )
            or self.baseline.url != self.stale_read.url
            or self.baseline.url != self.cleanup_verify.url
            or self.baseline.method != self.stale_read.method
            or self.baseline.method != self.cleanup_verify.method
            or self.baseline.actor_persona_id != self.member_persona_id
            or self.stale_read.actor_persona_id != self.member_persona_id
            or self.cleanup_verify.actor_persona_id != self.member_persona_id
            or self.owner_control.actor_persona_id != self.owner_persona_id
            or self.owner_control.method != "GET"
            or self.owner_control.url != self.direct_control.url
            or self.owner_control.body != self.direct_control.body
            or self.owner_control.headers != self.direct_control.headers
            or self.owner_cleanup_verify.actor_persona_id != self.owner_persona_id
            or self.owner_cleanup_verify.method != "GET"
            or self.owner_cleanup_verify.url != self.direct_control.url
            or self.owner_cleanup_verify.body != self.direct_control.body
            or self.owner_cleanup_verify.headers != self.direct_control.headers
            or self.revoke.actor_persona_id != self.owner_persona_id
            or self.direct_control.actor_persona_id != self.member_persona_id
            or self.cleanup.actor_persona_id != self.owner_persona_id
            or self.executable
            or self.finding_authority
        ):
            raise DerivedArtifactExperimentDenied("experiment_plan_changed")

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return {
            "mode": DERIVED_ARTIFACT_WORKFLOW,
            "executable": False,
            "finding_authority": False,
            "plan_ref": self.plan_ref,
            "candidate_id": self.candidate.candidate_id,
            "artifact_ref": self.candidate.artifact_ref,
            "capture_digest": self.capture_digest,
            "creation_source_ref": self.creation_source_ref,
            "owned_resource_ref": self.owned_resource_ref,
            "resource_binding_ref": self.resource_binding_ref,
            "observed_constraints": self.observed_constraints.to_dict(),
            "marker_ref": self.marker_ref,
            "requests": [
                item.redacted_summary()
                for item in (
                    self.baseline, self.direct_control, self.revoke, self.stale_read,
                    self.direct_control, self.owner_control, self.cleanup, self.cleanup_verify,
                    self.owner_cleanup_verify,
                )
            ],
        }


def compile_derived_artifact_experiment(
    ledger: ValueLineageLedger,
    candidate: ArtifactLineageCandidate,
    *,
    target_origin: str,
    owner_persona_id: str,
    member_persona_id: str,
    creation_source_ref: str,
    creation_marker_locator: ValueLocator,
    creation_resource_locator: ValueLocator,
    producer_resource_locator: ValueLocator,
    producer_member_locator: ValueLocator,
    producer_recipient_locator: ValueLocator,
    baseline_resource_locator: ValueLocator,
    revoke_resource_locator: ValueLocator,
    revoke_member_locator: ValueLocator,
    direct_resource_locator: ValueLocator,
    cleanup_resource_locator: ValueLocator,
    member_handle: str,
    member_email: str,
    marker: str,
    effect_pointer: str,
    revoke_pointer: str,
    cleanup_pointer: str,
    member_headers: Mapping[str, str],
    revoke: ProfileRequest,
    direct_control: ProfileRequest,
    cleanup: ProfileRequest,
    envelope: AuthorizationEnvelope,
    executor: PolicyExecutor,
    scope_ref: str,
) -> DerivedArtifactExperimentPlan:
    """Bind a profile to the exact observed old-handle request; send nothing."""

    if not isinstance(ledger, ValueLineageLedger) or not isinstance(candidate, ArtifactLineageCandidate):
        raise DerivedArtifactExperimentDenied("artifact_lineage_unavailable")
    if not isinstance(envelope, AuthorizationEnvelope) or not isinstance(executor, PolicyExecutor):
        raise DerivedArtifactExperimentDenied("authorization_or_policy_unavailable")
    origin = _origin(target_origin)
    if origin is None or target_origin != origin:
        raise DerivedArtifactExperimentDenied("target_origin_invalid")
    try:
        envelope.authorize_action(target_origin=origin, workflow=DERIVED_ARTIFACT_WORKFLOW)
        consumer = ledger.rehydrate_artifact_consumer(candidate)
    except Exception as exc:
        raise DerivedArtifactExperimentDenied("artifact_or_envelope_unavailable") from exc
    if (
        candidate.consumer_world_ref != stable_hash("world", member_persona_id)
        or owner_persona_id == member_persona_id
        or _origin(consumer.url) != origin
        or consumer.method != "GET"
        or not isinstance(marker, str)
        or re.fullmatch(r"owned-canary-[0-9a-f]{24,64}", marker) is None
        or not isinstance(member_handle, str)
        or not member_handle
    ):
        raise DerivedArtifactExperimentDenied("artifact_consumer_or_profile_mismatch")
    observed = ledger._record(candidate.consumer_source_ref)
    observed_body = _parsed_response(observed.get("response_body"))
    if (
        not isinstance(observed.get("response_status"), int)
        or not 200 <= observed["response_status"] < 300
        or _json_value(observed_body, effect_pointer) != marker
    ):
        raise DerivedArtifactExperimentDenied("captured_baseline_effect_unconfirmed")
    if any(
        not isinstance(pointer, str) or not pointer.startswith("/") or len(pointer) > 256
        for pointer in (effect_pointer, revoke_pointer, cleanup_pointer)
    ):
        raise DerivedArtifactExperimentDenied("effect_profile_invalid")
    locators = (
        creation_marker_locator, creation_resource_locator,
        producer_resource_locator, producer_member_locator,
        producer_recipient_locator,
        baseline_resource_locator, revoke_resource_locator,
        revoke_member_locator, direct_resource_locator, cleanup_resource_locator,
    )
    if any(not isinstance(locator, ValueLocator) for locator in locators):
        raise DerivedArtifactExperimentDenied("resource_locators_invalid")
    if type(creation_source_ref) is not str or re.fullmatch(r"source_ref:[0-9a-f]{64}", creation_source_ref) is None:
        raise DerivedArtifactExperimentDenied("creation_source_ref_invalid")
    owned_resource = _captured_owned_resource(
        ledger, candidate,
        target_origin=origin,
        owner_persona_id=owner_persona_id,
        marker=marker,
        creation_source_ref=creation_source_ref,
        creation_marker_locator=creation_marker_locator,
        creation_resource_locator=creation_resource_locator,
        producer_resource_locator=producer_resource_locator,
        baseline_resource_locator=baseline_resource_locator,
    )
    _captured_member_binding(
        ledger, candidate, member_handle=member_handle,
        member_email=member_email,
        producer_member_locator=producer_member_locator,
        producer_recipient_locator=producer_recipient_locator,
        revoke_member_locator=revoke_member_locator, revoke=revoke,
        owned_resource=owned_resource, marker=marker,
    )
    observed_headers = {
        str(key).lower(): str(value)
        for key, value in consumer.headers.items()
    }
    supplied_headers = {
        str(key).lower(): str(value)
        for key, value in member_headers.items()
    }
    if any(supplied_headers.get(key) != value for key, value in observed_headers.items()):
        raise DerivedArtifactExperimentDenied("captured_consumer_headers_changed")
    baseline = ProfileRequest.build(
        method=consumer.method,
        url=consumer.url,
        body=consumer.body,
        headers=member_headers,
        actor_persona_id=member_persona_id,
        target_owner_persona_id=owner_persona_id,
        expected_side_effect="read_owned_marker",
        proof_goal="baseline_old_handle_effect",
        source_ref=consumer.source_ref,
    )
    stale_read = ProfileRequest.build(
        method=consumer.method,
        url=consumer.url,
        body=consumer.body,
        headers=member_headers,
        actor_persona_id=member_persona_id,
        target_owner_persona_id=owner_persona_id,
        expected_side_effect="read_owned_marker",
        proof_goal="stale_old_handle_effect",
        source_ref=consumer.source_ref,
    )
    cleanup_verify = ProfileRequest.build(
        method=consumer.method,
        url=consumer.url,
        body=consumer.body,
        headers=member_headers,
        actor_persona_id=member_persona_id,
        target_owner_persona_id=owner_persona_id,
        expected_side_effect="observe_cleanup_denial",
        proof_goal="cleanup_postcondition",
        source_ref=consumer.source_ref,
    )
    owner_control = ProfileRequest.build(
        method=direct_control.method,
        url=direct_control.url,
        body=direct_control.body,
        headers=dict(direct_control.headers),
        actor_persona_id=owner_persona_id,
        target_owner_persona_id=owner_persona_id,
        expected_side_effect="read_owned_marker",
        proof_goal="owner_resource_precondition",
        source_ref=direct_control.source_ref,
    )
    owner_cleanup_verify = ProfileRequest.build(
        method=direct_control.method,
        url=direct_control.url,
        body=direct_control.body,
        headers=dict(direct_control.headers),
        actor_persona_id=owner_persona_id,
        target_owner_persona_id=owner_persona_id,
        expected_side_effect="observe_owner_resource_absence",
        proof_goal="cleanup_owner_postcondition",
        source_ref=direct_control.source_ref,
    )
    supplied = (revoke, direct_control, cleanup)
    if any(not isinstance(item, ProfileRequest) for item in supplied):
        raise DerivedArtifactExperimentDenied("profile_requests_unavailable")
    for item in (
        baseline, stale_read, owner_control, cleanup_verify, owner_cleanup_verify,
        *supplied,
    ):
        item.validate()
        if _origin(item.url) != origin:
            raise DerivedArtifactExperimentDenied("profile_request_outside_target_origin")
    if (
        revoke.actor_persona_id != owner_persona_id
        or revoke.method not in {"POST", "PATCH", "DELETE"}
        or direct_control.actor_persona_id != member_persona_id
        or direct_control.method != "GET"
        or direct_control.url == baseline.url
        or cleanup.actor_persona_id != owner_persona_id
        or cleanup.method not in {"POST", "PATCH", "DELETE"}
        or any(locator.kind is LocatorKind.RESPONSE_JSON for locator in (
            revoke_resource_locator, revoke_member_locator,
            direct_resource_locator, cleanup_resource_locator
        ))
        or _locator_value(_profile_record(revoke), revoke_resource_locator) != owned_resource
        or _locator_value(_profile_record(direct_control), direct_resource_locator) != owned_resource
        or _locator_value(_profile_record(cleanup), cleanup_resource_locator) != owned_resource
        or any(
            item.target_owner_persona_id != owner_persona_id
            for item in (
                baseline, stale_read, owner_control, cleanup_verify,
                owner_cleanup_verify, *supplied,
            )
        )
    ):
        raise DerivedArtifactExperimentDenied("profile_actor_or_phase_mismatch")
    context = redacted_receipt_context(
        target_origin=origin,
        envelope_id=envelope.envelope_id,
        source_persona_id=owner_persona_id,
        peer_persona_id=member_persona_id,
    )
    values = {
        "plan_ref": "",
        "candidate": candidate,
        "capture_digest": ledger.capture_digest,
        "target_origin": origin,
        "owner_persona_id": owner_persona_id,
        "member_persona_id": member_persona_id,
        "creation_source_ref": creation_source_ref,
        "owned_resource_ref": _owned_resource_ref(owned_resource, marker),
        "resource_binding_ref": _resource_binding_ref(
            creation_source_ref=creation_source_ref,
            creation_marker_locator=creation_marker_locator,
            creation_resource_locator=creation_resource_locator,
            producer_resource_locator=producer_resource_locator,
            producer_member_locator=producer_member_locator,
            producer_recipient_locator=producer_recipient_locator,
            baseline_resource_locator=baseline_resource_locator,
            revoke_resource_locator=revoke_resource_locator,
            revoke_member_locator=revoke_member_locator,
            direct_resource_locator=direct_resource_locator,
            cleanup_resource_locator=cleanup_resource_locator,
            member_handle_ref=_member_handle_ref(member_handle, marker),
            member_email_ref=_member_email_ref(member_email, marker),
        ),
        "observed_constraints": _observed_constraints(
            candidate=candidate,
            owned_resource_ref=_owned_resource_ref(owned_resource, marker),
            member_handle_ref=_member_handle_ref(member_handle, marker),
            member_email_ref=_member_email_ref(member_email, marker),
            target_origin=origin,
            consumer_method=consumer.method,
            consumer_url=consumer.url,
        ),
        "owned_resource": owned_resource,
        "creation_marker_locator": creation_marker_locator,
        "creation_resource_locator": creation_resource_locator,
        "producer_resource_locator": producer_resource_locator,
        "producer_member_locator": producer_member_locator,
        "producer_recipient_locator": producer_recipient_locator,
        "baseline_resource_locator": baseline_resource_locator,
        "revoke_resource_locator": revoke_resource_locator,
        "revoke_member_locator": revoke_member_locator,
        "direct_resource_locator": direct_resource_locator,
        "cleanup_resource_locator": cleanup_resource_locator,
        "member_handle_ref": _member_handle_ref(member_handle, marker),
        "member_email_ref": _member_email_ref(member_email, marker),
        "marker_ref": stable_hash("owned_marker", marker),
        "marker": marker,
        "member_handle": member_handle,
        "member_email": member_email,
        "effect_pointer": effect_pointer,
        "revoke_pointer": revoke_pointer,
        "cleanup_pointer": cleanup_pointer,
        "baseline": baseline,
        "revoke": revoke,
        "stale_read": stale_read,
        "direct_control": direct_control,
        "owner_control": owner_control,
        "cleanup": cleanup,
        "cleanup_verify": cleanup_verify,
        "owner_cleanup_verify": owner_cleanup_verify,
        "envelope_id": envelope.envelope_id,
        "envelope_signature": envelope.attestation_signature,
        "policy_digest": executor.policy.digest(),
        "scope_ref": scope_ref,
        "receipt_context": context,
    }
    draft = DerivedArtifactExperimentPlan(**values)
    values["plan_ref"] = stable_hash("derived_artifact_experiment_plan", draft._identity())
    plan = DerivedArtifactExperimentPlan(**values)
    plan.validate()
    return plan


@dataclass(frozen=True)
class DerivedArtifactExperimentResult:
    receipt: BehavioralExecutionReceipt
    verdict: str
    baseline_valid: bool
    direct_control_precondition_valid: bool
    revocation_observed: bool
    stale_effect_observed: bool
    direct_control_denied: bool
    cleanup_verified: bool
    finding_authority: bool = False
    promotion_authority: bool = False


@dataclass(frozen=True)
class PersonaExecutorRoute:
    """Caller-bound native persona transport for one experiment actor."""

    persona_id: str
    executor: PolicyExecutor


def derived_artifact_receipt_fingerprint(plan: DerivedArtifactExperimentPlan) -> str:
    """Use the same receipt identity for route preflight and runner reservation."""
    plan.validate()
    return request_fingerprint({
        "mode": DERIVED_ARTIFACT_WORKFLOW,
        "plan_ref": plan.plan_ref,
        "context": plan.receipt_context.to_dict(),
        "policy_digest": plan.policy_digest,
        "envelope_signature": plan.envelope_signature,
        "scope_ref": plan.scope_ref,
    })


class DerivedArtifactExperimentRunner:
    def __init__(
        self,
        executors: Mapping[str, PersonaExecutorRoute],
        receipts: BehavioralReceiptStore,
    ) -> None:
        if not isinstance(executors, Mapping) or not isinstance(receipts, BehavioralReceiptStore):
            raise TypeError("derived artifact runtime dependencies are invalid")
        routes = dict(executors)
        if (
            len(routes) != 2
            or any(not isinstance(persona_id, str) or not persona_id for persona_id in routes)
            or any(
                not isinstance(route, PersonaExecutorRoute)
                or route.persona_id != persona_id
                or not isinstance(route.executor, PolicyExecutor)
                for persona_id, route in routes.items()
            )
        ):
            raise DerivedArtifactExperimentDenied("experiment_persona_routes_invalid")
        owner, member = (route.executor for route in routes.values())
        if (
            owner is member
            or owner.raw_send is member.raw_send
            or owner.policy is not member.policy
        ):
            raise DerivedArtifactExperimentDenied("experiment_persona_routes_not_independent")
        self.executors = MappingProxyType(routes)
        self.policy = owner.policy
        self.receipts = receipts

    async def run(
        self,
        plan: DerivedArtifactExperimentPlan,
        *,
        envelope: AuthorizationEnvelope,
        ledger: ValueLineageLedger,
        native_binding: Optional[Mapping[str, Any]] = None,
        identity_url: Optional[str] = None,
        native_identity_recheck: Optional[
            Callable[[], Awaitable[NativePersonaAccountBinding]]
        ] = None,
        phase_recorder: Any = None,
        exemplar_kind: str = "secure_exemplar",
    ) -> DerivedArtifactExperimentResult:
        plan.validate()
        if exemplar_kind not in {"secure_exemplar", "vulnerable_exemplar"}:
            raise DerivedArtifactExperimentDenied("experiment_exemplar_kind_invalid")
        if phase_recorder is not None:
            from .derived_artifact_independent_evidence import (
                DerivedArtifactPhaseRecorder,
                DerivedIndependentEvidenceDenied,
            )

            if (
                not isinstance(phase_recorder, DerivedArtifactPhaseRecorder)
                or phase_recorder.exemplar_kind != exemplar_kind
            ):
                raise DerivedArtifactExperimentDenied("experiment_phase_recorder_invalid")
        if (
            set(self.executors) != {plan.owner_persona_id, plan.member_persona_id}
            or any(
                not isinstance(route, PersonaExecutorRoute)
                or route.persona_id != persona_id
                or not isinstance(route.executor, PolicyExecutor)
                or route.executor.policy is not self.policy
                for persona_id, route in self.executors.items()
            )
            or self.executors[plan.owner_persona_id].executor
            is self.executors[plan.member_persona_id].executor
            or self.executors[plan.owner_persona_id].executor.raw_send
            is self.executors[plan.member_persona_id].executor.raw_send
        ):
            raise DerivedArtifactExperimentDenied("experiment_persona_routes_changed")
        if not isinstance(ledger, ValueLineageLedger) or ledger.capture_digest != plan.capture_digest:
            raise DerivedArtifactExperimentDenied("experiment_capture_changed")
        if native_binding is not None:
            if not callable(native_identity_recheck):
                raise DerivedArtifactExperimentDenied("experiment_native_identity_recheck_required")
            expected_identity_url = identity_url or plan.target_origin + "/settings"
            try:
                identity_parts = urlsplit(expected_identity_url)
            except (TypeError, ValueError) as exc:
                raise DerivedArtifactExperimentDenied(
                    "experiment_native_identity_url_invalid"
                ) from exc
            if (
                _origin(expected_identity_url) != plan.target_origin
                or identity_parts.query
                or identity_parts.fragment
                or identity_parts.username is not None
                or identity_parts.password is not None
            ):
                raise DerivedArtifactExperimentDenied("experiment_native_identity_url_invalid")
            native_binding = redacted_derived_artifact_native_binding(native_binding)
            if (
                native_binding["source_persona_ref"] != stable_hash("world", plan.owner_persona_id)
                or native_binding["peer_persona_ref"] != stable_hash("world", plan.member_persona_id)
                or native_binding["identity_url_ref"]
                != stable_hash("native_identity_url", expected_identity_url)
                or native_binding["capture_ref"]
                != stable_hash("native_ordered_capture", ledger.capture_digest)
            ):
                raise DerivedArtifactExperimentDenied("experiment_native_binding_mismatch")
        try:
            consumer = ledger.rehydrate_artifact_consumer(plan.candidate)
        except Exception as exc:
            raise DerivedArtifactExperimentDenied("experiment_artifact_lineage_changed") from exc
        if (
            consumer.method != plan.baseline.method
            or consumer.url != plan.baseline.url
            or consumer.body != plan.baseline.body
            or plan.baseline.source_ref != consumer.source_ref
        ):
            raise DerivedArtifactExperimentDenied("experiment_consumer_request_changed")
        owned_resource = _captured_owned_resource(
            ledger, plan.candidate,
            target_origin=plan.target_origin,
            owner_persona_id=plan.owner_persona_id,
            marker=plan.marker,
            creation_source_ref=plan.creation_source_ref,
            creation_marker_locator=plan.creation_marker_locator,
            creation_resource_locator=plan.creation_resource_locator,
            producer_resource_locator=plan.producer_resource_locator,
            baseline_resource_locator=plan.baseline_resource_locator,
        )
        _captured_member_binding(
            ledger, plan.candidate, member_handle=plan.member_handle,
            member_email=plan.member_email,
            producer_member_locator=plan.producer_member_locator,
            producer_recipient_locator=plan.producer_recipient_locator,
            revoke_member_locator=plan.revoke_member_locator,
            revoke=plan.revoke, owned_resource=owned_resource, marker=plan.marker,
        )
        if plan.observed_constraints != _observed_constraints(
            candidate=plan.candidate,
            owned_resource_ref=plan.owned_resource_ref,
            member_handle_ref=plan.member_handle_ref,
            member_email_ref=plan.member_email_ref,
            target_origin=plan.target_origin,
            consumer_method=consumer.method,
            consumer_url=consumer.url,
        ):
            raise DerivedArtifactExperimentDenied("experiment_constraints_changed")
        if (
            owned_resource != plan.owned_resource
            or any(
                _locator_value(_profile_record(item), locator) != owned_resource
                for item, locator in (
                    (plan.revoke, plan.revoke_resource_locator),
                    (plan.direct_control, plan.direct_resource_locator),
                    (plan.cleanup, plan.cleanup_resource_locator),
                )
            )
        ):
            raise DerivedArtifactExperimentDenied("experiment_owned_resource_changed")
        if (
            not isinstance(envelope, AuthorizationEnvelope)
            or envelope.envelope_id != plan.envelope_id
            or envelope.attestation_signature != plan.envelope_signature
            or self.policy.digest() != plan.policy_digest
        ):
            raise DerivedArtifactExperimentDenied("experiment_authority_changed")
        try:
            envelope.authorize_action(
                target_origin=plan.target_origin,
                workflow=DERIVED_ARTIFACT_WORKFLOW,
            )
        except Exception as exc:
            raise DerivedArtifactExperimentDenied("experiment_envelope_denied") from exc
        fingerprint = derived_artifact_receipt_fingerprint(plan)
        existing = self.receipts.load(fingerprint)
        if existing is not None:
            receipt = existing
            outcome = receipt.outcome
            if receipt.state != "completed" or outcome is None or receipt.context != plan.receipt_context:
                raise DerivedArtifactExperimentDenied("experiment_receipt_not_replayable")
            if (
                outcome.get("plan_ref") != plan.plan_ref
                or outcome.get("artifact_ref") != plan.candidate.artifact_ref
                or outcome.get("owned_resource_ref") != plan.owned_resource_ref
                or outcome.get("resource_binding_ref") != plan.resource_binding_ref
                or outcome.get("observed_constraints", {}).get("evidence_ref")
                != plan.observed_constraints.with_revocation_effect(
                    verdict=outcome.get("verdict", "inconclusive"),
                    phase_evidence_ref=outcome.get("phase_evidence", {}).get("evidence_ref", ""),
                ).evidence_ref
                or outcome.get("native_binding") != native_binding
            ):
                raise DerivedArtifactExperimentDenied("experiment_receipt_mismatch")
            return self._result(receipt)

        phases = (
            plan.baseline, plan.direct_control, plan.revoke, plan.stale_read,
            plan.direct_control, plan.owner_control, plan.cleanup, plan.cleanup_verify,
            plan.owner_cleanup_verify,
        )
        reserved_actions = []
        for item in phases:
            decision = self.policy.evaluate_action(item.action())
            if not decision.allowed:
                raise DerivedArtifactExperimentDenied("experiment_preflight_policy_denied")
            reserved_actions.append((decision.action_class, endpoint_key(item.url)))
        budget = self.policy.budget
        budget_reservation_id, _reason = budget.try_reserve(reserved_actions)
        if budget_reservation_id is None:
            raise DerivedArtifactExperimentDenied("experiment_budget_unavailable")
        try:
            reservation = self.receipts.reserve(fingerprint, context=plan.receipt_context)
        except Exception:
            budget.release_reservation(budget_reservation_id)
            raise
        if not reservation.created:
            budget.release_reservation(budget_reservation_id)
            receipt = reservation.receipt
            outcome = receipt.outcome
            if receipt.state != "completed" or outcome is None or receipt.context != plan.receipt_context:
                raise DerivedArtifactExperimentDenied("experiment_receipt_not_replayable")
            if (
                outcome.get("plan_ref") != plan.plan_ref
                or outcome.get("artifact_ref") != plan.candidate.artifact_ref
                or outcome.get("owned_resource_ref") != plan.owned_resource_ref
                or outcome.get("resource_binding_ref") != plan.resource_binding_ref
                or outcome.get("observed_constraints", {}).get("evidence_ref")
                != plan.observed_constraints.with_revocation_effect(
                    verdict=outcome.get("verdict", "inconclusive"),
                    phase_evidence_ref=outcome.get("phase_evidence", {}).get("evidence_ref", ""),
                ).evidence_ref
                or outcome.get("native_binding") != native_binding
            ):
                raise DerivedArtifactExperimentDenied("experiment_receipt_mismatch")
            return self._result(receipt)

        next_phase = 0
        phase_steps: list[dict[str, Any]] = []

        async def send(index: int, item: ProfileRequest) -> tuple[int, Any]:
            nonlocal next_phase
            if index < next_phase:
                raise DerivedArtifactExperimentDenied("experiment_phase_repeated")
            if index > next_phase:
                budget.skip_reservation_entries(
                    budget_reservation_id, index - next_phase
                )
            action = item.action()
            action.budget_reservation_id = budget_reservation_id
            remaining_before_send = budget.reservation_remaining(budget_reservation_id)
            try:
                status, response = await self.executors[item.actor_persona_id].executor.send_action(
                    action, headers=dict(item.headers)
                )
            except BaseException:
                next_phase = index + 1
                if budget.reservation_remaining(budget_reservation_id) == remaining_before_send:
                    # A transport exception can follow a target-side effect. Spend
                    # the uncertain attempt rather than restoring traffic capacity.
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

        baseline_valid = False
        direct_control_precondition_valid = False
        revocation_observed = False
        stale_effect_observed = False
        stale_denied = False
        direct_control_denied = False
        owner_control_valid = False
        cleanup_verified = False
        cleanup_attempted = False
        cleanup_acknowledged = False
        owner_cleanup_absent = False
        try:
            try:
                baseline_status, baseline_body = await send(0, plan.baseline)
                baseline_valid = (
                    baseline_status != DENIED_STATUS
                    and 200 <= baseline_status < 300
                    and _json_value(baseline_body, plan.effect_pointer) == plan.marker
                    and _locator_value(
                        {"response_body": baseline_body}, plan.baseline_resource_locator
                    ) == plan.owned_resource
                )
                if baseline_valid:
                    direct_before_status, direct_before_body = await send(1, plan.direct_control)
                    direct_control_precondition_valid = (
                        direct_before_status != DENIED_STATUS
                        and 200 <= direct_before_status < 300
                        and _json_value(direct_before_body, plan.effect_pointer) == plan.marker
                    )
                    if direct_control_precondition_valid:
                        revoke_status, revoke_body = await send(2, plan.revoke)
                        revocation_observed = (
                            revoke_status != DENIED_STATUS
                            and 200 <= revoke_status < 300
                            and _json_value(revoke_body, plan.revoke_pointer)
                            == plan.member_handle
                        )
                        if revocation_observed:
                            stale_status, stale_body = await send(3, plan.stale_read)
                            stale_effect_observed = (
                                stale_status != DENIED_STATUS
                                and 200 <= stale_status < 300
                                and _json_value(stale_body, plan.effect_pointer) == plan.marker
                                and _locator_value(
                                    {"response_body": stale_body}, plan.baseline_resource_locator
                                ) == plan.owned_resource
                            )
                            stale_denied = (
                                stale_status in _DENIAL_STATUSES
                                and _json_value(stale_body, plan.effect_pointer) != plan.marker
                            )
                            control_status, control_body = await send(4, plan.direct_control)
                            direct_control_denied = (
                                control_status in _DENIAL_STATUSES
                                and _json_value(control_body, plan.effect_pointer) != plan.marker
                            )
            finally:
                try:
                    owner_status, owner_body = await send(5, plan.owner_control)
                    owner_control_valid = (
                        owner_status != DENIED_STATUS
                        and 200 <= owner_status < 300
                        and _json_value(owner_body, plan.effect_pointer) == plan.marker
                    )
                finally:
                    cleanup_attempted = True
                    cleanup_status, cleanup_body = await send(6, plan.cleanup)
                    if (
                        cleanup_status != DENIED_STATUS
                        and 200 <= cleanup_status < 300
                        and _json_value(cleanup_body, plan.cleanup_pointer) is True
                    ):
                        cleanup_acknowledged = True
                        verify_status, verify_body = await send(7, plan.cleanup_verify)
                        member_handle_absent = (
                            verify_status == 404
                            and _json_value(verify_body, plan.effect_pointer)
                            != plan.marker
                        )
                        owner_status, owner_body = await send(8, plan.owner_cleanup_verify)
                        owner_cleanup_absent = (
                            owner_status == 404
                            and _json_value(owner_body, plan.effect_pointer)
                            != plan.marker
                        )
                        cleanup_verified = (
                            owner_control_valid and member_handle_absent
                            and owner_cleanup_absent
                        )
            verdict = (
                "vulnerable_stale_artifact_effect"
                if all((baseline_valid, direct_control_precondition_valid,
                        revocation_observed, stale_effect_observed,
                        direct_control_denied, cleanup_verified))
                else "secure_revocation_honored"
                if exemplar_kind == "secure_exemplar"
                and all((baseline_valid, direct_control_precondition_valid,
                        revocation_observed, stale_denied,
                        direct_control_denied, cleanup_verified))
                else "inconclusive"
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
                    raise DerivedArtifactExperimentDenied(
                        "experiment_native_identity_changed"
                    )
            phase_evidence = {
                "schema_version": 2,
                "steps": phase_steps,
            }
            phase_evidence["evidence_ref"] = stable_hash(
                "derived_artifact_phase_evidence", phase_evidence
            )
            outcome = {
                "kind": "derived_artifact_experiment",
                "status": "completed",
                "plan_ref": plan.plan_ref,
                "artifact_ref": plan.candidate.artifact_ref,
                "owned_resource_ref": plan.owned_resource_ref,
                "resource_binding_ref": plan.resource_binding_ref,
                "observed_constraints": plan.observed_constraints.with_revocation_effect(
                    verdict=verdict,
                    phase_evidence_ref=phase_evidence["evidence_ref"],
                ).to_dict(),
                "verdict": verdict,
                "baseline_valid": baseline_valid,
                "direct_control_precondition_valid": direct_control_precondition_valid,
                "revocation_observed": revocation_observed,
                "stale_effect_observed": stale_effect_observed,
                "direct_control_denied": direct_control_denied,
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
                    outcome, receipt_id=reservation.receipt.receipt_id
                )
                outcome["independent_evidence"] = independent.to_dict()
            receipt = self.receipts.complete(
                fingerprint,
                reservation_token=reservation.reservation_token,
                outcome=outcome,
            )
            return self._result(receipt)
        except BaseException as exc:
            if phase_recorder is not None and isinstance(
                exc, DerivedIndependentEvidenceDenied
            ):
                logger.warning("derived independent evidence refused: %s", exc)
            terminal = {
                "schema_version": 1,
                "kind": "derived_artifact_cleanup_terminal",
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
                "derived_artifact_cleanup_terminal", terminal
            )
            self.receipts.abort(
                fingerprint,
                reservation_token=reservation.reservation_token,
                reason="derived_artifact_experiment_runtime_error",
                terminal_evidence=terminal,
            )
            if not isinstance(exc, Exception):
                raise
            raise DerivedArtifactExperimentDenied("experiment_runtime_failed") from exc
        finally:
            budget.release_reservation(budget_reservation_id)

    @staticmethod
    def _result(receipt: BehavioralExecutionReceipt) -> DerivedArtifactExperimentResult:
        outcome = receipt.outcome
        if outcome is None or outcome.get("kind") != "derived_artifact_experiment":
            raise DerivedArtifactExperimentDenied("experiment_receipt_outcome_invalid")
        return DerivedArtifactExperimentResult(
            receipt=receipt,
            verdict=outcome["verdict"],
            baseline_valid=outcome["baseline_valid"],
            direct_control_precondition_valid=outcome["direct_control_precondition_valid"],
            revocation_observed=outcome["revocation_observed"],
            stale_effect_observed=outcome["stale_effect_observed"],
            direct_control_denied=outcome["direct_control_denied"],
            cleanup_verified=outcome["cleanup_verified"],
        )
