"""Transport-free evaluation of an observed derived-artifact revocation sequence.

This is a passive research result, not a finding or an execution grant. The
caller supplies ordered HTTP captures and explicit bindings for a researcher-
owned marker, resource, actors, and target response assertions. This module
does not send requests or infer a protected effect from an HTTP status alone.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Sequence
from urllib.parse import parse_qsl, unquote, urlsplit

from .lineage import ArtifactLineageCandidate, LocatorKind, ValueLineageLedger, ValueLocator
from .normalize import normalize_exchange, stable_hash

_MAX_RECORDS = 64
_MAX_BODY_CHARS = 65_536
_SOURCE_REF = re.compile(r"source_ref:[0-9a-f]{64}")
_PHASES = (
    "creation", "issue", "baseline", "direct_before", "revocation",
    "stale", "direct", "cleanup", "post_cleanup",
)


@dataclass(frozen=True, repr=False)
class ResponseAssertion:
    """One explicit target-response signal supplied by the research profile."""

    status: int
    locator: ValueLocator
    expected_value: str | int | bool

    def __post_init__(self) -> None:
        if type(self.status) is not int or not 100 <= self.status <= 599:
            raise ValueError("response assertion status is invalid")
        if not isinstance(self.locator, ValueLocator) or self.locator.kind is not LocatorKind.RESPONSE_JSON:
            raise ValueError("response assertion requires a JSON response locator")
        if type(self.expected_value) not in (str, int, bool):
            raise ValueError("response assertion value must be scalar")
        if isinstance(self.expected_value, str) and (not self.expected_value or len(self.expected_value) > 256):
            raise ValueError("response assertion text is invalid")


@dataclass(frozen=True, repr=False)
class DerivedArtifactEvaluationProfile:
    """Explicit source, role, resource, and response bindings for one capture."""

    discovery_record_count: int
    creation_source_ref: str
    direct_baseline_source_ref: str
    revocation_source_ref: str
    direct_control_source_ref: str
    stale_read_source_ref: str
    cleanup_source_ref: str
    post_cleanup_source_ref: str
    owner_persona_id: str
    producer_persona_id: str
    consumer_persona_id: str
    creation_marker_locator: ValueLocator
    creation_resource_locator: ValueLocator
    issue_resource_locator: ValueLocator
    revocation_resource_locator: ValueLocator
    direct_resource_locator: ValueLocator
    cleanup_resource_locator: ValueLocator
    effect_locator: ValueLocator
    revocation_ack: ResponseAssertion
    direct_denial: ResponseAssertion
    stale_denial: ResponseAssertion | None
    cleanup_ack: ResponseAssertion
    post_cleanup_denial: ResponseAssertion
    exemplar_kind: str = "secure_exemplar"

    def __post_init__(self) -> None:
        if type(self.discovery_record_count) is not int or not 2 <= self.discovery_record_count <= _MAX_RECORDS:
            raise ValueError("discovery record count is invalid")
        refs = (
            self.creation_source_ref, self.direct_baseline_source_ref,
            self.revocation_source_ref,
            self.direct_control_source_ref, self.stale_read_source_ref,
            self.cleanup_source_ref, self.post_cleanup_source_ref,
        )
        if any(type(ref) is not str or _SOURCE_REF.fullmatch(ref) is None for ref in refs) or len(set(refs)) != len(refs):
            raise ValueError("evaluation source refs are invalid or repeated")
        personas = (self.owner_persona_id, self.producer_persona_id, self.consumer_persona_id)
        if any(type(persona) is not str or not persona or len(persona) > 128 for persona in personas):
            raise ValueError("evaluation persona binding is invalid")
        if self.owner_persona_id == self.consumer_persona_id:
            raise ValueError("revoker and consumer must be distinct")
        request_locators = (
            self.creation_marker_locator, self.issue_resource_locator,
            self.revocation_resource_locator, self.direct_resource_locator,
            self.cleanup_resource_locator,
        )
        if any(not isinstance(locator, ValueLocator) or locator.kind is LocatorKind.RESPONSE_JSON for locator in request_locators):
            raise ValueError("evaluation request locator is invalid")
        for locator in (self.creation_resource_locator, self.effect_locator):
            if not isinstance(locator, ValueLocator) or locator.kind is not LocatorKind.RESPONSE_JSON:
                raise ValueError("evaluation response locator is invalid")
        if type(self.exemplar_kind) is not str or self.exemplar_kind not in {
            "secure_exemplar", "vulnerable_exemplar",
        }:
            raise ValueError("evaluation exemplar kind is invalid")
        if (
            (self.exemplar_kind == "secure_exemplar" and not isinstance(self.stale_denial, ResponseAssertion))
            or (self.exemplar_kind == "vulnerable_exemplar" and self.stale_denial is not None)
        ):
            raise ValueError("stale denial oracle does not match exemplar kind")
        for assertion in (
            self.revocation_ack, self.direct_denial, self.cleanup_ack,
            self.post_cleanup_denial,
        ):
            if not isinstance(assertion, ResponseAssertion):
                raise ValueError("evaluation response assertion is invalid")
        if any(
            assertion.status not in (401, 403, 404)
            for assertion in (
                self.direct_denial, self.post_cleanup_denial,
                *([self.stale_denial] if self.stale_denial is not None else []),
            )
        ):
            raise ValueError("denial assertions require an access-denial status")
        if not 200 <= self.revocation_ack.status < 300 or not 200 <= self.cleanup_ack.status < 300:
            raise ValueError("revocation and cleanup acknowledgements must succeed")


@dataclass(frozen=True)
class DerivedArtifactEvaluation:
    candidate_id: str
    artifact_ref: str
    verdict: str
    owned_marker_observed: bool
    artifact_bound: bool
    baseline_valid: bool
    direct_baseline_valid: bool
    revocation_observed: bool
    direct_control_denied: bool
    stale_effect_observed: bool
    stale_access_denied: bool
    cleanup_verified: bool
    post_cleanup_denied: bool
    reason_codes: tuple[str, ...] = ()
    kind: str = field(default="derived_artifact_revocation_evaluation", init=False)
    finding_authority: bool = field(default=False, init=False)
    promotion_authority: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "candidate_id": self.candidate_id,
            "artifact_ref": self.artifact_ref,
            "verdict": self.verdict,
            "owned_marker_observed": self.owned_marker_observed,
            "artifact_bound": self.artifact_bound,
            "baseline_valid": self.baseline_valid,
            "direct_baseline_valid": self.direct_baseline_valid,
            "revocation_observed": self.revocation_observed,
            "direct_control_denied": self.direct_control_denied,
            "stale_effect_observed": self.stale_effect_observed,
            "stale_access_denied": self.stale_access_denied,
            "cleanup_verified": self.cleanup_verified,
            "post_cleanup_denied": self.post_cleanup_denied,
            "reason_codes": list(self.reason_codes),
            "finding_authority": False,
            "promotion_authority": False,
        }


def _pointer_parts(pointer: str) -> tuple[str, ...]:
    return tuple(part.replace("~1", "/").replace("~0", "~") for part in pointer[1:].split("/"))


def _body(record: Mapping[str, Any], field_name: str) -> Any:
    raw = record.get(field_name)
    if isinstance(raw, (Mapping, list)):
        return raw
    if not isinstance(raw, str) or len(raw) > _MAX_BODY_CHARS:
        return None
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return None


def _walk(value: Any, parts: tuple[str, ...]) -> Any:
    for part in parts:
        if isinstance(value, Mapping):
            if part not in value:
                return None
            value = value[part]
        elif isinstance(value, list) and part.isdecimal() and int(part) < len(value):
            value = value[int(part)]
        else:
            return None
    return value


def _truncated(record: Mapping[str, Any], *, request: bool) -> bool:
    fields = (
        ("request_truncated", "request_body_truncated")
        if request else
        ("response_truncated", "response_body_truncated")
    )
    return any(bool(record.get(field)) for field in fields)


def _value(record: Mapping[str, Any], locator: ValueLocator) -> Any:
    parts = _pointer_parts(locator.pointer)
    if locator.kind is LocatorKind.RESPONSE_JSON:
        if _truncated(record, request=False):
            return None
        return _walk(_body(record, "response_body"), parts)
    if _truncated(record, request=True):
        return None
    if locator.kind is LocatorKind.REQUEST_JSON:
        return _walk(_body(record, "request_body"), parts)
    url = urlsplit(str(record.get("url") or ""))
    if locator.kind is LocatorKind.REQUEST_PATH:
        segments = [unquote(part) for part in url.path.split("/") if part]
        return _walk({"segments": segments}, parts)
    if locator.kind in (LocatorKind.REQUEST_QUERY, LocatorKind.REQUEST_FORM):
        if locator.kind is LocatorKind.REQUEST_QUERY:
            pairs = parse_qsl(url.query, keep_blank_values=True)
        else:
            body = record.get("request_body")
            pairs = parse_qsl(body, keep_blank_values=True) if isinstance(body, str) else []
        values: dict[str, list[str]] = {}
        for key, item in pairs:
            values.setdefault(key, []).append(item)
        return _walk(values, parts)
    return None


def _target_response(record: Optional[Mapping[str, Any]]) -> bool:
    return bool(
        isinstance(record, Mapping)
        and record.get("transport_state") == "target_response"
        and type(record.get("response_status")) is int
        and 100 <= record["response_status"] <= 599
        and isinstance(record.get("response_body"), str)
        and len(record["response_body"]) <= _MAX_BODY_CHARS
        and not _truncated(record, request=True)
        and not _truncated(record, request=False)
    )


def _assertion(record: Optional[Mapping[str, Any]], assertion: ResponseAssertion) -> bool:
    actual = _value(record, assertion.locator) if record is not None else None
    return bool(
        _target_response(record)
        and record["response_status"] == assertion.status
        and type(actual) is type(assertion.expected_value)
        and actual == assertion.expected_value
    )


def _successful_marker(record: Optional[Mapping[str, Any]], *, locator: ValueLocator, marker: str) -> bool:
    return bool(
        _target_response(record)
        and 200 <= record["response_status"] < 300
        and _value(record, locator) == marker
    )


def evaluate_derived_artifact_revocation(
    candidate: ArtifactLineageCandidate,
    records: Sequence[Mapping[str, Any]],
    *,
    owned_marker: str,
    profile: DerivedArtifactEvaluationProfile,
) -> DerivedArtifactEvaluation:
    """Evaluate observed target responses without issuing traffic or finding authority.

    ``transport_state='target_response'`` is a caller-supplied capture label,
    not independently authenticated provenance. A missing record or policy
    refusal is inconclusive even if it carries a synthetic HTTP-like status.
    """

    if not isinstance(candidate, ArtifactLineageCandidate):
        raise TypeError("candidate must be an ArtifactLineageCandidate")
    if not isinstance(profile, DerivedArtifactEvaluationProfile):
        raise TypeError("profile must be a DerivedArtifactEvaluationProfile")
    if type(owned_marker) is not str or not 8 <= len(owned_marker) <= 128 or any(ord(char) < 0x20 for char in owned_marker):
        raise ValueError("researcher-owned marker is invalid")
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes)) or not 2 <= len(records) <= _MAX_RECORDS:
        raise ValueError("ordered HTTP capture size is invalid")
    if any(not isinstance(record, Mapping) for record in records):
        raise TypeError("ordered HTTP captures must be mappings")

    reasons: set[str] = set()
    stage_records: dict[str, Mapping[str, Any]] = {}
    indexes: dict[str, int] = {}
    worlds: dict[str, str] = {}
    for index, record in enumerate(records):
        source_id = record.get("id")
        persona_id = record.get("persona_id")
        if (
            (source_id is not None and (type(source_id) is not str or not source_id))
            or type(persona_id) is not str or not persona_id
        ):
            reasons.add("capture_identity_invalid")
            continue
        try:
            exchange = normalize_exchange(
                record, source_id=str(source_id or index), world_id=persona_id
            )
        except (TypeError, ValueError):
            reasons.add("capture_shape_invalid")
            continue
        if exchange.source_id in stage_records:
            reasons.add("capture_source_ambiguous")
            continue
        stage_records[exchange.source_id] = record
        indexes[exchange.source_id] = index
        worlds[exchange.source_id] = exchange.world_id

    try:
        discovery = ValueLineageLedger(records[: profile.discovery_record_count])
        candidate_bound = candidate in discovery.artifact_candidates
    except (TypeError, ValueError):
        candidate_bound = False
    if not candidate_bound:
        reasons.add("candidate_not_bound_to_discovery_capture")

    refs = {
        "creation": profile.creation_source_ref,
        "issue": candidate.producer_source_ref,
        "baseline": candidate.consumer_source_ref,
        "direct_before": profile.direct_baseline_source_ref,
        "revocation": profile.revocation_source_ref,
        "direct": profile.direct_control_source_ref,
        "stale": profile.stale_read_source_ref,
        "cleanup": profile.cleanup_source_ref,
        "post_cleanup": profile.post_cleanup_source_ref,
    }
    if len(set(refs.values())) != len(refs):
        reasons.add("phase_source_ambiguous")
    phases = {name: stage_records.get(ref) for name, ref in refs.items()}
    if any(phases[name] is None for name in _PHASES):
        reasons.add("phase_record_missing")
    if all(ref in indexes for ref in refs.values()):
        ordered = [indexes[refs[name]] for name in _PHASES]
        if ordered != sorted(ordered) or ordered[2] >= profile.discovery_record_count or ordered[3] < profile.discovery_record_count:
            reasons.add("phase_order_invalid")
    expected_worlds = {
        "creation": profile.owner_persona_id,
        "issue": profile.producer_persona_id,
        "baseline": profile.consumer_persona_id,
        "direct_before": profile.consumer_persona_id,
        "revocation": profile.owner_persona_id,
        "direct": profile.consumer_persona_id,
        "stale": profile.consumer_persona_id,
        "cleanup": profile.owner_persona_id,
        "post_cleanup": profile.consumer_persona_id,
    }
    if any(
        worlds.get(refs[name]) != stable_hash("world", expected_worlds[name])
        for name in _PHASES
    ) or candidate.producer_world_ref != stable_hash("world", profile.producer_persona_id) or candidate.consumer_world_ref != stable_hash("world", profile.consumer_persona_id):
        reasons.add("phase_world_mismatch")
    if any(not _target_response(phases[name]) for name in _PHASES):
        reasons.add("target_response_missing")

    creation = phases["creation"]
    issue = phases["issue"]
    baseline = phases["baseline"]
    direct_before = phases["direct_before"]
    revocation = phases["revocation"]
    direct = phases["direct"]
    stale = phases["stale"]
    cleanup = phases["cleanup"]
    post_cleanup = phases["post_cleanup"]
    owned = bool(
        _target_response(creation)
        and 200 <= creation["response_status"] < 300
        and _value(creation, profile.creation_marker_locator) == owned_marker
    )
    if not owned:
        reasons.add("owned_marker_not_observed")
    resource = _value(creation, profile.creation_resource_locator) if creation else None
    resources = (
        _value(issue, profile.issue_resource_locator) if issue else None,
        _value(direct_before, profile.direct_resource_locator) if direct_before else None,
        _value(revocation, profile.revocation_resource_locator) if revocation else None,
        _value(direct, profile.direct_resource_locator) if direct else None,
        _value(cleanup, profile.cleanup_resource_locator) if cleanup else None,
    )
    resource_bound = bool(isinstance(resource, str) and resource and all(item == resource for item in resources))
    if not resource_bound:
        reasons.add("owned_resource_binding_missing")
    handle = _value(issue, candidate.producer_locator) if issue else None
    baseline_handle = _value(baseline, candidate.consumer_locator) if baseline else None
    stale_handle = _value(stale, candidate.consumer_locator) if stale else None
    post_cleanup_handle = _value(post_cleanup, candidate.consumer_locator) if post_cleanup else None
    same_read = bool(
        baseline and stale and post_cleanup
        and baseline.get("method") == stale.get("method") == post_cleanup.get("method")
        and baseline.get("url") == stale.get("url") == post_cleanup.get("url")
    )
    artifact_bound = bool(
        candidate_bound and isinstance(handle, str) and len(handle) >= 16
        and handle == baseline_handle == stale_handle == post_cleanup_handle
        and same_read
    )
    if not artifact_bound:
        reasons.add("exact_artifact_reuse_not_observed")
    baseline_valid = bool(owned and resource_bound and artifact_bound and _successful_marker(baseline, locator=profile.effect_locator, marker=owned_marker))
    if not baseline_valid:
        reasons.add("baseline_effect_unconfirmed")
    same_direct_control = bool(
        direct_before and direct
        and all(
            direct_before.get(field) == direct.get(field)
            for field in ("method", "url", "request_body", "headers", "request_headers")
        )
    )
    direct_baseline_valid = bool(
        resource_bound and same_direct_control
        and _successful_marker(
            direct_before, locator=profile.effect_locator, marker=owned_marker
        )
    )
    if not direct_baseline_valid:
        reasons.add("direct_control_baseline_unconfirmed")
    revoked = bool(resource_bound and _assertion(revocation, profile.revocation_ack))
    if not revoked:
        reasons.add("revocation_not_observed")
    direct_denied = bool(resource_bound and _assertion(direct, profile.direct_denial) and _value(direct, profile.effect_locator) != owned_marker)
    if not direct_denied:
        reasons.add("direct_control_not_denied_by_target")
    stale_effect = bool(artifact_bound and _successful_marker(stale, locator=profile.effect_locator, marker=owned_marker))
    stale_denied = bool(
        artifact_bound and profile.stale_denial is not None
        and _assertion(stale, profile.stale_denial)
        and _value(stale, profile.effect_locator) != owned_marker
    )
    if not stale_effect and not stale_denied:
        reasons.add("stale_read_inconclusive")
    cleaned = bool(resource_bound and _assertion(cleanup, profile.cleanup_ack))
    if not cleaned:
        reasons.add("cleanup_not_observed")
    post_denied = bool(artifact_bound and _assertion(post_cleanup, profile.post_cleanup_denial) and _value(post_cleanup, profile.effect_locator) != owned_marker)
    if not post_denied:
        reasons.add("post_cleanup_denial_not_observed")

    all_bound = not any(code in reasons for code in (
        "capture_identity_invalid", "capture_shape_invalid", "capture_source_ambiguous",
        "candidate_not_bound_to_discovery_capture", "phase_source_ambiguous",
        "phase_record_missing", "phase_order_invalid", "phase_world_mismatch",
        "target_response_missing",
    ))
    controls = (
        all_bound and baseline_valid and direct_baseline_valid
        and revoked and direct_denied and cleaned and post_denied
    )
    verdict = (
        "vulnerable_stale_artifact_effect" if controls and stale_effect else
        "secure_revocation_honored" if (
            controls and profile.exemplar_kind == "secure_exemplar" and stale_denied
        ) else
        "inconclusive"
    )
    return DerivedArtifactEvaluation(
        candidate_id=candidate.candidate_id,
        artifact_ref=candidate.artifact_ref,
        verdict=verdict,
        owned_marker_observed=owned,
        artifact_bound=artifact_bound,
        baseline_valid=baseline_valid,
        direct_baseline_valid=direct_baseline_valid,
        revocation_observed=revoked,
        direct_control_denied=direct_denied,
        stale_effect_observed=stale_effect,
        stale_access_denied=stale_denied,
        cleanup_verified=cleaned,
        post_cleanup_denied=post_denied,
        reason_codes=tuple(sorted(reasons)) if verdict == "inconclusive" else (),
    )


__all__ = [
    "DerivedArtifactEvaluation",
    "DerivedArtifactEvaluationProfile",
    "ResponseAssertion",
    "evaluate_derived_artifact_revocation",
]
