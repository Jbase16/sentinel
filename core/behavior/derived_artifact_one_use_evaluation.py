"""Transport-free evaluation of a captured one-use artifact and one replay.

The first successful member read belongs to the ordered native capture. Later
records are supplied by a separately governed caller. Their transport labels
alone are not provenance or finding authority; a caller must independently
bind the phase responses to its execution receipt before promotion.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Sequence
from urllib.parse import unquote, urlsplit

from .derived_artifact_evaluation import ResponseAssertion
from .lineage import ArtifactLineageCandidate, LocatorKind, ValueLineageLedger, ValueLocator
from .normalize import normalize_exchange, stable_hash


_MAX_RECORDS = 128
_MAX_BODY_CHARS = 65_536
_SOURCE_REF = re.compile(r"source_ref:[0-9a-f]{64}\Z")
_PHASES = (
    "create_a", "create_b", "issue", "first_use", "wrong_actor",
    "wrong_artifact", "replay", "owner_control_a", "owner_control_b",
    "cleanup_a", "cleanup_b", "post_cleanup_export", "post_cleanup_a",
    "post_cleanup_b",
)
_INVALID = object()


@dataclass(frozen=True, repr=False)
class OneUseEvaluationProfile:
    """Reviewed source, actor, locator, and response bindings for one run."""

    capture_record_count: int
    owner_persona_id: str
    member_persona_id: str
    member_email: str = field(repr=False)
    member_handle: str = field(repr=False)
    create_a_source_ref: str
    create_b_source_ref: str
    wrong_actor_source_ref: str
    wrong_artifact_source_ref: str
    replay_source_ref: str
    owner_control_a_source_ref: str
    owner_control_b_source_ref: str
    cleanup_a_source_ref: str
    cleanup_b_source_ref: str
    post_cleanup_export_source_ref: str
    post_cleanup_a_source_ref: str
    post_cleanup_b_source_ref: str
    creation_marker_locator: ValueLocator
    creation_b_body_locator: ValueLocator
    creation_resource_locator: ValueLocator
    issue_request_resource_locator: ValueLocator
    issue_resource_locator: ValueLocator
    issue_member_locator: ValueLocator
    issue_recipient_locator: ValueLocator
    issue_use_count_locator: ValueLocator
    first_resource_locator: ValueLocator
    effect_locator: ValueLocator
    wrong_artifact_resource_locator: ValueLocator
    cleanup_resource_locator: ValueLocator
    owner_control_resource_locator: ValueLocator
    owner_control_response_resource_locator: ValueLocator
    wrong_actor_denial: ResponseAssertion
    wrong_artifact_denial: ResponseAssertion
    replay_denial: ResponseAssertion
    cleanup_ack: ResponseAssertion
    post_cleanup_denial: ResponseAssertion
    creation_status: int = 201
    issue_status: int = 201
    cleanup_method: str = "PATCH"

    def __post_init__(self) -> None:
        if type(self.capture_record_count) is not int or not 4 <= self.capture_record_count <= _MAX_RECORDS:
            raise ValueError("one-use capture size is invalid")
        if (
            not isinstance(self.owner_persona_id, str)
            or not isinstance(self.member_persona_id, str)
            or not self.owner_persona_id
            or not self.member_persona_id
            or self.owner_persona_id == self.member_persona_id
            or type(self.member_email) is not str
            or not 3 <= len(self.member_email) <= 320
            or "@" not in self.member_email
            or type(self.member_handle) is not str
            or not 1 <= len(self.member_handle) <= 128
        ):
            raise ValueError("one-use account binding is invalid")
        refs = (
            self.create_a_source_ref, self.create_b_source_ref,
            self.wrong_actor_source_ref, self.wrong_artifact_source_ref,
            self.replay_source_ref, self.owner_control_a_source_ref,
            self.owner_control_b_source_ref, self.cleanup_a_source_ref,
            self.cleanup_b_source_ref, self.post_cleanup_export_source_ref,
            self.post_cleanup_a_source_ref, self.post_cleanup_b_source_ref,
        )
        if any(type(ref) is not str or _SOURCE_REF.fullmatch(ref) is None for ref in refs) or len(set(refs)) != len(refs):
            raise ValueError("one-use phase references are invalid")
        kinds = (
            (self.creation_marker_locator, LocatorKind.REQUEST_JSON),
            (self.creation_b_body_locator, LocatorKind.REQUEST_JSON),
            (self.creation_resource_locator, LocatorKind.RESPONSE_JSON),
            (self.issue_request_resource_locator, LocatorKind.REQUEST_PATH),
            (self.issue_resource_locator, LocatorKind.RESPONSE_JSON),
            (self.issue_member_locator, LocatorKind.RESPONSE_JSON),
            (self.issue_recipient_locator, LocatorKind.REQUEST_JSON),
            (self.issue_use_count_locator, LocatorKind.RESPONSE_JSON),
            (self.first_resource_locator, LocatorKind.RESPONSE_JSON),
            (self.effect_locator, LocatorKind.RESPONSE_JSON),
            (self.wrong_artifact_resource_locator, LocatorKind.REQUEST_PATH),
            (self.cleanup_resource_locator, LocatorKind.REQUEST_PATH),
            (self.owner_control_resource_locator, LocatorKind.REQUEST_PATH),
            (self.owner_control_response_resource_locator, LocatorKind.RESPONSE_JSON),
        )
        if any(not isinstance(locator, ValueLocator) or locator.kind is not kind for locator, kind in kinds):
            raise ValueError("one-use locator kind is invalid")
        assertions = (
            self.wrong_actor_denial, self.wrong_artifact_denial,
            self.replay_denial, self.cleanup_ack, self.post_cleanup_denial,
        )
        if any(not isinstance(item, ResponseAssertion) for item in assertions):
            raise ValueError("one-use response assertion is invalid")
        if (
            self.wrong_actor_denial.status not in (401, 403, 404)
            or self.wrong_artifact_denial.status not in (401, 403, 404)
            or self.replay_denial.status not in (401, 403, 404)
            or not 200 <= self.cleanup_ack.status < 300
            or self.post_cleanup_denial.status not in (401, 403, 404)
            or type(self.creation_status) is not int
            or not 200 <= self.creation_status < 300
            or type(self.issue_status) is not int
            or not 200 <= self.issue_status < 300
            or type(self.cleanup_method) is not str
            or self.cleanup_method not in {"POST", "PATCH", "DELETE"}
        ):
            raise ValueError("one-use response or cleanup contract is invalid")


@dataclass(frozen=True)
class OneUseEvaluation:
    candidate_id: str
    artifact_ref: str
    verdict: str
    owned_resources_bound: bool
    issuance_bound: bool
    first_use_valid: bool
    wrong_actor_denied: bool
    wrong_artifact_denied: bool
    replay_effect_observed: bool
    replay_denied_as_used: bool
    owner_controls_valid: bool
    cleanup_verified: bool
    post_cleanup_denied: bool
    reason_codes: tuple[str, ...] = ()
    kind: str = field(default="derived_artifact_one_use_evaluation", init=False)
    finding_authority: bool = field(default=False, init=False)
    promotion_authority: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, Any]:
        material = {
            "schema_version": 1,
            "kind": self.kind,
            "candidate_id": self.candidate_id,
            "artifact_ref": self.artifact_ref,
            "verdict": self.verdict,
            "owned_resources_bound": self.owned_resources_bound,
            "issuance_bound": self.issuance_bound,
            "first_use_valid": self.first_use_valid,
            "wrong_actor_denied": self.wrong_actor_denied,
            "wrong_artifact_denied": self.wrong_artifact_denied,
            "replay_effect_observed": self.replay_effect_observed,
            "replay_denied_as_used": self.replay_denied_as_used,
            "owner_controls_valid": self.owner_controls_valid,
            "cleanup_verified": self.cleanup_verified,
            "post_cleanup_denied": self.post_cleanup_denied,
            "reason_codes": list(self.reason_codes),
            "finding_authority": False,
            "promotion_authority": False,
        }
        material["evaluation_ref"] = stable_hash("derived_one_use_evaluation", material)
        return material


def _parse_json(raw: Any) -> Any:
    if isinstance(raw, (Mapping, list)):
        return raw
    if not isinstance(raw, str) or len(raw) > _MAX_BODY_CHARS:
        return _INVALID

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    try:
        return json.loads(raw, object_pairs_hook=unique)
    except (TypeError, ValueError):
        return _INVALID


def _value(record: Optional[Mapping[str, Any]], locator: ValueLocator) -> Any:
    if record is None:
        return _INVALID
    if locator.kind is LocatorKind.REQUEST_PATH:
        url = record.get("url")
        if not isinstance(url, str):
            return _INVALID
        current: Any = {"segments": [unquote(part) for part in urlsplit(url).path.split("/") if part]}
    else:
        field_name = "request_body" if locator.kind is LocatorKind.REQUEST_JSON else "response_body"
        current = _parse_json(record.get(field_name))
    if current is _INVALID:
        return _INVALID
    for raw_part in locator.pointer[1:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, Mapping):
            if part not in current:
                return _INVALID
            current = current[part]
        elif isinstance(current, list) and part.isdecimal() and int(part) < len(current):
            current = current[int(part)]
        else:
            return _INVALID
    return current


def _target_response(record: Optional[Mapping[str, Any]], *, native: bool) -> bool:
    if not isinstance(record, Mapping):
        return False
    transport = record.get("transport_state")
    return bool(
        (transport in (None, "target_response") if native else transport == "target_response")
        and type(record.get("response_status")) is int
        and 100 <= record["response_status"] <= 599
        and _parse_json(record.get("response_body")) is not _INVALID
        and not any(bool(record.get(key)) for key in (
            "request_truncated", "request_body_truncated",
            "response_truncated", "response_body_truncated",
        ))
    )


def _assertion(record: Optional[Mapping[str, Any]], assertion: ResponseAssertion) -> bool:
    actual = _value(record, assertion.locator)
    return bool(
        record is not None
        and record.get("response_status") == assertion.status
        and type(actual) is type(assertion.expected_value)
        and actual == assertion.expected_value
    )


def _same_read(first: Mapping[str, Any], other: Mapping[str, Any]) -> bool:
    return bool(
        first.get("method") == other.get("method") == "GET"
        and first.get("url") == other.get("url")
        and first.get("request_body") in (None, "")
        and other.get("request_body") in (None, "")
    )


def _wrong_resource_url(first_url: Any, other_url: Any, resource_a: str, resource_b: str) -> bool:
    if not isinstance(first_url, str) or not isinstance(other_url, str):
        return False
    try:
        first, other = urlsplit(first_url), urlsplit(other_url)
    except ValueError:
        return False
    first_parts = [unquote(part) for part in first.path.split("/") if part]
    other_parts = [unquote(part) for part in other.path.split("/") if part]
    differences = [
        index for index, (a, b) in enumerate(zip(first_parts, other_parts)) if a != b
    ]
    return bool(
        first.scheme == other.scheme and first.netloc == other.netloc
        and first.query == other.query and not first.fragment and not other.fragment
        and len(first_parts) == len(other_parts)
        and len(differences) == 1
        and first_parts[differences[0]] == resource_a
        and other_parts[differences[0]] == resource_b
    )


def _one_origin(records: Sequence[Optional[Mapping[str, Any]]]) -> bool:
    origins: set[tuple[str, str]] = set()
    for record in records:
        if record is None or not isinstance(record.get("url"), str):
            return False
        try:
            parts = urlsplit(record["url"])
        except ValueError:
            return False
        if (
            parts.scheme not in {"http", "https"} or not parts.hostname
            or parts.username is not None or parts.password is not None
            or parts.fragment
        ):
            return False
        origins.add((parts.scheme, parts.netloc))
    return len(origins) == 1


def evaluate_derived_artifact_one_use(
    candidate: ArtifactLineageCandidate,
    records: Sequence[Mapping[str, Any]],
    *,
    owned_marker: str,
    profile: OneUseEvaluationProfile,
) -> OneUseEvaluation:
    """Classify one captured first use and one later replay without authority."""

    if not isinstance(candidate, ArtifactLineageCandidate):
        raise TypeError("candidate must be an ArtifactLineageCandidate")
    if not isinstance(profile, OneUseEvaluationProfile):
        raise TypeError("profile must be a OneUseEvaluationProfile")
    if type(owned_marker) is not str or not 8 <= len(owned_marker) <= 128 or any(ord(c) < 32 for c in owned_marker):
        raise ValueError("one-use owned marker is invalid")
    if (
        not isinstance(records, Sequence) or isinstance(records, (str, bytes))
        or not profile.capture_record_count < len(records) <= _MAX_RECORDS
        or any(not isinstance(item, Mapping) for item in records)
    ):
        raise ValueError("one-use ordered records are invalid")

    reasons: set[str] = set()
    indexes: dict[str, int] = {}
    phases_by_ref: dict[str, Mapping[str, Any]] = {}
    worlds: dict[str, str] = {}
    for index, item in enumerate(records):
        source_id = item.get("id")
        if source_id is not None and (type(source_id) is not str or not source_id):
            reasons.add("capture_identity_invalid")
            continue
        persona = item.get("persona_id")
        if type(persona) is not str or not persona:
            reasons.add("capture_identity_invalid")
            continue
        try:
            exchange = normalize_exchange(
                item, source_id=str(source_id or index), world_id=persona,
            )
        except (TypeError, ValueError):
            reasons.add("capture_shape_invalid")
            continue
        if exchange.source_id in phases_by_ref:
            reasons.add("phase_source_ambiguous")
            continue
        indexes[exchange.source_id] = index
        phases_by_ref[exchange.source_id] = item
        worlds[exchange.source_id] = exchange.world_id

    try:
        discovery = ValueLineageLedger(records[:profile.capture_record_count])
        matches = [
            item for item in discovery.artifact_candidates
            if item.artifact_ref == candidate.artifact_ref
        ]
        candidate_bound = len(matches) == 1 and matches[0] == candidate
    except (TypeError, ValueError):
        candidate_bound = False
    if not candidate_bound:
        reasons.add("candidate_not_uniquely_bound_to_capture")

    refs = {
        "create_a": profile.create_a_source_ref,
        "create_b": profile.create_b_source_ref,
        "issue": candidate.producer_source_ref,
        "first_use": candidate.consumer_source_ref,
        "wrong_actor": profile.wrong_actor_source_ref,
        "wrong_artifact": profile.wrong_artifact_source_ref,
        "replay": profile.replay_source_ref,
        "owner_control_a": profile.owner_control_a_source_ref,
        "owner_control_b": profile.owner_control_b_source_ref,
        "cleanup_a": profile.cleanup_a_source_ref,
        "cleanup_b": profile.cleanup_b_source_ref,
        "post_cleanup_export": profile.post_cleanup_export_source_ref,
        "post_cleanup_a": profile.post_cleanup_a_source_ref,
        "post_cleanup_b": profile.post_cleanup_b_source_ref,
    }
    if len(set(refs.values())) != len(refs):
        reasons.add("phase_source_ambiguous")
    phases = {name: phases_by_ref.get(ref) for name, ref in refs.items()}
    if any(phases[name] is None for name in _PHASES):
        reasons.add("phase_record_missing")
    if not _one_origin([phases[name] for name in _PHASES]):
        reasons.add("phase_origin_mismatch")
    if all(ref in indexes for ref in refs.values()):
        ordered = [indexes[refs[name]] for name in _PHASES]
        if ordered != sorted(ordered) or ordered[3] >= profile.capture_record_count or ordered[4] < profile.capture_record_count:
            reasons.add("phase_order_invalid")
    expected_worlds = {
        "create_a": profile.owner_persona_id,
        "create_b": profile.owner_persona_id,
        "issue": profile.owner_persona_id,
        "first_use": profile.member_persona_id,
        "wrong_actor": profile.owner_persona_id,
        "wrong_artifact": profile.member_persona_id,
        "replay": profile.member_persona_id,
        "owner_control_a": profile.owner_persona_id,
        "owner_control_b": profile.owner_persona_id,
        "cleanup_a": profile.owner_persona_id,
        "cleanup_b": profile.owner_persona_id,
        "post_cleanup_export": profile.member_persona_id,
        "post_cleanup_a": profile.owner_persona_id,
        "post_cleanup_b": profile.owner_persona_id,
    }
    if (
        any(worlds.get(refs[name]) != stable_hash("world", expected_worlds[name]) for name in _PHASES)
        or candidate.producer_world_ref != stable_hash("world", profile.owner_persona_id)
        or candidate.consumer_world_ref != stable_hash("world", profile.member_persona_id)
    ):
        reasons.add("phase_world_mismatch")
    if any(
        not _target_response(
            phases[name], native=name in {"create_a", "create_b", "issue", "first_use"},
        )
        for name in _PHASES
    ):
        reasons.add("target_response_missing")

    a, b, issue, first = (phases[name] for name in _PHASES[:4])
    resource_a = _value(a, profile.creation_resource_locator)
    resource_b = _value(b, profile.creation_resource_locator)
    marker_observed = _value(a, profile.creation_marker_locator) == owned_marker
    body_b = _value(b, profile.creation_b_body_locator)
    resources_bound = bool(
        isinstance(resource_a, str) and resource_a
        and isinstance(resource_b, str) and resource_b != resource_a
        and isinstance(body_b, str) and body_b and body_b != owned_marker
        and marker_observed
        and a is not None and b is not None
        and a.get("method") == b.get("method") == "POST"
        and a.get("url") == b.get("url")
        and a.get("response_status") == b.get("response_status") == profile.creation_status
    )
    if not resources_bound:
        reasons.add("owned_resources_not_bound")
    handle = _value(issue, candidate.producer_locator)
    first_handle = _value(first, candidate.consumer_locator)
    issue_bound = bool(
        resources_bound and issue is not None and first is not None
        and issue.get("method") == "POST"
        and issue.get("response_status") == profile.issue_status
        and _value(issue, profile.issue_request_resource_locator) == resource_a
        and _value(issue, profile.issue_resource_locator) == resource_a
        and _value(issue, profile.issue_member_locator) == profile.member_handle
        and _value(issue, profile.issue_recipient_locator) == profile.member_email
        and type(_value(issue, profile.issue_use_count_locator)) is int
        and _value(issue, profile.issue_use_count_locator) == 1
        and isinstance(handle, str) and len(handle) >= 16
        and handle == first_handle
    )
    if not issue_bound:
        reasons.add("one_use_issuance_not_bound")
    first_valid = bool(
        issue_bound and first is not None
        and first.get("method") == "GET"
        and first.get("response_status") == 200
        and _value(first, profile.wrong_artifact_resource_locator) == resource_a
        and _value(first, profile.first_resource_locator) == resource_a
        and _value(first, profile.effect_locator) == owned_marker
    )
    if not first_valid:
        reasons.add("captured_first_use_unconfirmed")

    wrong_actor = phases["wrong_actor"]
    wrong_artifact = phases["wrong_artifact"]
    replay = phases["replay"]
    wrong_actor_denied = bool(
        first_valid and first is not None and wrong_actor is not None
        and _same_read(first, wrong_actor)
        and _assertion(wrong_actor, profile.wrong_actor_denial)
        and _value(wrong_actor, profile.effect_locator) != owned_marker
    )
    wrong_artifact_denied = bool(
        first_valid and first is not None and wrong_artifact is not None
        and wrong_artifact.get("method") == "GET"
        and _wrong_resource_url(first.get("url"), wrong_artifact.get("url"), resource_a, resource_b)
        and _value(wrong_artifact, profile.wrong_artifact_resource_locator) == resource_b
        and _value(wrong_artifact, candidate.consumer_locator) == handle
        and _assertion(wrong_artifact, profile.wrong_artifact_denial)
        and _value(wrong_artifact, profile.effect_locator) != owned_marker
    )
    if not wrong_actor_denied:
        reasons.add("wrong_actor_control_failed")
    if not wrong_artifact_denied:
        reasons.add("wrong_artifact_control_failed")
    same_replay = bool(first is not None and replay is not None and _same_read(first, replay))
    replay_effect = bool(
        first_valid and same_replay and replay is not None
        and replay.get("response_status") == 200
        and _value(replay, profile.first_resource_locator) == resource_a
        and _value(replay, profile.effect_locator) == owned_marker
        and _value(replay, candidate.consumer_locator) == handle
    )
    replay_denied = bool(
        first_valid and same_replay and replay is not None
        and _assertion(replay, profile.replay_denial)
        and _value(replay, profile.effect_locator) != owned_marker
    )
    if not replay_effect and not replay_denied:
        reasons.add("replay_effect_inconclusive")

    control_a, control_b = phases["owner_control_a"], phases["owner_control_b"]
    owner_controls_valid = bool(
        resources_bound and control_a is not None and control_b is not None
        and control_a.get("method") == control_b.get("method") == "GET"
        and control_a.get("response_status") == control_b.get("response_status") == 200
        and _value(control_a, profile.owner_control_resource_locator) == resource_a
        and _value(control_b, profile.owner_control_resource_locator) == resource_b
        and _value(control_a, profile.owner_control_response_resource_locator) == resource_a
        and _value(control_b, profile.owner_control_response_resource_locator) == resource_b
        and _value(control_a, profile.effect_locator) == owned_marker
        and _value(control_b, profile.effect_locator) == body_b
    )
    if not owner_controls_valid:
        reasons.add("owner_controls_unconfirmed")
    cleanup_a, cleanup_b = phases["cleanup_a"], phases["cleanup_b"]
    cleaned = bool(
        owner_controls_valid and cleanup_a is not None and cleanup_b is not None
        and cleanup_a.get("method") == cleanup_b.get("method") == profile.cleanup_method
        and _value(cleanup_a, profile.cleanup_resource_locator) == resource_a
        and _value(cleanup_b, profile.cleanup_resource_locator) == resource_b
        and _assertion(cleanup_a, profile.cleanup_ack)
        and _assertion(cleanup_b, profile.cleanup_ack)
    )
    if not cleaned:
        reasons.add("owned_cleanup_unconfirmed")
    post_export = phases["post_cleanup_export"]
    post_a, post_b = phases["post_cleanup_a"], phases["post_cleanup_b"]
    post_denied = bool(
        cleaned and first is not None and post_export is not None
        and control_a is not None and control_b is not None
        and post_a is not None and post_b is not None
        and _same_read(first, post_export)
        and _same_read(control_a, post_a)
        and _same_read(control_b, post_b)
        and all(_assertion(item, profile.post_cleanup_denial) for item in (post_export, post_a, post_b))
        and all(_value(item, profile.effect_locator) != owned_marker for item in (post_export, post_a, post_b))
    )
    if not post_denied:
        reasons.add("post_cleanup_denial_unconfirmed")

    controls = bool(
        not any(code in reasons for code in (
            "capture_identity_invalid", "capture_shape_invalid",
            "phase_source_ambiguous", "phase_record_missing", "phase_order_invalid",
            "phase_world_mismatch", "phase_origin_mismatch", "target_response_missing",
            "candidate_not_uniquely_bound_to_capture",
        ))
        and first_valid and wrong_actor_denied and wrong_artifact_denied
        and owner_controls_valid and cleaned and post_denied
    )
    verdict = (
        "vulnerable_one_use_replay_effect" if controls and replay_effect else
        "secure_one_use_honored" if controls and replay_denied else
        "inconclusive"
    )
    return OneUseEvaluation(
        candidate_id=candidate.candidate_id,
        artifact_ref=candidate.artifact_ref,
        verdict=verdict,
        owned_resources_bound=resources_bound,
        issuance_bound=issue_bound,
        first_use_valid=first_valid,
        wrong_actor_denied=wrong_actor_denied,
        wrong_artifact_denied=wrong_artifact_denied,
        replay_effect_observed=replay_effect,
        replay_denied_as_used=replay_denied,
        owner_controls_valid=owner_controls_valid,
        cleanup_verified=cleaned,
        post_cleanup_denied=post_denied,
        reason_codes=tuple(sorted(reasons)) if verdict == "inconclusive" else (),
    )


__all__ = [
    "OneUseEvaluation", "OneUseEvaluationProfile",
    "evaluate_derived_artifact_one_use",
]
