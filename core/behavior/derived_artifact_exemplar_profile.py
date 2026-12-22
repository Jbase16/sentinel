"""Compile a private experiment profile from an attested exemplar.

This is a transport-free compiler, not a discovery route or an authority grant.
The caller must obtain the exemplar records and phase attestations from a
server-managed native capture, retain its immutable digest, and validate the
signed envelope, accounts, sessions, origin, and capture lifetime. Client JSON
is never a trusted source for any of those inputs.

Version 1 requires an exemplar where revocation already denied the old handle.
Version 2 accepts an observed stale effect with independent direct and cleanup
controls; it cannot supply a stale-denial assertion or a secure verdict.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence
from urllib.parse import parse_qsl, urlsplit

from core.base.scope import canonical_origin

from .derived_artifact_experiment import _locator_value
from .derived_artifact_reproduction import DerivedArtifactReproductionTemplate
from .lineage import (
    ArtifactLineageCandidate, LocatorKind, RehydrationDenied, ValueLineageLedger,
    ValueLocator,
)
from .native_capture_store import LoadedNativeOrderedCapture
from .normalize import normalize_exchange, stable_hash


_PHASE_ACTORS = ("member", "member", "owner", "member", "member", "owner", "member")
_VULNERABLE_PHASE_ACTORS = (*_PHASE_ACTORS, "owner")
_EXEMPLAR_KINDS = frozenset({"secure_exemplar", "vulnerable_exemplar"})
_DENIAL_STATUSES = frozenset({401, 403, 404})
_METHODS = frozenset({"GET", "POST", "PATCH", "DELETE"})
_URL_SEGMENT = re.compile(r"[A-Za-z0-9._~-]{1,256}\Z")
_MARKER = re.compile(r"owned-canary-[0-9a-f]{24,64}\Z")
_DYNAMIC = re.compile(
    r"(?:[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}|\d{4,}|[0-9a-fA-F]{16,}|"
    r"[A-Za-z][A-Za-z0-9_-]{14,}[0-9][A-Za-z0-9_-]*|[^@\s]+@[^@\s]+\.[^@\s]+)\Z"
)
_MAX_RECORDS = 128
_MAX_RECORD_BYTES = 4 * 1024 * 1024
_MAX_BODY_BYTES = 16_384


class ExemplarProfileDenied(ValueError):
    """The private captures do not support one exact secure profile."""


@dataclass(frozen=True)
class NativePhaseAttestation:
    """Server-observed binding for one selected native exchange."""

    source_ref: str
    record_index: int
    actor_persona_id: str
    native_session_id: str


@dataclass(frozen=True)
class ExemplarProfileSelection:
    """Operator-selected source refs and locators; no route is inferred by name."""

    exemplar_candidate_id: str
    exemplar_creation_source_ref: str
    fresh_creation_source_ref: str
    phase_source_refs: tuple[str, ...]
    creation_marker_locator: ValueLocator
    creation_resource_locator: ValueLocator
    producer_resource_locator: ValueLocator
    baseline_resource_locator: ValueLocator
    producer_member_locator: ValueLocator
    producer_recipient_locator: ValueLocator
    producer_handle_locator: ValueLocator
    baseline_handle_locator: ValueLocator
    revoke_resource_locator: ValueLocator
    revoke_member_locator: ValueLocator
    direct_resource_locator: ValueLocator
    cleanup_resource_locator: ValueLocator
    effect_pointer: str
    revoke_pointer: str
    cleanup_pointer: str
    denial_pointer: str


@dataclass(frozen=True, repr=False)
class NonexecutingDerivedProfileProposal:
    """Private profile material; ``summary`` is the only public serialization."""

    proposal_ref: str
    exemplar_capture_digest: str
    fresh_capture_ref: str
    _profile_json: str = field(repr=False)
    limitation: str = "secure_revocation_exemplar_only"
    schema_version: int = 1
    executable: bool = False
    finding_authority: bool = False
    promotion_authority: bool = False

    def private_profile(self) -> dict[str, Any]:
        """Return a caller-isolated copy for a separate reviewed profile gate."""

        return json.loads(self._profile_json)

    def summary(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "kind": "derived_artifact_exemplar_profile_proposal",
            "proposal_ref": self.proposal_ref,
            "exemplar_capture_digest": self.exemplar_capture_digest,
            "fresh_capture_ref": self.fresh_capture_ref,
            "limitation": self.limitation,
            "executable": False,
            "finding_authority": False,
            "promotion_authority": False,
        }

    def __repr__(self) -> str:
        return (
            "NonexecutingDerivedProfileProposal("
            f"proposal_ref={self.proposal_ref!r}, profile=REDACTED, "
            "executable=False)"
        )


def _deny(reason: str) -> None:
    raise ExemplarProfileDenied(reason)


def _bounded_text(value: Any, *, maximum: int = 256) -> str:
    if (
        type(value) is not str or not 1 <= len(value) <= maximum
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        _deny("exemplar_selected_value_invalid")
    return value


def _capture_ledger(records: Sequence[Mapping[str, Any]], digest: str) -> ValueLineageLedger:
    if (
        not isinstance(records, (tuple, list))
        or not 9 <= len(records) <= _MAX_RECORDS
        or any(not isinstance(item, Mapping) for item in records)
    ):
        _deny("exemplar_capture_invalid")
    try:
        encoded = json.dumps(records, sort_keys=True, allow_nan=False).encode("utf-8")
        if len(encoded) > _MAX_RECORD_BYTES:
            _deny("exemplar_capture_limit_exceeded")
        ledger = ValueLineageLedger(records)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ExemplarProfileDenied("exemplar_capture_invalid") from exc
    if ledger.capture_digest != digest or len(ledger.observations) != len(records):
        _deny("exemplar_capture_changed")
    return ledger


def _record(ledger: ValueLineageLedger, source_ref: str) -> dict[str, Any]:
    try:
        return ledger._record(source_ref)
    except Exception as exc:
        raise ExemplarProfileDenied("exemplar_source_unavailable") from exc


def _origin_url(url: Any, origin: str) -> str:
    if type(url) is not str or len(url) > 4096 or any(
        char.isspace() or ord(char) < 32 or char == "\\" for char in url
    ):
        _deny("exemplar_url_invalid")
    try:
        parts = urlsplit(url)
        parsed = canonical_origin(url)
    except ValueError as exc:
        raise ExemplarProfileDenied("exemplar_url_invalid") from exc
    if (
        parsed is None or parsed.as_url() != origin
        or parts.username is not None or parts.password is not None
        or parts.fragment or not parts.path.startswith("/")
        or "//" in parts.path or "%" in parts.path or ";" in parts.path
        or any(segment in {".", ".."} for segment in parts.path.split("/"))
    ):
        _deny("exemplar_off_origin_or_unsafe_url")
    return url


def _complete_record(record: Mapping[str, Any], origin: str) -> None:
    if (
        record.get("transport_state", "target_response") != "target_response"
        or any(bool(record.get(flag)) for flag in (
            "request_truncated", "request_body_truncated",
            "response_truncated", "response_body_truncated",
        ))
        or type(record.get("response_status")) is not int
        or not 100 <= record["response_status"] <= 599
        or str(record.get("method") or "").upper() not in _METHODS
    ):
        _deny("exemplar_exchange_incomplete")
    _origin_url(record.get("url"), origin)


def _selected_value(record: Mapping[str, Any], locator: ValueLocator) -> str:
    if not isinstance(locator, ValueLocator):
        _deny("exemplar_locator_invalid")
    return _bounded_text(_locator_value(record, locator))


def _json_response_value(record: Mapping[str, Any], pointer: str) -> Any:
    return _locator_value(record, ValueLocator(LocatorKind.RESPONSE_JSON, pointer))


def _response_assertion(record: Mapping[str, Any], pointer: str) -> dict[str, Any]:
    status = record["response_status"]
    value = _json_response_value(record, pointer)
    if status not in _DENIAL_STATUSES or type(value) not in (str, int, bool):
        _deny("exemplar_denial_unobserved")
    if type(value) is str:
        _bounded_text(value, maximum=256)
        if _dynamic_unknown(value):
            _deny("exemplar_denial_dynamic_value")
    return {"status": status, "pointer": pointer, "expected_value": value}


def _request_body(record: Mapping[str, Any]) -> Any:
    body = record.get("request_body")
    if body in (None, ""):
        return None
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except (TypeError, ValueError) as exc:
            raise ExemplarProfileDenied("exemplar_request_body_not_json") from exc
    if not isinstance(body, (dict, list)):
        _deny("exemplar_request_body_not_json")
    try:
        if len(json.dumps(body, allow_nan=False).encode("utf-8")) > _MAX_BODY_BYTES:
            _deny("exemplar_request_body_limit_exceeded")
    except (TypeError, ValueError, OverflowError) as exc:
        raise ExemplarProfileDenied("exemplar_request_body_invalid") from exc
    return body


def _dynamic_unknown(value: str) -> bool:
    return bool(_DYNAMIC.fullmatch(value))


def _substitute_scalar(value: Any, substitutions: Mapping[str, str]) -> Any:
    if isinstance(value, str):
        if value in substitutions:
            return substitutions[value]
        if any(secret in value for secret in substitutions):
            _deny("exemplar_partial_private_value")
        if _dynamic_unknown(value):
            _deny("exemplar_unknown_dynamic_value")
        return value
    if isinstance(value, dict):
        if len(value) > 64 or any(not isinstance(key, str) or _dynamic_unknown(key) for key in value):
            _deny("exemplar_unknown_dynamic_field")
        return {key: _substitute_scalar(item, substitutions) for key, item in value.items()}
    if isinstance(value, list):
        if len(value) > 64:
            _deny("exemplar_body_limit_exceeded")
        return [_substitute_scalar(item, substitutions) for item in value]
    if value is None or type(value) in (bool, int, float):
        return value
    _deny("exemplar_body_type_invalid")


def _substitute_url(
    url: str, origin: str, substitutions: Mapping[str, str],
    *, template: bool = False,
) -> str:
    _origin_url(url, origin)
    parts = urlsplit(url)
    path_parts = parts.path.split("/")
    output: list[str] = []
    for segment in path_parts:
        if segment in substitutions:
            output.append(substitutions[segment])
        elif any(secret in segment for secret in substitutions) or _dynamic_unknown(segment):
            _deny("exemplar_unknown_dynamic_path")
        else:
            output.append(segment)
    query_parts = []
    if parts.query:
        pairs = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=True)
        if "&".join(f"{key}={value}" for key, value in pairs) != parts.query:
            _deny("exemplar_query_ambiguous")
        for key, value in pairs:
            if _dynamic_unknown(key):
                _deny("exemplar_query_ambiguous")
            query_parts.append(f"{key}={_substitute_scalar(value, substitutions)}")
    path = "/".join(output)
    suffix = "?" + "&".join(query_parts) if query_parts else ""
    result = ("" if template else origin) + path + suffix
    if not template:
        _origin_url(result, origin)
    return result


def _request(
    record: Mapping[str, Any], origin: str, substitutions: Mapping[str, str],
) -> dict[str, Any]:
    method = str(record.get("method") or "").upper()
    body = _request_body(record)
    if method not in _METHODS or (method == "GET" and body is not None):
        _deny("exemplar_request_invalid")
    result = {
        "method": method,
        "url": _substitute_url(record["url"], origin, substitutions),
        "body": _substitute_scalar(body, substitutions),
        "headers": {},
    }
    return result


def _member_headers(record: Mapping[str, Any]) -> dict[str, str]:
    source = record.get("headers") or record.get("request_headers") or {}
    if not isinstance(source, Mapping) or len(source) > 2:
        _deny("fresh_consumer_headers_invalid")
    result: dict[str, str] = {}
    for key, value in source.items():
        if (
            type(key) is not str or key.lower() not in {"accept", "content-type"}
            or key.lower() in result or type(value) is not str or len(value) > 4096
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
        ):
            _deny("fresh_consumer_headers_invalid")
        result[key.lower()] = value
    return result


def _same_request(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    return (
        left.get("method") == right.get("method")
        and left.get("url") == right.get("url")
        and _request_body(left) == _request_body(right)
    )


def _known_resource(
    ledger: ValueLineageLedger,
    candidate: ArtifactLineageCandidate,
    creation_source_ref: str,
    selection: ExemplarProfileSelection,
    owner_persona_id: str,
    member_persona_id: str,
    origin: str,
) -> tuple[str, str, str, str]:
    observations = {item.source_ref: item for item in ledger.observations}
    creation_observation = observations.get(creation_source_ref)
    producer_observation = observations.get(candidate.producer_source_ref)
    baseline_observation = observations.get(candidate.consumer_source_ref)
    if (
        creation_observation is None or producer_observation is None
        or baseline_observation is None
        or creation_observation.world_ref != stable_hash("world", owner_persona_id)
        or producer_observation.world_ref != stable_hash("world", owner_persona_id)
        or baseline_observation.world_ref != stable_hash("world", member_persona_id)
        or not creation_observation.record_index < producer_observation.record_index < baseline_observation.record_index
        or selection.creation_resource_locator.kind is not LocatorKind.RESPONSE_JSON
        or selection.producer_resource_locator.kind is LocatorKind.RESPONSE_JSON
        or selection.baseline_resource_locator.kind is not LocatorKind.RESPONSE_JSON
        or selection.producer_member_locator.kind is not LocatorKind.RESPONSE_JSON
        or selection.producer_handle_locator != candidate.producer_locator
        or selection.baseline_handle_locator != candidate.consumer_locator
    ):
        _deny("exemplar_owned_lineage_invalid")
    creation = _record(ledger, creation_source_ref)
    producer = _record(ledger, candidate.producer_source_ref)
    baseline = _record(ledger, candidate.consumer_source_ref)
    for item in (creation, producer, baseline):
        _complete_record(item, origin)
    if creation["method"].upper() != "POST" or not 200 <= creation["response_status"] < 300:
        _deny("exemplar_creation_unconfirmed")
    marker = _selected_value(creation, selection.creation_marker_locator)
    resource = _selected_value(creation, selection.creation_resource_locator)
    member = _selected_value(producer, selection.producer_member_locator)
    handle = _selected_value(producer, selection.producer_handle_locator)
    if (
        _selected_value(producer, selection.producer_resource_locator) != resource
        or _selected_value(baseline, selection.baseline_resource_locator) != resource
        or _selected_value(baseline, selection.baseline_handle_locator) != handle
        or not 200 <= baseline["response_status"] < 300
        or _json_response_value(baseline, selection.effect_pointer) != marker
        or len({marker, resource, member, handle}) != 4
    ):
        _deny("exemplar_owned_lineage_unconfirmed")
    return resource, marker, member, handle


def compile_derived_artifact_exemplar_profile(
    *,
    exemplar_records: Sequence[Mapping[str, Any]],
    exemplar_capture_digest: str,
    exemplar_owner_persona_id: str,
    exemplar_member_persona_id: str,
    exemplar_owner_session_id: str,
    exemplar_member_session_id: str,
    exemplar_native_phase_attestations: tuple[NativePhaseAttestation, ...],
    fresh_capture: LoadedNativeOrderedCapture,
    fresh_candidate_id: str,
    fresh_owner_persona_id: str,
    fresh_member_persona_id: str,
    selection: ExemplarProfileSelection,
    exemplar_kind: str = "secure_exemplar",
) -> NonexecutingDerivedProfileProposal:
    """Compile one exact private proposal without sending or authorizing traffic."""

    if type(exemplar_kind) is not str or exemplar_kind not in _EXEMPLAR_KINDS:
        _deny("exemplar_kind_invalid")
    phase_actors = (
        _VULNERABLE_PHASE_ACTORS
        if exemplar_kind == "vulnerable_exemplar" else _PHASE_ACTORS
    )
    if (
        not isinstance(selection, ExemplarProfileSelection)
        or not isinstance(fresh_capture, LoadedNativeOrderedCapture)
        or not isinstance(exemplar_capture_digest, str)
        or not all(type(item) is str and item for item in (
            exemplar_owner_persona_id, exemplar_member_persona_id,
            exemplar_owner_session_id, exemplar_member_session_id,
            fresh_owner_persona_id, fresh_member_persona_id,
        ))
        or exemplar_owner_persona_id == exemplar_member_persona_id
        or fresh_owner_persona_id == fresh_member_persona_id
        or len(selection.phase_source_refs) != len(phase_actors)
        or len(set(selection.phase_source_refs)) != len(phase_actors)
        or len(exemplar_native_phase_attestations) != len(phase_actors)
    ):
        _deny("exemplar_input_invalid")
    origin = fresh_capture.target_origin
    if (
        canonical_origin(origin) is None
        or canonical_origin(origin).as_url() != origin
        or fresh_capture.source_persona_id != fresh_owner_persona_id
        or fresh_capture.peer_persona_id != fresh_member_persona_id
        or not fresh_capture.source_session_id or not fresh_capture.peer_session_id
    ):
        _deny("fresh_capture_binding_invalid")
    exemplar = _capture_ledger(exemplar_records, exemplar_capture_digest)
    for item in exemplar_records:
        _complete_record(item, origin)
    observations = {item.source_ref: item for item in exemplar.observations}
    phase_observations = [observations.get(ref) for ref in selection.phase_source_refs]
    if any(item is None for item in phase_observations):
        _deny("exemplar_phase_unavailable")
    indices = [item.record_index for item in phase_observations]
    if indices != sorted(indices) or len(set(indices)) != len(phase_actors):
        _deny("exemplar_phase_order_invalid")
    phase_records = [_record(exemplar, ref) for ref in selection.phase_source_refs]
    for index, (role, observation, record, attestation) in enumerate(zip(
        phase_actors, phase_observations, phase_records,
        exemplar_native_phase_attestations,
    )):
        persona = exemplar_owner_persona_id if role == "owner" else exemplar_member_persona_id
        session = exemplar_owner_session_id if role == "owner" else exemplar_member_session_id
        if (
            not isinstance(attestation, NativePhaseAttestation)
            or attestation.source_ref != selection.phase_source_refs[index]
            or attestation.record_index != observation.record_index
            or attestation.actor_persona_id != persona
            or attestation.native_session_id != session
            or observation.world_ref != stable_hash("world", persona)
            or record.get("persona_id") != persona
        ):
            _deny("exemplar_native_phase_binding_invalid")
        _complete_record(record, origin)
    # The selected first phase is the member's ordinary baseline read and is
    # also the artifact candidate's consumer. It must be part of discovery.
    discovery_records = exemplar_records[:indices[0] + 1]
    try:
        discovery = ValueLineageLedger(discovery_records)
        exemplar_candidate = next(
            item for item in discovery.artifact_candidates
            if item.candidate_id == selection.exemplar_candidate_id
        )
        fresh = fresh_capture.ledger()
        fresh_candidate = next(
            item for item in fresh.artifact_candidates
            if item.candidate_id == fresh_candidate_id
        )
        discovery.artifact_required_sources(exemplar_candidate)
        fresh.artifact_required_sources(fresh_candidate)
    except (TypeError, ValueError, StopIteration, RehydrationDenied) as exc:
        raise ExemplarProfileDenied("exemplar_candidate_unavailable") from exc
    for observation in fresh.observations:
        _complete_record(_record(fresh, observation.source_ref), origin)
    if (
        fresh_candidate_id not in fresh_capture.candidate_ids
        or discovery.observations[-1].record_index != indices[0]
        or exemplar_candidate.consumer_source_ref != selection.phase_source_refs[0]
    ):
        _deny("exemplar_candidate_unavailable")
    ex_resource, ex_marker, ex_member, ex_handle = _known_resource(
        discovery, exemplar_candidate, selection.exemplar_creation_source_ref,
        selection, exemplar_owner_persona_id, exemplar_member_persona_id, origin,
    )
    new_resource, new_marker, new_member, new_handle = _known_resource(
        fresh, fresh_candidate, selection.fresh_creation_source_ref,
        selection, fresh_owner_persona_id, fresh_member_persona_id, origin,
    )
    if (
        _MARKER.fullmatch(ex_marker) is None
        or _MARKER.fullmatch(new_marker) is None
        or not all(_URL_SEGMENT.fullmatch(value) for value in (
            ex_resource, ex_member, ex_handle, new_resource, new_member, new_handle,
        ))
        or any(old in new for old, new in (
            (ex_resource, new_resource), (ex_marker, new_marker), (ex_handle, new_handle),
        ))
    ):
        _deny("fresh_object_not_distinct")
    same_member = ex_member == new_member
    if same_member and not (
        exemplar_member_persona_id == fresh_member_persona_id
        and exemplar_member_session_id == fresh_capture.peer_session_id
    ):
        _deny("fresh_member_binding_changed")
    if not same_member and ex_member in new_member:
        _deny("fresh_member_binding_changed")
    substitutions = {
        ex_resource: new_resource,
        ex_member: new_member,
        ex_handle: new_handle,
        ex_marker: new_marker,
    }
    if len(substitutions) != 4:
        _deny("exemplar_substitution_ambiguous")
    baseline, direct_before, revoke, stale, direct_after, cleanup, post_cleanup = phase_records[:7]
    owner_absence = phase_records[7] if exemplar_kind == "vulnerable_exemplar" else None
    discovery_baseline = _record(discovery, exemplar_candidate.consumer_source_ref)
    fresh_baseline = _record(fresh, fresh_candidate.consumer_source_ref)
    if (
        _request(baseline, origin, substitutions)["method"] != fresh_baseline["method"]
        or _request(baseline, origin, substitutions)["url"] != fresh_baseline["url"]
        or _request(baseline, origin, substitutions)["body"] != _request_body(fresh_baseline)
        or any(
            normalize_exchange(_record(discovery, old_ref)).action_id
            != normalize_exchange(_record(fresh, new_ref)).action_id
            for old_ref, new_ref in (
                (selection.exemplar_creation_source_ref, selection.fresh_creation_source_ref),
                (exemplar_candidate.producer_source_ref, fresh_candidate.producer_source_ref),
            )
        )
    ):
        _deny("fresh_route_shape_changed")
    if (
        not _same_request(baseline, discovery_baseline)
        or not _same_request(baseline, stale)
        or not _same_request(baseline, post_cleanup)
        or not _same_request(direct_before, direct_after)
        or not 200 <= baseline["response_status"] < 300
        or not 200 <= direct_before["response_status"] < 300
        or _json_response_value(baseline, selection.effect_pointer) != ex_marker
        or _json_response_value(direct_before, selection.effect_pointer) != ex_marker
        or _selected_value(direct_before, selection.direct_resource_locator) != ex_resource
        or _selected_value(revoke, selection.revoke_resource_locator) != ex_resource
        or _selected_value(revoke, selection.revoke_member_locator) != ex_member
        or _selected_value(cleanup, selection.cleanup_resource_locator) != ex_resource
        or not 200 <= revoke["response_status"] < 300
        or _json_response_value(revoke, selection.revoke_pointer) != ex_member
        or not 200 <= cleanup["response_status"] < 300
        or _json_response_value(cleanup, selection.cleanup_pointer) is not True
    ):
        _deny("exemplar_lifecycle_unconfirmed")
    # Navigation records can interleave, but a second unselected API request to
    # the selected object or handle would make the observed transition ambiguous.
    for index in range(indices[0], len(exemplar_records)):
        if index in indices:
            continue
        item = exemplar_records[index]
        _complete_record(item, origin)
        if "/api/" in urlsplit(item["url"]).path and any(
            secret in json.dumps(item, sort_keys=True, default=str)
            for secret in (ex_resource, ex_member, ex_handle)
        ):
            _deny("exemplar_conflicting_operation")
    denials = {
        "direct_denial": _response_assertion(direct_after, selection.denial_pointer),
        "post_cleanup_denial": _response_assertion(post_cleanup, selection.denial_pointer),
    }
    if exemplar_kind == "secure_exemplar":
        denials["stale_denial"] = _response_assertion(stale, selection.denial_pointer)
    else:
        if owner_absence is None:
            _deny("exemplar_owner_absence_unconfirmed")
        if (
            not 200 <= stale["response_status"] < 300
            or _json_response_value(stale, selection.effect_pointer) != ex_marker
            or _selected_value(stale, selection.baseline_resource_locator) != ex_resource
            or _selected_value(stale, selection.baseline_handle_locator) != ex_handle
            or any(ex_marker in str(record.get("response_body") or "") for record in (
                direct_after, post_cleanup, owner_absence,
            ))
        ):
            _deny("exemplar_vulnerable_effect_unconfirmed")
        if (
            not _same_request(owner_absence, direct_before)
            or owner_absence["method"] != "GET"
            or owner_absence["response_status"] != 404
            or type(owner_absence.get("response_body")) is not str
            or _selected_value(owner_absence, selection.direct_resource_locator) != ex_resource
        ):
            _deny("exemplar_owner_absence_unconfirmed")
    for item in phase_records:
        _request(item, origin, substitutions)
    profile = {
        "creation_source_ref": selection.fresh_creation_source_ref,
        "creation_marker_locator": selection.creation_marker_locator.to_dict(),
        "creation_resource_locator": selection.creation_resource_locator.to_dict(),
        "producer_resource_locator": selection.producer_resource_locator.to_dict(),
        "producer_member_locator": selection.producer_member_locator.to_dict(),
        "producer_recipient_locator": selection.producer_recipient_locator.to_dict(),
        "baseline_resource_locator": selection.baseline_resource_locator.to_dict(),
        "revoke_resource_locator": selection.revoke_resource_locator.to_dict(),
        "revoke_member_locator": selection.revoke_member_locator.to_dict(),
        "direct_resource_locator": selection.direct_resource_locator.to_dict(),
        "cleanup_resource_locator": selection.cleanup_resource_locator.to_dict(),
        "member_handle": new_member,
        "marker": new_marker,
        "effect_pointer": selection.effect_pointer,
        "revoke_pointer": selection.revoke_pointer,
        "cleanup_pointer": selection.cleanup_pointer,
        "member_headers": _member_headers(fresh_baseline),
        "revoke": _request(revoke, origin, substitutions),
        "direct_control": _request(direct_before, origin, substitutions),
        "cleanup": _request(cleanup, origin, substitutions),
        "independent_assertions": denials,
    }
    if exemplar_kind == "vulnerable_exemplar":
        profile["schema_version"] = 2
        profile["exemplar_kind"] = exemplar_kind
    route_substitutions = {
        ex_resource: "{OWNED_RESOURCE_ID}",
        ex_member: "{MEMBER_ID}",
        ex_handle: "{DERIVED_HANDLE}",
    }
    template = {
        "schema_version": 1,
        "baseline": {"method": baseline["method"], "route_template": _substitute_url(baseline["url"], origin, route_substitutions, template=True)},
        "direct_control": {"method": direct_before["method"], "route_template": _substitute_url(direct_before["url"], origin, route_substitutions, template=True)},
        "revoke": {"method": revoke["method"], "route_template": _substitute_url(revoke["url"], origin, route_substitutions, template=True)},
        "stale_read": {"method": stale["method"], "route_template": _substitute_url(stale["url"], origin, route_substitutions, template=True)},
        "cleanup": {"method": cleanup["method"], "route_template": _substitute_url(cleanup["url"], origin, route_substitutions, template=True)},
    }
    try:
        DerivedArtifactReproductionTemplate.from_mapping(template)
    except ValueError as exc:
        raise ExemplarProfileDenied("exemplar_reproduction_template_invalid") from exc
    profile["reproduction_template"] = template
    serialized = json.dumps(profile, sort_keys=True, allow_nan=False)
    if any(value in serialized for value in (ex_resource, ex_marker, ex_handle)):
        _deny("exemplar_private_value_leaked")
    if ex_member in serialized and not same_member:
        _deny("exemplar_private_value_leaked")
    return NonexecutingDerivedProfileProposal(
        proposal_ref=stable_hash("derived_exemplar_profile_proposal", {
            "exemplar_capture_digest": exemplar_capture_digest,
            "fresh_capture_ref": fresh_capture.capture_ref,
            "fresh_candidate_id": fresh_candidate_id,
            "profile": profile,
        }),
        exemplar_capture_digest=exemplar_capture_digest,
        fresh_capture_ref=fresh_capture.capture_ref,
        _profile_json=json.dumps(profile, sort_keys=True, separators=(",", ":"), allow_nan=False),
        limitation=(
            "observed_vulnerable_exemplar_no_secure_denial_oracle"
            if exemplar_kind == "vulnerable_exemplar"
            else "secure_revocation_exemplar_only"
        ),
        schema_version=2 if exemplar_kind == "vulnerable_exemplar" else 1,
    )


__all__ = [
    "ExemplarProfileDenied",
    "ExemplarProfileSelection",
    "NativePhaseAttestation",
    "NonexecutingDerivedProfileProposal",
    "compile_derived_artifact_exemplar_profile",
]
