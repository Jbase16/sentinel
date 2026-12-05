"""Compile a private one-use profile from an observed secure native exemplar.

The exemplar supplies control and denial observations; the fresh capture
supplies the values to use. This module performs no I/O or authorization.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence
from urllib.parse import parse_qsl, urlsplit

from .derived_artifact_exemplar_profile import (
    NativePhaseAttestation,
    _capture_ledger,
    _complete_record,
    _member_headers,
    _request,
    _substitute_url,
    _response_assertion,
)
from .derived_artifact_experiment import _locator_value
from .derived_artifact_one_use import OneUseArtifactDenied, _captured_json
from .lineage import LocatorKind, RehydrationDenied, ValueLineageLedger, ValueLocator
from .native_capture_store import LoadedNativeOrderedCapture
from .normalize import stable_hash


_PHASE_ROLES = (
    "owner", "member", "member", "owner", "owner", "owner", "owner",
    "owner", "owner", "member",
)
_DENIAL = frozenset({401, 403, 404})
_LOCATORS = frozenset({
    "creation_marker_locator", "creation_a_resource_locator",
    "creation_b_body_locator", "creation_b_resource_locator",
    "issue_request_resource_locator", "issue_resource_locator",
    "issue_member_locator", "issue_recipient_locator",
    "issue_max_uses_locator", "first_use_request_resource_locator",
    "first_use_resource_locator", "first_use_effect_locator",
    "wrong_artifact_resource_locator", "owner_control_a_resource_locator",
    "owner_control_b_resource_locator",
    "owner_control_response_resource_locator", "cleanup_a_resource_locator",
    "cleanup_b_resource_locator",
})


class OneUseExemplarDenied(ValueError):
    """The native observations cannot supply one exact secure profile."""


@dataclass(frozen=True)
class OneUseExemplarSelection:
    exemplar_candidate_id: str
    exemplar_creation_a_source_ref: str
    exemplar_creation_b_source_ref: str
    exemplar_first_use_source_ref: str
    fresh_creation_a_source_ref: str
    fresh_creation_b_source_ref: str
    phase_source_refs: tuple[str, ...]


@dataclass(frozen=True, repr=False)
class NonexecutingOneUseProfileProposal:
    proposal_ref: str
    exemplar_capture_digest: str
    fresh_capture_ref: str
    _profile_json: str = field(repr=False)
    executable: bool = False
    finding_authority: bool = False
    promotion_authority: bool = False

    def private_profile(self) -> dict[str, Any]:
        return json.loads(self._profile_json)

    def summary(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "kind": "derived_artifact_one_use_exemplar_profile_proposal",
            "proposal_ref": self.proposal_ref,
            "exemplar_capture_digest": self.exemplar_capture_digest,
            "fresh_capture_ref": self.fresh_capture_ref,
            "executable": False,
            "finding_authority": False,
            "promotion_authority": False,
        }

    def __repr__(self) -> str:
        return f"NonexecutingOneUseProfileProposal({self.proposal_ref!r}, profile=REDACTED)"


def _deny(reason: str) -> None:
    raise OneUseExemplarDenied(reason)


def _record(ledger: ValueLineageLedger, source_ref: str) -> dict[str, Any]:
    try:
        return ledger._record(source_ref)
    except Exception as exc:
        raise OneUseExemplarDenied("one_use_exemplar_source_unavailable") from exc


def _value(record: Mapping[str, Any], locator: ValueLocator) -> Any:
    try:
        return _locator_value(record, locator)
    except (TypeError, ValueError, KeyError, IndexError) as exc:
        raise OneUseExemplarDenied("one_use_exemplar_locator_unavailable") from exc


def _text(record: Mapping[str, Any], locator: ValueLocator) -> str:
    value = _value(record, locator)
    if type(value) is not str or not 1 <= len(value) <= 256:
        _deny("one_use_exemplar_value_invalid")
    return value


def _leaves(record: Mapping[str, Any], kind: LocatorKind) -> tuple[tuple[ValueLocator, Any], ...]:
    if kind is LocatorKind.REQUEST_PATH:
        source: Any = {"segments": [
            part for part in urlsplit(str(record.get("url") or "")).path.split("/") if part
        ]}
    else:
        try:
            source = _captured_json(record, request=kind is LocatorKind.REQUEST_JSON)
        except OneUseArtifactDenied as exc:
            raise OneUseExemplarDenied("one_use_exemplar_json_ambiguous") from exc
    found: list[tuple[ValueLocator, Any]] = []

    def walk(value: Any, pointer: str) -> None:
        if isinstance(value, Mapping):
            for key, item in value.items():
                if type(key) is not str:
                    _deny("one_use_exemplar_json_ambiguous")
                walk(item, pointer + "/" + key.replace("~", "~0").replace("/", "~1"))
        elif isinstance(value, list):
            for index, item in enumerate(value):
                walk(item, pointer + f"/{index}")
        elif type(value) in (str, int, bool):
            found.append((ValueLocator(kind, pointer), value))

    walk(source, "")
    return tuple(found)


def _matching(record: Mapping[str, Any], kind: LocatorKind, value: Any) -> ValueLocator:
    matches = [locator for locator, item in _leaves(record, kind)
               if type(item) is type(value) and item == value]
    if len(matches) != 1:
        _deny("one_use_exemplar_locator_ambiguous")
    return matches[0]


def _shared_text(*sources: tuple[Mapping[str, Any], LocatorKind]) -> str:
    values: set[str] | None = None
    for record, kind in sources:
        present = {item for _, item in _leaves(record, kind)
                   if type(item) is str and 1 <= len(item) <= 256}
        values = present if values is None else values & present
    if values is None or len(values) != 1:
        _deny("one_use_exemplar_value_ambiguous")
    return next(iter(values))


def _common_pointer(
    records: Sequence[Mapping[str, Any]], *, value: Any | None = None,
) -> str:
    pointers: set[str] | None = None
    for record in records:
        present = {
            locator.pointer for locator, item in _leaves(record, LocatorKind.RESPONSE_JSON)
            if (value is None and type(item) in (str, int, bool))
            or (value is not None and type(item) is type(value) and item == value)
        }
        pointers = present if pointers is None else pointers & present
    if pointers is None or len(pointers) != 1:
        _deny("one_use_exemplar_pointer_ambiguous")
    return next(iter(pointers))


def _infer_locators(
    *, a: Mapping[str, Any], b: Mapping[str, Any], issue: Mapping[str, Any],
    first: Mapping[str, Any], candidate, phases: Sequence[Mapping[str, Any]],
    member_email: str,
) -> tuple[dict[str, ValueLocator], str, str]:
    wrong_actor, wrong_artifact, replay, owner_a, owner_b, cleanup_a, cleanup_b, after_a, after_b, post = phases
    del wrong_actor, replay, after_a, after_b, post
    resource_a = _shared_text(
        (a, LocatorKind.RESPONSE_JSON), (issue, LocatorKind.REQUEST_PATH),
        (issue, LocatorKind.RESPONSE_JSON), (first, LocatorKind.REQUEST_PATH),
        (first, LocatorKind.RESPONSE_JSON),
    )
    resource_b = _shared_text(
        (b, LocatorKind.RESPONSE_JSON),
        (wrong_artifact, LocatorKind.REQUEST_PATH),
        (owner_b, LocatorKind.REQUEST_PATH),
        (owner_b, LocatorKind.RESPONSE_JSON),
    )
    marker = _shared_text(
        (a, LocatorKind.REQUEST_JSON),
        (first, LocatorKind.RESPONSE_JSON),
        (owner_a, LocatorKind.RESPONSE_JSON),
    )
    marker_locator = _matching(a, LocatorKind.REQUEST_JSON, marker)
    control_body = _value(b, marker_locator)
    if type(control_body) is not str or not control_body:
        _deny("one_use_exemplar_control_body_unavailable")
    if _value(owner_b, _matching(first, LocatorKind.RESPONSE_JSON, marker)) != control_body:
        _deny("one_use_exemplar_control_body_mismatch")
    handle = _value(issue, candidate.producer_locator)
    issue_strings = {
        item for _, item in _leaves(issue, LocatorKind.RESPONSE_JSON)
        if type(item) is str and 1 <= len(item) <= 256
        and item not in {resource_a, handle, member_email}
    }
    if len(issue_strings) != 1:
        _deny("one_use_exemplar_member_handle_ambiguous")
    member_handle = next(iter(issue_strings))
    owner_response_resource = _matching(owner_a, LocatorKind.RESPONSE_JSON, resource_a)
    if _value(owner_b, owner_response_resource) != resource_b:
        _deny("one_use_exemplar_owner_resource_pointer_changed")
    first_effect = _matching(first, LocatorKind.RESPONSE_JSON, marker)
    if _value(owner_a, first_effect) != marker:
        _deny("one_use_exemplar_owner_effect_pointer_changed")
    denial_pointer = _common_pointer((
        phases[0], phases[1], phases[2], phases[7], phases[8], phases[9],
    ))
    cleanup_ack_pointer = _common_pointer((cleanup_a, cleanup_b), value=True)
    locators = {
        "creation_marker_locator": marker_locator,
        "creation_a_resource_locator": _matching(a, LocatorKind.RESPONSE_JSON, resource_a),
        "creation_b_body_locator": marker_locator,
        "creation_b_resource_locator": _matching(b, LocatorKind.RESPONSE_JSON, resource_b),
        "issue_request_resource_locator": _matching(issue, LocatorKind.REQUEST_PATH, resource_a),
        "issue_resource_locator": _matching(issue, LocatorKind.RESPONSE_JSON, resource_a),
        "issue_member_locator": _matching(issue, LocatorKind.RESPONSE_JSON, member_handle),
        "issue_recipient_locator": _matching(issue, LocatorKind.REQUEST_JSON, member_email),
        "issue_max_uses_locator": _matching(issue, LocatorKind.RESPONSE_JSON, 1),
        "first_use_request_resource_locator": _matching(first, LocatorKind.REQUEST_PATH, resource_a),
        "first_use_resource_locator": _matching(first, LocatorKind.RESPONSE_JSON, resource_a),
        "first_use_effect_locator": first_effect,
        "wrong_artifact_resource_locator": _matching(wrong_artifact, LocatorKind.REQUEST_PATH, resource_b),
        "owner_control_a_resource_locator": _matching(owner_a, LocatorKind.REQUEST_PATH, resource_a),
        "owner_control_b_resource_locator": _matching(owner_b, LocatorKind.REQUEST_PATH, resource_b),
        "owner_control_response_resource_locator": owner_response_resource,
        "cleanup_a_resource_locator": _matching(cleanup_a, LocatorKind.REQUEST_PATH, resource_a),
        "cleanup_b_resource_locator": _matching(cleanup_b, LocatorKind.REQUEST_PATH, resource_b),
    }
    if set(locators) != _LOCATORS or len(set(locators.values())) < 6:
        _deny("one_use_exemplar_locator_ambiguous")
    return locators, denial_pointer, cleanup_ack_pointer


def _known(
    ledger: ValueLineageLedger, candidate, *, a_ref: str, b_ref: str,
    locators: Mapping[str, ValueLocator], owner_id: str, member_id: str,
    member_email: str,
) -> dict[str, Any]:
    by_ref = {item.source_ref: item for item in ledger.observations}
    refs = (a_ref, b_ref, candidate.producer_source_ref, candidate.consumer_source_ref)
    observed = [by_ref.get(ref) for ref in refs]
    if (
        any(item is None for item in observed)
        or len(set(refs)) != 4
        or [item.record_index for item in observed]
        != sorted(item.record_index for item in observed)
        or any(item.world_ref != stable_hash("world", owner_id) for item in observed[:3])
        or observed[3].world_ref != stable_hash("world", member_id)
        or candidate.producer_locator.kind is not LocatorKind.RESPONSE_JSON
    ):
        _deny("one_use_exemplar_capture_order_or_actor_invalid")
    a, b, issue, first = (_record(ledger, ref) for ref in refs)
    if (
        a.get("method") != "POST" or b.get("method") != "POST"
        or issue.get("method") != "POST" or first.get("method") != "GET"
        or a.get("url") != b.get("url")
        or a.get("response_status") != 201
        or b.get("response_status") != 201
        or issue.get("response_status") != 201
        or first.get("response_status") != 200
    ):
        _deny("one_use_exemplar_discovery_invalid")
    owner_creations = [
        item for item in ledger.observations
        if observed[0].record_index <= item.record_index < observed[2].record_index
        and item.world_ref == stable_hash("world", owner_id)
        and (record := _record(ledger, item.source_ref)).get("method") == "POST"
        and record.get("url") == a.get("url")
        and record.get("response_status") == 201
    ]
    if [item.source_ref for item in owner_creations] != [a_ref, b_ref]:
        _deny("one_use_exemplar_creation_ambiguous")
    resource_a = _text(a, locators["creation_a_resource_locator"])
    resource_b = _text(b, locators["creation_b_resource_locator"])
    marker = _text(a, locators["creation_marker_locator"])
    control_body = _text(b, locators["creation_b_body_locator"])
    handle = _text(issue, candidate.producer_locator)
    member_handle = _text(issue, locators["issue_member_locator"])
    recipient = _text(issue, locators["issue_recipient_locator"])
    try:
        for created in (a, b, issue):
            _captured_json(created, request=True)
            _captured_json(created)
        _captured_json(first)
    except OneUseArtifactDenied as exc:
        raise OneUseExemplarDenied("one_use_exemplar_json_ambiguous") from exc
    if (
        resource_a == resource_b or len(handle) < 16 or len(marker) < 8
        or len({resource_a, resource_b, marker, handle, member_handle}) != 5
        or recipient.strip().casefold() != member_email.strip().casefold()
        or type(_value(issue, locators["issue_max_uses_locator"])) is not int
        or _value(issue, locators["issue_max_uses_locator"]) != 1
        or _value(issue, locators["issue_request_resource_locator"]) != resource_a
        or _value(issue, locators["issue_resource_locator"]) != resource_a
        or _value(first, candidate.consumer_locator) != handle
        or _value(first, locators["first_use_request_resource_locator"]) != resource_a
        or _value(first, locators["first_use_resource_locator"]) != resource_a
        or _value(first, locators["first_use_effect_locator"]) != marker
    ):
        _deny("one_use_exemplar_discovery_bindings_invalid")
    try:
        ledger.artifact_required_sources(candidate)
    except RehydrationDenied as exc:
        raise OneUseExemplarDenied("one_use_exemplar_dependency_ambiguous") from exc
    return {
        "a": resource_a, "b": resource_b, "marker": marker,
        "control_body": control_body, "handle": handle,
        "member": member_handle, "recipient": recipient,
        "first": first, "creation_a": a, "creation_b": b,
        "issue": issue,
    }


def _assertion(record: Mapping[str, Any], pointer: str) -> dict[str, Any]:
    try:
        return _response_assertion(record, pointer)
    except (TypeError, ValueError) as exc:
        raise OneUseExemplarDenied("one_use_exemplar_denial_unobserved") from exc


def _creation_b_matches(
    old: Mapping[str, Any], new: Mapping[str, Any], *,
    origin: str, substitutions: Mapping[str, str], fresh_identity: Mapping[str, str],
) -> bool:
    """Compare B's observed request, including labels embedding an A resource."""

    if old.get("method") != new.get("method"):
        return False
    if _substitute_url(old["url"], origin, substitutions) != _substitute_url(
        new["url"], origin, fresh_identity,
    ):
        return False
    old_body = _captured_json(old, request=True)
    new_body = _captured_json(new, request=True)
    if old_body.keys() != new_body.keys():
        return False
    for key in old_body:
        before, after = old_body[key], new_body[key]
        if before == after:
            continue
        if type(before) is not str or type(after) is not str:
            return False
        if before in substitutions:
            if substitutions[before] != after:
                return False
            continue
        matches = [value for value in substitutions if value in before]
        if len(matches) != 1 or before.count(matches[0]) != 1:
            return False
        if before.replace(matches[0], substitutions[matches[0]]) != after:
            return False
    return True


def _stale_profile_value(
    profile: Mapping[str, Any], values: set[str], embedded: set[str],
) -> bool:
    """Reject exact private values and embedded high-signal exemplar values."""

    def stale(value: Any) -> bool:
        if isinstance(value, Mapping):
            return any(stale(item) for item in value.values())
        if isinstance(value, list):
            return any(stale(item) for item in value)
        if type(value) is not str:
            return False
        if value in values:
            return True
        if any(secret in value for secret in embedded):
            return True
        if value.startswith(("http://", "https://")):
            parts = urlsplit(value)
            return any(part in values for part in parts.path.split("/")) or any(
                item in values for pair in parse_qsl(parts.query, keep_blank_values=True)
                for item in pair
            )
        return False

    return stale(profile)


def compile_one_use_exemplar_profile(
    *,
    exemplar_records: Sequence[Mapping[str, Any]],
    exemplar_capture_digest: str,
    exemplar_owner_persona_id: str,
    exemplar_member_persona_id: str,
    exemplar_owner_session_id: str,
    exemplar_member_session_id: str,
    exemplar_member_email: str,
    phase_attestations: tuple[NativePhaseAttestation, ...],
    fresh_capture: LoadedNativeOrderedCapture,
    fresh_candidate_id: str,
    fresh_owner_persona_id: str,
    fresh_member_persona_id: str,
    fresh_member_email: str,
    selection: OneUseExemplarSelection,
) -> NonexecutingOneUseProfileProposal:
    """Derive a fresh exact profile only from a secure, ordered exemplar."""

    if (
        not isinstance(selection, OneUseExemplarSelection)
        or not isinstance(fresh_capture, LoadedNativeOrderedCapture)
        or len(selection.phase_source_refs) != 10
        or len(set(selection.phase_source_refs)) != 10
        or len(phase_attestations) != 10
        or not all(type(item) is str and item for item in (
            exemplar_owner_persona_id, exemplar_member_persona_id,
            exemplar_owner_session_id, exemplar_member_session_id,
            exemplar_member_email, fresh_owner_persona_id,
            fresh_member_persona_id, fresh_member_email,
        ))
        or exemplar_owner_persona_id == exemplar_member_persona_id
        or fresh_owner_persona_id == fresh_member_persona_id
        or fresh_capture.source_persona_id != fresh_owner_persona_id
        or fresh_capture.peer_persona_id != fresh_member_persona_id
        or not fresh_capture.source_session_id or not fresh_capture.peer_session_id
    ):
        _deny("one_use_exemplar_input_invalid")
    origin = fresh_capture.target_origin
    exemplar = _capture_ledger(exemplar_records, exemplar_capture_digest)
    observations = {item.source_ref: item for item in exemplar.observations}
    first_observation = observations.get(selection.exemplar_first_use_source_ref)
    phases = [observations.get(ref) for ref in selection.phase_source_refs]
    if (
        first_observation is None or any(item is None for item in phases)
        or any(item.record_index <= first_observation.record_index for item in phases)
        or [item.record_index for item in phases]
        != sorted(item.record_index for item in phases)
    ):
        _deny("one_use_exemplar_phase_order_invalid")
    for item in exemplar_records:
        _complete_record(item, origin)
    phase_records = []
    for index, (observation, attestation) in enumerate(zip(phases, phase_attestations)):
        role = _PHASE_ROLES[index]
        persona_id = exemplar_owner_persona_id if role == "owner" else exemplar_member_persona_id
        session_id = exemplar_owner_session_id if role == "owner" else exemplar_member_session_id
        if (
            not isinstance(attestation, NativePhaseAttestation)
            or attestation.source_ref != observation.source_ref
            or attestation.record_index != observation.record_index
            or attestation.actor_persona_id != persona_id
            or attestation.native_session_id != session_id
            or observation.world_ref != stable_hash("world", persona_id)
        ):
            _deny("one_use_exemplar_phase_actor_invalid")
        phase_records.append(_record(exemplar, observation.source_ref))
    try:
        discovery = ValueLineageLedger(
            exemplar_records[:first_observation.record_index + 1]
        )
        exemplar_candidate = next(
            item for item in discovery.artifact_candidates
            if item.candidate_id == selection.exemplar_candidate_id
            and item.consumer_source_ref == selection.exemplar_first_use_source_ref
        )
        fresh = fresh_capture.ledger()
        fresh_candidate = next(
            item for item in fresh.artifact_candidates
            if item.candidate_id == fresh_candidate_id
        )
    except (ValueError, TypeError, StopIteration, RehydrationDenied) as exc:
        raise OneUseExemplarDenied("one_use_exemplar_candidate_unavailable") from exc
    if fresh_candidate_id not in fresh_capture.candidate_ids:
        _deny("one_use_exemplar_fresh_candidate_unavailable")
    for item in fresh.observations:
        _complete_record(_record(fresh, item.source_ref), origin)
    exemplar_a = _record(discovery, selection.exemplar_creation_a_source_ref)
    exemplar_b = _record(discovery, selection.exemplar_creation_b_source_ref)
    exemplar_issue = _record(discovery, exemplar_candidate.producer_source_ref)
    exemplar_first = _record(discovery, exemplar_candidate.consumer_source_ref)
    locators, denial_pointer, cleanup_ack_pointer = _infer_locators(
        a=exemplar_a, b=exemplar_b, issue=exemplar_issue,
        first=exemplar_first, candidate=exemplar_candidate,
        phases=phase_records, member_email=exemplar_member_email,
    )
    old = _known(
        discovery, exemplar_candidate,
        a_ref=selection.exemplar_creation_a_source_ref,
        b_ref=selection.exemplar_creation_b_source_ref,
        locators=locators, owner_id=exemplar_owner_persona_id,
        member_id=exemplar_member_persona_id,
        member_email=exemplar_member_email,
    )
    new = _known(
        fresh, fresh_candidate,
        a_ref=selection.fresh_creation_a_source_ref,
        b_ref=selection.fresh_creation_b_source_ref,
        locators=locators, owner_id=fresh_owner_persona_id,
        member_id=fresh_member_persona_id,
        member_email=fresh_member_email,
    )
    if any(old[key] == new[key] for key in ("a", "b", "marker", "handle")):
        _deny("one_use_exemplar_fresh_values_not_distinct")
    if old["member"] == new["member"] and (
        exemplar_member_persona_id != fresh_member_persona_id
        or exemplar_member_session_id != fresh_capture.peer_session_id
    ):
        _deny("one_use_exemplar_member_binding_changed")
    substitutions = {
        old[key]: new[key]
        for key in ("a", "b", "marker", "handle", "member", "recipient")
    }
    if len(substitutions) < 5:
        _deny("one_use_exemplar_substitution_ambiguous")
    fresh_identity = {
        new[key]: new[key]
        for key in ("a", "b", "marker", "handle", "member", "recipient")
    }
    old_identity = {
        old[key]: old[key]
        for key in ("a", "b", "marker", "handle", "member", "recipient")
    }
    if (
        _request(old["first"], origin, substitutions)
        != _request(new["first"], origin, fresh_identity)
        or _request(old["creation_a"], origin, substitutions)
        != _request(new["creation_a"], origin, fresh_identity)
        or _request(old["issue"], origin, substitutions)
        != _request(new["issue"], origin, fresh_identity)
        or not _creation_b_matches(
            old["creation_b"], new["creation_b"],
            origin=origin, substitutions=substitutions,
            fresh_identity=fresh_identity,
        )
    ):
        _deny("one_use_exemplar_fresh_route_changed")
    wrong_actor, wrong_artifact, replay, owner_a, owner_b, cleanup_a, cleanup_b, after_a, after_b, post = phase_records
    if (
        any(record.get("method") != "GET" for record in (
            wrong_actor, wrong_artifact, replay, owner_a, owner_b, after_a, after_b, post,
        ))
        or cleanup_a.get("method") != cleanup_b.get("method")
        or cleanup_a.get("method") not in {"PATCH", "DELETE"}
        or any(record.get("response_status") not in _DENIAL for record in (
            wrong_actor, wrong_artifact, replay, after_a, after_b, post,
        ))
        or owner_a.get("response_status") != 200
        or owner_b.get("response_status") != 200
        or cleanup_a.get("response_status") != 200
        or cleanup_b.get("response_status") != 200
        or wrong_actor.get("url") != old["first"].get("url")
        or replay.get("url") != old["first"].get("url")
        or post.get("url") != old["first"].get("url")
        or after_a.get("url") != owner_a.get("url")
        or after_b.get("url") != owner_b.get("url")
        or _value(wrong_artifact, locators["wrong_artifact_resource_locator"]) != old["b"]
        or _value(owner_a, locators["owner_control_a_resource_locator"]) != old["a"]
        or _value(owner_b, locators["owner_control_b_resource_locator"]) != old["b"]
        or _value(owner_a, locators["owner_control_response_resource_locator"]) != old["a"]
        or _value(owner_b, locators["owner_control_response_resource_locator"]) != old["b"]
        or _value(owner_a, locators["first_use_effect_locator"]) != old["marker"]
        or _value(owner_b, locators["first_use_effect_locator"]) != old["control_body"]
        or _value(cleanup_a, locators["cleanup_a_resource_locator"]) != old["a"]
        or _value(cleanup_b, locators["cleanup_b_resource_locator"]) != old["b"]
        or _value(cleanup_a, ValueLocator(LocatorKind.RESPONSE_JSON, cleanup_ack_pointer)) is not True
        or _value(cleanup_b, ValueLocator(LocatorKind.RESPONSE_JSON, cleanup_ack_pointer)) is not True
    ):
        _deny("one_use_exemplar_control_invalid")
    for record in (wrong_actor, wrong_artifact, replay, after_a, after_b, post):
        try:
            _captured_json(record)
        except OneUseArtifactDenied as exc:
            raise OneUseExemplarDenied("one_use_exemplar_json_ambiguous") from exc
        _assertion(record, denial_pointer)
    try:
        for record in (owner_a, owner_b, cleanup_a, cleanup_b):
            _captured_json(record)
        for record in (cleanup_a, cleanup_b):
            _captured_json(record, request=True)
    except OneUseArtifactDenied as exc:
        raise OneUseExemplarDenied("one_use_exemplar_json_ambiguous") from exc
    if _request(wrong_artifact, origin, old_identity | {old["b"]: old["a"]}) != _request(replay, origin, old_identity):
        _deny("one_use_exemplar_wrong_artifact_shape_invalid")
    if _request(owner_a, origin, old_identity | {old["a"]: old["b"]}) != _request(owner_b, origin, old_identity):
        _deny("one_use_exemplar_owner_control_shape_invalid")
    if _request(cleanup_a, origin, old_identity | {old["a"]: old["b"]}) != _request(cleanup_b, origin, old_identity):
        _deny("one_use_exemplar_cleanup_shape_invalid")
    for record in phase_records:
        _request(record, origin, substitutions)
    profile = {
        "creation_a_source_ref": selection.fresh_creation_a_source_ref,
        "creation_b_source_ref": selection.fresh_creation_b_source_ref,
        **{key: value.to_dict() for key, value in locators.items()},
        "member_handle": new["member"],
        "marker": new["marker"],
        "control_body": new["control_body"],
        "member_headers": _member_headers(new["first"]),
        "wrong_artifact": _request(wrong_artifact, origin, substitutions),
        "owner_control_a": _request(owner_a, origin, substitutions),
        "owner_control_b": _request(owner_b, origin, substitutions),
        "cleanup_a": _request(cleanup_a, origin, substitutions),
        "cleanup_b": _request(cleanup_b, origin, substitutions),
        "assertions": {
            "wrong_actor_denial": _assertion(wrong_actor, denial_pointer),
            "wrong_artifact_denial": _assertion(wrong_artifact, denial_pointer),
            "replay_denial": _assertion(replay, denial_pointer),
            "cleanup_ack": {
                "status": cleanup_a["response_status"],
                "pointer": cleanup_ack_pointer,
                "expected_value": True,
            },
            "post_cleanup_denial": _assertion(post, denial_pointer),
            "creation_status": 201, "issue_status": 201,
            "cleanup_method": cleanup_a["method"],
        },
    }
    serialized = json.dumps(profile, sort_keys=True, separators=(",", ":"), allow_nan=False)
    old_private = {old["a"], old["b"], old["marker"], old["handle"]}
    embedded_private = {old["marker"], old["handle"]} | {
        value for value in (old["a"], old["b"]) if len(value) >= 16
    }
    if _stale_profile_value(profile, old_private, embedded_private):
        _deny("one_use_exemplar_old_value_leaked")
    return NonexecutingOneUseProfileProposal(
        proposal_ref=stable_hash("derived_one_use_exemplar_profile_proposal", {
            "exemplar_capture_digest": exemplar_capture_digest,
            "fresh_capture_ref": fresh_capture.capture_ref,
            "fresh_candidate_id": fresh_candidate_id,
            "profile": profile,
        }),
        exemplar_capture_digest=exemplar_capture_digest,
        fresh_capture_ref=fresh_capture.capture_ref,
        _profile_json=serialized,
    )


__all__ = [
    "OneUseExemplarDenied", "OneUseExemplarSelection",
    "NonexecutingOneUseProfileProposal", "compile_one_use_exemplar_profile",
]
