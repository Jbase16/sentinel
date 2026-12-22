"""Private, value-free locator suggestions for an observed S24 exemplar.

Suggestions are hints for an operator's separate selection. They never contain
captured values, grant execution authority, or replace the exemplar compiler.
The caller must first bind the records and references to current scope, signed
envelopes, and native sessions.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from .derived_artifact_exemplar_profile import _DYNAMIC, _MARKER
from .lineage import ArtifactLineageCandidate, LocatorKind, ValueLineageLedger, ValueLocator, _body_value
from .native_capture_store import LoadedNativeOrderedCapture


_SAFE_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}\Z")
_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+\Z")
_DENIAL_STATUSES = frozenset({401, 403, 404})
_MAX_RECORDS = 128
_MAX_BODY_BYTES = 16_384
_MAX_LEAVES = 512
_MAX_CANDIDATES = 8
_FIELD_NAMES = (
    "creation_marker_locator", "creation_resource_locator",
    "producer_resource_locator", "baseline_resource_locator",
    "producer_member_locator", "producer_recipient_locator",
    "revoke_resource_locator", "revoke_member_locator",
    "direct_resource_locator", "cleanup_resource_locator",
    "effect_pointer", "revoke_pointer", "cleanup_pointer", "denial_pointer",
)


class DerivedLocatorSuggestionDenied(ValueError):
    """The selected private evidence cannot support bounded suggestions."""


@dataclass(frozen=True)
class _Located:
    locator: ValueLocator
    value: Any


def _deny(reason: str) -> None:
    raise DerivedLocatorSuggestionDenied(reason)


def _protected_values(records: Sequence[Mapping[str, Any]]) -> frozenset[str]:
    """Prevent captured scalar values from reappearing as structural keys."""

    values: set[str] = set()

    def protect(value: str) -> None:
        if value:
            values.add(value.casefold())

    def collect(value: Any, depth: int = 0) -> None:
        if depth > 16:
            _deny("locator_suggestion_body_depth_exceeded")
        if isinstance(value, Mapping):
            for child in value.values():
                collect(child, depth + 1)
        elif isinstance(value, list):
            for child in value:
                collect(child, depth + 1)
        elif type(value) is str and value:
            protect(value)

    for record in records:
        url = str(record.get("url") or "")
        parsed = urlsplit(url)
        for part in parsed.path.split("/"):
            protect(unquote(part))
        for _, value in parse_qsl(parsed.query, keep_blank_values=True):
            protect(value)
        for field in ("request_body", "response_body"):
            raw = record.get(field)
            if isinstance(raw, str) and len(raw.encode("utf-8")) > _MAX_BODY_BYTES:
                _deny("locator_suggestion_body_limit_exceeded")
            parsed_body = _body_value(record, field)
            if isinstance(raw, str) and raw.lstrip().startswith(("{", "[")) and parsed_body is None:
                _deny("locator_suggestion_ambiguous_json")
            if (
                isinstance(raw, str) and raw.strip() and parsed_body is None
                and not (field == "request_body" and _form_pairs(record))
            ):
                _deny("locator_suggestion_unparsed_body")
            collect(parsed_body)
            if field == "request_body" and isinstance(raw, str):
                for _, value in parse_qsl(raw, keep_blank_values=True):
                    protect(value)
    return frozenset(values)


def _safe_key(key: Any, protected: frozenset[str]) -> bool:
    if type(key) is not str or _SAFE_KEY.fullmatch(key) is None or _DYNAMIC.fullmatch(key):
        return False
    folded = key.casefold()
    return not any(
        secret and (secret == folded or len(secret) >= 8 and secret in folded)
        for secret in protected
    )


def _json_values(
    value: Any, kind: LocatorKind, protected: frozenset[str],
) -> list[_Located]:
    output: list[_Located] = []

    def visit(current: Any, parts: tuple[str, ...], depth: int) -> None:
        if depth > 16 or len(output) > _MAX_LEAVES:
            _deny("locator_suggestion_body_limit_exceeded")
        if isinstance(current, Mapping):
            for key, child in current.items():
                if _safe_key(key, protected):
                    visit(child, (*parts, key), depth + 1)
        elif isinstance(current, list):
            if len(current) > _MAX_LEAVES:
                _deny("locator_suggestion_body_limit_exceeded")
            for index, child in enumerate(current):
                visit(child, (*parts, str(index)), depth + 1)
        elif parts and type(current) in (str, int, bool):
            output.append(_Located(ValueLocator(kind, "/" + "/".join(parts)), current))

    visit(value, (), 0)
    return output


def _record_values(record: Mapping[str, Any], protected: frozenset[str]) -> tuple[_Located, ...]:
    output: list[_Located] = []
    for kind, field in (
        (LocatorKind.REQUEST_JSON, "request_body"),
        (LocatorKind.RESPONSE_JSON, "response_body"),
    ):
        parsed = _body_value(record, field)
        if isinstance(parsed, (Mapping, list)):
            output.extend(_json_values(parsed, kind, protected))
    parsed_url = urlsplit(str(record.get("url") or ""))
    segments = [unquote(part) for part in parsed_url.path.split("/") if part]
    output.extend(
        _Located(ValueLocator(LocatorKind.REQUEST_PATH, f"/segments/{index}"), part)
        for index, part in enumerate(segments)
    )
    for kind, pairs in (
        (LocatorKind.REQUEST_QUERY, parse_qsl(parsed_url.query, keep_blank_values=True)),
        (LocatorKind.REQUEST_FORM, _form_pairs(record)),
    ):
        counts: dict[str, int] = {}
        for key, value in pairs[:_MAX_LEAVES]:
            index = counts.get(key, 0)
            counts[key] = index + 1
            if _safe_key(key, protected):
                output.append(_Located(ValueLocator(kind, f"/{key}/{index}"), value))
    if len(output) > _MAX_LEAVES * 3:
        _deny("locator_suggestion_body_limit_exceeded")
    return tuple(output)


def _form_pairs(record: Mapping[str, Any]) -> list[tuple[str, str]]:
    headers = record.get("headers") or record.get("request_headers") or {}
    content_type = ""
    if isinstance(headers, Mapping):
        content_type = str(headers.get("content-type") or headers.get("Content-Type") or "")
    raw = record.get("request_body")
    if "application/x-www-form-urlencoded" not in content_type.lower() or not isinstance(raw, str):
        return []
    return parse_qsl(raw, keep_blank_values=True)


def _matching(
    values: tuple[_Located, ...], target: Any, *, kinds: frozenset[LocatorKind],
) -> tuple[ValueLocator, ...]:
    return tuple(
        item.locator for item in values
        if item.locator.kind in kinds and type(item.value) is type(target) and item.value == target
    )


def _source_record(ledger: ValueLineageLedger, source_ref: str) -> dict[str, Any]:
    try:
        return ledger._record(source_ref)
    except Exception as exc:
        raise DerivedLocatorSuggestionDenied("locator_suggestion_source_unavailable") from exc


def _candidate(
    ledger: ValueLineageLedger, candidate_id: str,
) -> ArtifactLineageCandidate:
    try:
        return next(item for item in ledger.artifact_candidates if item.candidate_id == candidate_id)
    except StopIteration as exc:
        raise DerivedLocatorSuggestionDenied("locator_suggestion_candidate_unavailable") from exc


def suggest_derived_artifact_exemplar_locators(
    *,
    exemplar_records: Sequence[Mapping[str, Any]],
    exemplar_candidate_id: str,
    exemplar_creation_source_ref: str,
    phase_source_refs: tuple[str, ...],
    fresh_capture: LoadedNativeOrderedCapture,
    fresh_candidate_id: str,
    fresh_creation_source_ref: str,
    exemplar_kind: str = "secure_exemplar",
) -> dict[str, Any]:
    """Suggest paths from exact private records without returning their values.

    The result deliberately has no selected profile. Each field remains a
    human-reviewed choice, even when one candidate is shown.
    """

    if type(exemplar_kind) is not str or exemplar_kind not in {
        "secure_exemplar", "vulnerable_exemplar",
    }:
        _deny("locator_suggestion_kind_invalid")
    phase_count = 8 if exemplar_kind == "vulnerable_exemplar" else 7
    if (
        not isinstance(exemplar_records, (tuple, list))
        or not 2 + phase_count <= len(exemplar_records) <= _MAX_RECORDS
        or len(phase_source_refs) != phase_count
        or len(set(phase_source_refs)) != phase_count
        or not isinstance(fresh_capture, LoadedNativeOrderedCapture)
        or not all(type(item) is str and item for item in (
            exemplar_candidate_id, exemplar_creation_source_ref,
            fresh_candidate_id, fresh_creation_source_ref,
        ))
    ):
        _deny("locator_suggestion_input_invalid")
    exemplar = ValueLineageLedger(exemplar_records)
    observations = {item.source_ref: item for item in exemplar.observations}
    phase = [observations.get(ref) for ref in phase_source_refs]
    if any(item is None for item in phase):
        _deny("locator_suggestion_phase_unavailable")
    indices = [item.record_index for item in phase if item is not None]
    if indices != sorted(indices) or indices[0] < 2:
        _deny("locator_suggestion_phase_order_invalid")
    discovery = ValueLineageLedger(exemplar_records[:indices[0] + 1])
    candidate = _candidate(discovery, exemplar_candidate_id)
    fresh = fresh_capture.ledger()
    fresh_candidate = _candidate(fresh, fresh_candidate_id)
    if (
        candidate.consumer_source_ref != phase_source_refs[0]
        or candidate.producer_source_ref not in observations
        or exemplar_creation_source_ref not in observations
        or fresh_creation_source_ref not in {item.source_ref for item in fresh.observations}
        or fresh_candidate.producer_locator != candidate.producer_locator
        or fresh_candidate.consumer_locator != candidate.consumer_locator
    ):
        _deny("locator_suggestion_discovery_invalid")
    source_refs = (
        exemplar_creation_source_ref, candidate.producer_source_ref,
        *phase_source_refs, fresh_creation_source_ref,
        fresh_candidate.producer_source_ref, fresh_candidate.consumer_source_ref,
    )
    fresh_observations = {item.source_ref: item for item in fresh.observations}
    if (
        len(set(source_refs)) != len(source_refs)
        or not observations[exemplar_creation_source_ref].record_index
        < observations[candidate.producer_source_ref].record_index < indices[0]
        or not fresh_observations[fresh_creation_source_ref].record_index
        < fresh_observations[fresh_candidate.producer_source_ref].record_index
        < fresh_observations[fresh_candidate.consumer_source_ref].record_index
    ):
        _deny("locator_suggestion_source_order_invalid")
    exemplar_source_count = 2 + phase_count
    selected_records = {
        ref: _source_record(exemplar, ref)
        for ref in source_refs[:exemplar_source_count]
    }
    selected_records.update({
        ref: _source_record(fresh, ref)
        for ref in source_refs[exemplar_source_count:]
    })
    protected = _protected_values(tuple(selected_records.values()))
    located = {ref: _record_values(record, protected) for ref, record in selected_records.items()}
    creation_ref, producer_ref = source_refs[:2]
    baseline_ref, direct_ref, revoke_ref, stale_ref, denied_ref, cleanup_ref, post_ref = phase_source_refs[:7]
    owner_absence_ref = phase_source_refs[7] if exemplar_kind == "vulnerable_exemplar" else None
    fresh_creation_ref, fresh_producer_ref, fresh_baseline_ref = source_refs[exemplar_source_count:]
    owner_id = selected_records[creation_ref].get("persona_id")
    member_id = selected_records[baseline_ref].get("persona_id")
    if (
        not owner_id or not member_id or owner_id == member_id
        or selected_records[producer_ref].get("persona_id") != owner_id
        or tuple(selected_records[ref].get("persona_id") for ref in phase_source_refs)
        != (
            (member_id, member_id, owner_id, member_id, member_id, owner_id, member_id, owner_id)
            if owner_absence_ref is not None else
            (member_id, member_id, owner_id, member_id, member_id, owner_id, member_id)
        )
        or any(
            type(selected_records[ref].get("response_status")) is not int
            or not 200 <= selected_records[ref]["response_status"] < 300
            for ref in (baseline_ref, direct_ref, revoke_ref, cleanup_ref)
        )
        or any(
            type(selected_records[ref].get("response_status")) is not int
            or selected_records[ref]["response_status"] not in _DENIAL_STATUSES
            for ref in (
                (denied_ref, post_ref) if owner_absence_ref is not None else
                (stale_ref, denied_ref, post_ref)
            )
        )
        or (
            owner_absence_ref is not None
            and (
                type(selected_records[stale_ref].get("response_status")) is not int
                or not 200 <= selected_records[stale_ref]["response_status"] < 300
                or selected_records[owner_absence_ref].get("response_status") != 404
                or selected_records[owner_absence_ref].get("method") != "GET"
                or selected_records[owner_absence_ref].get("url")
                != selected_records[direct_ref].get("url")
            )
        )
    ):
        _deny(
            "locator_suggestion_vulnerable_phase_invalid"
            if owner_absence_ref is not None else
            "locator_suggestion_secure_phase_invalid"
        )
    request = frozenset({
        LocatorKind.REQUEST_JSON, LocatorKind.REQUEST_FORM,
        LocatorKind.REQUEST_PATH, LocatorKind.REQUEST_QUERY,
    })
    request_body = frozenset({LocatorKind.REQUEST_JSON, LocatorKind.REQUEST_FORM})
    response = frozenset({LocatorKind.RESPONSE_JSON})
    fields: dict[str, set[tuple[str, str, tuple[str, ...]]]] = {
        name: set() for name in _FIELD_NAMES
    }

    def add(name: str, locator: ValueLocator, *evidence: str) -> None:
        fields[name].add((locator.kind.value, locator.pointer, tuple(dict.fromkeys(evidence))))

    def add_pointer(name: str, locator: ValueLocator, *evidence: str) -> None:
        fields[name].add(("", locator.pointer, tuple(dict.fromkeys(evidence))))

    for item in located[creation_ref]:
        if item.locator.kind not in request_body or type(item.value) is not str or not _MARKER.fullmatch(item.value):
            continue
        fresh_marker = next((
            fresh_item.value for fresh_item in located[fresh_creation_ref]
            if fresh_item.locator == item.locator and type(fresh_item.value) is str
            and fresh_item.value != item.value and _MARKER.fullmatch(fresh_item.value)
        ), None)
        if fresh_marker is None:
            continue
        baseline_effect = _matching(located[baseline_ref], item.value, kinds=response)
        direct_effect = _matching(located[direct_ref], item.value, kinds=response)
        fresh_effect = _matching(located[fresh_baseline_ref], fresh_marker, kinds=response)
        stale_effect = (
            _matching(located[stale_ref], item.value, kinds=response)
            if owner_absence_ref is not None else ()
        )
        if baseline_effect and direct_effect and fresh_effect and (
            owner_absence_ref is None or stale_effect
        ):
            add("creation_marker_locator", item.locator, creation_ref, baseline_ref, direct_ref, fresh_creation_ref, fresh_baseline_ref)
            common_effects = set(baseline_effect) & set(direct_effect) & set(fresh_effect)
            if owner_absence_ref is not None:
                common_effects &= set(stale_effect)
            for locator in common_effects:
                add_pointer(
                    "effect_pointer", locator, baseline_ref, direct_ref,
                    *((stale_ref,) if owner_absence_ref is not None else ()),
                    fresh_baseline_ref,
                )

    for item in located[creation_ref]:
        if item.locator.kind is not LocatorKind.RESPONSE_JSON or type(item.value) is not str:
            continue
        fresh_resource = next((
            fresh_item.value for fresh_item in located[fresh_creation_ref]
            if fresh_item.locator == item.locator and type(fresh_item.value) is str
            and fresh_item.value != item.value
        ), None)
        if fresh_resource is None:
            continue
        producer_matches = _matching(located[producer_ref], item.value, kinds=request)
        baseline_matches = _matching(located[baseline_ref], item.value, kinds=response)
        fresh_producer = _matching(located[fresh_producer_ref], fresh_resource, kinds=request)
        fresh_baseline = _matching(located[fresh_baseline_ref], fresh_resource, kinds=response)
        if not (producer_matches and baseline_matches and fresh_producer and fresh_baseline):
            continue
        add("creation_resource_locator", item.locator, creation_ref, producer_ref, baseline_ref, fresh_creation_ref)
        for locator in set(producer_matches) & set(fresh_producer):
            add("producer_resource_locator", locator, producer_ref, fresh_producer_ref)
        for locator in set(baseline_matches) & set(fresh_baseline):
            add("baseline_resource_locator", locator, baseline_ref, fresh_baseline_ref)
        for name, ref in (
            ("revoke_resource_locator", revoke_ref),
            ("direct_resource_locator", direct_ref),
            ("cleanup_resource_locator", cleanup_ref),
        ):
            for locator in _matching(located[ref], item.value, kinds=request):
                add(name, locator, creation_ref, ref)

    creation_response_values = {
        item.value for item in located[creation_ref]
        if item.locator.kind is LocatorKind.RESPONSE_JSON and type(item.value) is str
    }
    for item in located[producer_ref]:
        if item.locator.kind is not LocatorKind.RESPONSE_JSON or type(item.value) is not str:
            continue
        if item.value in creation_response_values:
            continue
        revocation_request = _matching(located[revoke_ref], item.value, kinds=request)
        revocation_ack = _matching(located[revoke_ref], item.value, kinds=response)
        fresh_member = any(
            fresh_item.locator == item.locator and type(fresh_item.value) is str
            for fresh_item in located[fresh_producer_ref]
        )
        if revocation_request and fresh_member:
            add("producer_member_locator", item.locator, producer_ref, revoke_ref, fresh_producer_ref)
            for locator in revocation_request:
                add("revoke_member_locator", locator, producer_ref, revoke_ref)
            for locator in revocation_ack:
                add_pointer("revoke_pointer", locator, producer_ref, revoke_ref)

    for item in located[producer_ref]:
        if item.locator.kind not in request_body or type(item.value) is not str or _EMAIL.fullmatch(item.value) is None:
            continue
        if any(
            fresh_item.locator == item.locator and type(fresh_item.value) is str
            and _EMAIL.fullmatch(fresh_item.value) is not None
            for fresh_item in located[fresh_producer_ref]
        ):
            add("producer_recipient_locator", item.locator, producer_ref, fresh_producer_ref)

    for item in located[cleanup_ref]:
        if item.locator.kind is LocatorKind.RESPONSE_JSON and item.value is True:
            add_pointer("cleanup_pointer", item.locator, cleanup_ref)

    denial_refs = (
        (denied_ref, post_ref) if owner_absence_ref is not None else
        (stale_ref, denied_ref, post_ref)
    )
    if all(selected_records[ref].get("response_status") in _DENIAL_STATUSES for ref in denial_refs):
        for item in located[denial_refs[0]]:
            if item.locator.kind is not LocatorKind.RESPONSE_JSON or type(item.value) not in (str, int, bool):
                continue
            if type(item.value) is str and _DYNAMIC.fullmatch(item.value):
                continue
            if all(any(
                other.locator == item.locator
                and type(other.value) in (str, int, bool)
                and (type(other.value) is not str or not _DYNAMIC.fullmatch(other.value))
                for other in located[ref]
            ) for ref in denial_refs[1:]):
                add_pointer("denial_pointer", item.locator, *denial_refs)

    output: dict[str, Any] = {}
    for name in _FIELD_NAMES:
        ordered = sorted(fields[name], key=lambda item: (item[0], item[1], item[2]))
        output[name] = {
            "status": "missing" if not ordered else "unique" if len(ordered) == 1 else "ambiguous",
            "candidates": [
                {
                    **({"kind": kind} if kind else {}),
                    "pointer": pointer,
                    "evidence_source_refs": list(refs),
                }
                for kind, pointer, refs in ordered[:_MAX_CANDIDATES]
            ],
            "candidate_count": len(ordered),
        }
    return {
        "schema_version": 1,
        "status": "review_required",
        "fields": output,
        "executable": False,
        "finding_authority": False,
        "promotion_authority": False,
    }


__all__ = [
    "DerivedLocatorSuggestionDenied",
    "suggest_derived_artifact_exemplar_locators",
]
