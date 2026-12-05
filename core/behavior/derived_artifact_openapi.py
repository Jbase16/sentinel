"""Bounded OpenAPI route draft for a captured derived artifact experiment.

The document supplies route shapes, not ownership, effect, account, cleanup,
or execution authority. A selected exact lineage candidate and reviewed
operation IDs narrow the draft; unresolved bindings remain explicit blockers.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional
from urllib.parse import unquote, urlsplit

from .affordances import ClientArtifact, client_artifact_ref
from .lineage import (
    ArtifactLineageCandidate, LocatorKind, RehydrationDenied, ValueLineageLedger,
    ValueLocator,
)
from .normalize import stable_hash


_MAX_DOCUMENT_BYTES = 256 * 1024
_MAX_PATHS = 128
_MAX_OPERATIONS = 256
_MAX_HINT_BODY_BYTES = 32 * 1024
_MAX_HINT_SCALARS = 256
_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}\Z")
_OWNED_MARKER = re.compile(r"owned-canary-[0-9a-f]{24,64}\Z")
_PHASE_METHODS = {
    "revoke": frozenset({"POST", "PATCH", "DELETE"}),
    "direct_control": frozenset({"GET"}),
    "cleanup": frozenset({"POST", "PATCH", "DELETE"}),
}
_UNVERIFIED_BINDINGS = (
    "owner_account_binding_unverified",
    "member_account_binding_unverified",
    "creation_marker_locator_unverified",
    "creation_resource_locator_unverified",
    "producer_resource_locator_unverified",
    "baseline_resource_locator_unverified",
    "revoke_resource_locator_unverified",
    "direct_resource_locator_unverified",
    "cleanup_resource_locator_unverified",
    "effect_pointer_unverified",
    "revoke_pointer_unverified",
    "cleanup_pointer_unverified",
    "revoke_request_body_unverified",
    "cleanup_request_body_unverified",
    "cleanup_reversibility_unverified",
    "authorization_envelope_unbound",
)


class DerivedArtifactOpenAPIDenied(ValueError):
    """The document or candidate cannot support a trustworthy route draft."""


def _origin(url: str) -> Optional[tuple[str, str, int]]:
    try:
        parts = urlsplit(url)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.fragment
        ):
            return None
        port = parts.port
        if port is None:
            port = 443 if parts.scheme == "https" else 80
        if not 1 <= port <= 65535:
            return None
        return parts.scheme, parts.hostname.lower(), port
    except ValueError:
        return None


def _root_server(value: Any, *, target_origin: tuple[str, str, int]) -> bool:
    if not isinstance(value, list):
        return False
    for item in value:
        if not isinstance(item, Mapping) or not isinstance(item.get("url"), str):
            return False
        url = item["url"]
        if url not in {"", "/"}:
            parsed = urlsplit(url)
            if (
                _origin(url) != target_origin
                or parsed.path not in {"", "/"}
                or parsed.query
            ):
                return False
    return True


def _segments(path: str) -> Optional[tuple[tuple[str, ...], tuple[str, ...]]]:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or len(path) > 2048
        or not path.isascii()
        or any(ord(character) < 0x21 or ord(character) > 0x7e for character in path)
        or any(character in path for character in ("%", "?", "#", "\\", ";"))
        or "//" in path
    ):
        return None
    segments = tuple(path.split("/"))
    if any(segment in {".", ".."} for segment in segments):
        return None
    parameters: list[str] = []
    for segment in segments:
        match = _PLACEHOLDER.fullmatch(segment)
        if match:
            if match.group(1) in parameters:
                return None
            parameters.append(match.group(1))
        elif "{" in segment or "}" in segment:
            return None
    return segments, tuple(parameters)


def _declared_path_parameters(value: Any) -> set[str]:
    if not isinstance(value, list):
        return set()
    return {
        item["name"]
        for item in value
        if isinstance(item, Mapping)
        and item.get("in") == "path"
        and isinstance(item.get("name"), str)
        and item.get("required") is True
        and isinstance(item.get("schema"), Mapping)
    }


@dataclass(frozen=True)
class OpenAPIRouteDraft:
    route_ref: str
    method: str
    path_template: str
    operation_id: Optional[str]
    path_parameters: tuple[str, ...]
    path_schema_complete: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "route_ref": self.route_ref,
            "method": self.method,
            "path_template": self.path_template,
            "operation_id": self.operation_id,
            "path_parameters": list(self.path_parameters),
            "path_schema_complete": self.path_schema_complete,
        }


@dataclass(frozen=True)
class DerivedArtifactOpenAPIDraft:
    draft_ref: str
    candidate_id: str
    artifact_ref: str
    document_ref: str
    capture_digest: str
    prerequisite_source_refs: tuple[str, ...]
    route_bindings: tuple[tuple[str, Optional[str]], ...]
    routes: tuple[OpenAPIRouteDraft, ...]
    blockers: tuple[str, ...]
    profile_hints: Mapping[str, Any]
    executable: bool = False
    finding_authority: bool = False
    promotion_authority: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "mode": "derived_artifact_openapi_draft_v1",
            "draft_ref": self.draft_ref,
            "candidate_id": self.candidate_id,
            "artifact_ref": self.artifact_ref,
            "document_ref": self.document_ref,
            "capture_digest": self.capture_digest,
            "prerequisite_source_refs": list(self.prerequisite_source_refs),
            "route_bindings": dict(self.route_bindings),
            "routes": [route.to_dict() for route in self.routes],
            "blockers": list(self.blockers),
            "profile_hints": dict(self.profile_hints),
            "executable": False,
            "finding_authority": False,
            "promotion_authority": False,
        }


def _routes(document: Mapping[str, Any], *, document_ref: str, origin: tuple[str, str, int]) -> tuple[OpenAPIRouteDraft, ...]:
    paths = document.get("paths")
    if not isinstance(paths, Mapping) or len(paths) > _MAX_PATHS:
        raise DerivedArtifactOpenAPIDenied("openapi_paths_invalid_or_unbounded")
    if "servers" in document and not _root_server(document["servers"], target_origin=origin):
        raise DerivedArtifactOpenAPIDenied("openapi_server_outside_target_origin")
    output: list[OpenAPIRouteDraft] = []
    seen_operation_ids: set[str] = set()
    for path in sorted(paths):
        parsed = _segments(path)
        path_item = paths[path]
        if parsed is None or not isinstance(path_item, Mapping) or "$ref" in path_item:
            raise DerivedArtifactOpenAPIDenied("openapi_path_shape_invalid")
        if "servers" in path_item and not _root_server(path_item["servers"], target_origin=origin):
            raise DerivedArtifactOpenAPIDenied("openapi_server_outside_target_origin")
        _path_segments, placeholders = parsed
        path_parameters = _declared_path_parameters(path_item.get("parameters"))
        for method in sorted(_METHODS):
            operation = path_item.get(method.lower())
            if operation is None:
                continue
            if not isinstance(operation, Mapping) or not isinstance(operation.get("responses"), Mapping):
                raise DerivedArtifactOpenAPIDenied("openapi_operation_schema_invalid")
            if "servers" in operation and not _root_server(operation["servers"], target_origin=origin):
                raise DerivedArtifactOpenAPIDenied("openapi_server_outside_target_origin")
            operation_id = operation.get("operationId")
            if operation_id is not None:
                if (
                    not isinstance(operation_id, str)
                    or not 1 <= len(operation_id) <= 128
                    or any(ord(character) < 0x21 or ord(character) > 0x7e for character in operation_id)
                    or operation_id in seen_operation_ids
                ):
                    raise DerivedArtifactOpenAPIDenied("openapi_operation_id_ambiguous")
                seen_operation_ids.add(operation_id)
            declared = path_parameters | _declared_path_parameters(operation.get("parameters"))
            route_ref = stable_hash("derived_openapi_route", {
                "document_ref": document_ref,
                "path": path,
                "method": method,
                "operation_id": operation_id,
            })
            output.append(OpenAPIRouteDraft(
                route_ref, method, path, operation_id, placeholders,
                set(placeholders) <= declared,
            ))
            if len(output) > _MAX_OPERATIONS:
                raise DerivedArtifactOpenAPIDenied("openapi_operation_limit_exceeded")
    return tuple(output)


def _match_record(
    ledger: ValueLineageLedger,
    source_ref: str,
    routes: tuple[OpenAPIRouteDraft, ...],
    *,
    origin: tuple[str, str, int],
) -> tuple[Optional[OpenAPIRouteDraft], str]:
    record = ledger._record(source_ref)
    url = record.get("url")
    if not isinstance(url, str) or _origin(url) != origin:
        return None, "out_of_origin"
    parsed = urlsplit(url)
    actual = _segments(parsed.path or "/")
    if actual is None or parsed.query:
        return None, "noncanonical_request_url"
    method = str(record.get("method") or "").upper()
    matches: list[OpenAPIRouteDraft] = []
    for route in routes:
        if route.method != method:
            continue
        template = _segments(route.path_template)
        if template is None or len(template[0]) != len(actual[0]):
            continue
        if all(
            _PLACEHOLDER.fullmatch(expected) is not None or expected == observed
            for expected, observed in zip(template[0], actual[0])
        ):
            matches.append(route)
    if len(matches) != 1:
        return None, "ambiguous" if len(matches) > 1 else "unmatched"
    return matches[0], "matched"


def _json_scalar_locations(
    record: Mapping[str, Any], *, field: str, kind: LocatorKind,
) -> tuple[tuple[str, ValueLocator], ...]:
    """Read bounded exact JSON scalar locations without returning their values."""

    raw = record.get(field)
    if isinstance(raw, str):
        if len(raw.encode("utf-8", errors="replace")) > _MAX_HINT_BODY_BYTES:
            return ()
        try:
            raw = json.loads(raw)
        except (TypeError, ValueError):
            return ()
    if not isinstance(raw, (Mapping, list)):
        return ()
    found: list[tuple[str, ValueLocator]] = []
    overflow = False

    def visit(value: Any, path: tuple[str, ...], depth: int) -> None:
        nonlocal overflow
        if overflow:
            return
        if depth > 8 or len(found) >= _MAX_HINT_SCALARS:
            overflow = True
            return
        if isinstance(value, str):
            if path and 1 <= len(value) <= 256:
                pointer = "/" + "/".join(
                    item.replace("~", "~0").replace("/", "~1") for item in path
                )
                found.append((value, ValueLocator(kind, pointer)))
        elif isinstance(value, Mapping):
            for key, child in value.items():
                if not isinstance(key, str) or len(key) > 128:
                    overflow = True
                    return
                visit(child, (*path, key), depth + 1)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                visit(child, (*path, str(index)), depth + 1)

    visit(raw, (), 0)
    return () if overflow else tuple(found)


def _path_scalar_locations(record: Mapping[str, Any]) -> tuple[tuple[str, ValueLocator], ...]:
    url = record.get("url")
    if not isinstance(url, str) or len(url) > 4096:
        return ()
    try:
        parsed = urlsplit(url)
    except ValueError:
        return ()
    if parsed.query or parsed.fragment or not parsed.path or _segments(parsed.path) is None:
        return ()
    segments = [unquote(item) for item in parsed.path.split("/") if item]
    return tuple(
        (value, ValueLocator(LocatorKind.REQUEST_PATH, f"/segments/{index}"))
        for index, value in enumerate(segments)
        if 1 <= len(value) <= 256
    )


def _single_location(
    locations: tuple[tuple[str, ValueLocator], ...], value: str,
) -> Optional[ValueLocator]:
    matches = [locator for observed, locator in locations if observed == value]
    return matches[0] if len(matches) == 1 else None


def _capture_profile_hints(
    ledger: ValueLineageLedger,
    candidate: ArtifactLineageCandidate,
    *,
    creation_source_ref: Optional[str],
    creation_route_bound: bool,
    route_bindings: Mapping[str, Optional[str]],
    routes: tuple[OpenAPIRouteDraft, ...],
) -> dict[str, Any]:
    """Suggest exact value locators; leave every request and effect for review."""

    locators: dict[str, Optional[dict[str, str] | str]] = {
        "creation_marker_locator": None,
        "creation_resource_locator": None,
        "producer_resource_locator": None,
        "baseline_resource_locator": None,
        "effect_pointer": None,
    }
    if creation_route_bound and creation_source_ref is not None:
        creation = ledger._record(creation_source_ref)
        producer = ledger._record(candidate.producer_source_ref)
        baseline = ledger._record(candidate.consumer_source_ref)
        complete = all(
            not any(record.get(flag) for flag in (
                "request_truncated", "request_body_truncated",
                "response_truncated", "response_body_truncated",
            ))
            for record in (creation, producer, baseline)
        )
        if complete:
            creation_request = _json_scalar_locations(
                creation, field="request_body", kind=LocatorKind.REQUEST_JSON,
            )
            creation_response = _json_scalar_locations(
                creation, field="response_body", kind=LocatorKind.RESPONSE_JSON,
            )
            producer_request = (
                *_path_scalar_locations(producer),
                *_json_scalar_locations(
                    producer, field="request_body", kind=LocatorKind.REQUEST_JSON,
                ),
            )
            baseline_response = _json_scalar_locations(
                baseline, field="response_body", kind=LocatorKind.RESPONSE_JSON,
            )
            markers = {
                value for value, _ in creation_request
                if _OWNED_MARKER.fullmatch(value)
                and _single_location(creation_request, value) is not None
                and _single_location(baseline_response, value) is not None
            }
            if len(markers) == 1:
                marker = next(iter(markers))
                creation_locator = _single_location(creation_request, marker)
                effect_locator = _single_location(baseline_response, marker)
                if creation_locator is not None and effect_locator is not None:
                    locators["creation_marker_locator"] = creation_locator.to_dict()
                    locators["effect_pointer"] = effect_locator.pointer
            resource_values = {
                value for value, _ in creation_response
                if _single_location(creation_response, value) is not None
                and _single_location(producer_request, value) is not None
                and _single_location(baseline_response, value) is not None
            }
            if len(resource_values) == 1:
                resource = next(iter(resource_values))
                for name, locations in (
                    ("creation_resource_locator", creation_response),
                    ("producer_resource_locator", producer_request),
                    ("baseline_resource_locator", baseline_response),
                ):
                    locator = _single_location(locations, resource)
                    if locator is not None:
                        locators[name] = locator.to_dict()
    by_ref = {route.route_ref: route for route in routes}
    phase_templates = {
        phase: {
            "route_ref": route_ref,
            "method": by_ref[route_ref].method,
            "path_template": by_ref[route_ref].path_template,
            "actor_role": "member" if phase == "direct_control" else "owner",
        }
        for phase in _PHASE_METHODS
        if (route_ref := route_bindings.get(phase)) in by_ref
    }
    material = {
        "candidate_id": candidate.candidate_id,
        "capture_digest": ledger.capture_digest,
        "creation_source_ref": creation_source_ref if creation_route_bound else None,
        "locators": locators,
        "phase_request_templates": phase_templates,
    }
    return {
        "hints_ref": stable_hash("derived_artifact_profile_hints", material),
        "evidence": "exact_captured_value_equality_and_selected_openapi_routes",
        "limitation": (
            "A matching value is a locator lead only; ownership, actor authority, "
            "revocation effect, and cleanup require separate review and proof."
        ),
        "creation_source_ref": material["creation_source_ref"],
        "locators": locators,
        "phase_request_templates": phase_templates,
        "review_required": [
            "marker", "member_handle", "producer_member_locator",
            "producer_recipient_locator",
            "revoke_member_locator", "revoke", "direct_control", "cleanup",
            "revoke_resource_locator", "direct_resource_locator",
            "cleanup_resource_locator", "revoke_pointer", "cleanup_pointer",
            "independent_assertions", "cleanup_reversibility", "account_identity",
        ],
        "executable": False,
    }


def compile_derived_artifact_openapi_draft(
    artifact: ClientArtifact,
    ledger: ValueLineageLedger,
    candidate: ArtifactLineageCandidate,
    *,
    target_origin: str,
    owner_persona_id: str,
    member_persona_id: str,
    creation_source_ref: Optional[str] = None,
    selected_operation_ids: Optional[Mapping[str, str]] = None,
) -> DerivedArtifactOpenAPIDraft:
    """Map explicit route shapes and name unresolved experiment bindings."""

    if not isinstance(artifact, ClientArtifact) or artifact.kind != "openapi":
        raise DerivedArtifactOpenAPIDenied("openapi_artifact_required")
    if not isinstance(ledger, ValueLineageLedger) or candidate not in ledger.artifact_candidates:
        raise DerivedArtifactOpenAPIDenied("selected_artifact_candidate_unavailable")
    origin = _origin(target_origin)
    source_origin = _origin(artifact.source)
    target_parts = urlsplit(target_origin)
    if (
        origin is None
        or source_origin != origin
        or target_parts.path not in {"", "/"}
        or target_parts.query
    ):
        raise DerivedArtifactOpenAPIDenied("openapi_source_outside_target_origin")
    if not owner_persona_id or not member_persona_id or owner_persona_id == member_persona_id:
        raise DerivedArtifactOpenAPIDenied("experiment_personas_invalid")
    bound_worlds = {
        stable_hash("world", owner_persona_id), stable_hash("world", member_persona_id)
    }
    if (
        candidate.consumer_world_ref != stable_hash("world", member_persona_id)
        or candidate.producer_world_ref not in bound_worlds
    ):
        raise DerivedArtifactOpenAPIDenied("artifact_candidate_persona_mismatch")
    if len(artifact.text.encode("utf-8", errors="replace")) > _MAX_DOCUMENT_BYTES:
        raise DerivedArtifactOpenAPIDenied("openapi_document_limit_exceeded")
    try:
        document = json.loads(artifact.text)
    except (TypeError, ValueError) as exc:
        raise DerivedArtifactOpenAPIDenied("openapi_json_invalid") from exc
    if (
        not isinstance(document, Mapping)
        or not isinstance(document.get("openapi"), str)
        or re.fullmatch(r"3\.[0-9]+\.[0-9]+", document["openapi"]) is None
    ):
        raise DerivedArtifactOpenAPIDenied("openapi_version_unsupported")

    document_ref = client_artifact_ref(artifact)
    routes = _routes(document, document_ref=document_ref, origin=origin)
    blockers: set[str] = set(_UNVERIFIED_BINDINGS)
    route_bindings: dict[str, Optional[str]] = {}
    try:
        prerequisites = ledger.artifact_required_sources(candidate)
    except RehydrationDenied:
        prerequisites = ()
        blockers.add("dependency_chain_ambiguous")
    for phase, source_ref in (
        ("producer", candidate.producer_source_ref),
        ("baseline", candidate.consumer_source_ref),
    ):
        route, status = _match_record(ledger, source_ref, routes, origin=origin)
        route_bindings[phase] = route.route_ref if route else None
        if route is None:
            blockers.add(f"{phase}_operation_{status}")
        elif not route.path_schema_complete:
            blockers.add(f"{phase}_path_schema_unverified")
    baseline_record = ledger._record(candidate.consumer_source_ref)
    if str(baseline_record.get("method") or "").upper() != "GET":
        blockers.add("artifact_consumer_not_get")

    if creation_source_ref is None:
        blockers.add("owned_creation_source_unselected")
        route_bindings["creation"] = None
    elif creation_source_ref not in prerequisites:
        blockers.add("owned_creation_source_outside_dependency_chain")
        route_bindings["creation"] = None
    else:
        observed = next((item for item in ledger.observations if item.source_ref == creation_source_ref), None)
        record = ledger._record(creation_source_ref)
        if (
            observed is None
            or observed.world_ref != stable_hash("world", owner_persona_id)
            or str(record.get("method") or "").upper() != "POST"
            or type(record.get("response_status")) is not int
            or not 200 <= record["response_status"] < 300
        ):
            blockers.add("owned_creation_source_invalid")
            route_bindings["creation"] = None
        else:
            route, status = _match_record(ledger, creation_source_ref, routes, origin=origin)
            route_bindings["creation"] = route.route_ref if route else None
            if route is None:
                blockers.add(f"creation_operation_{status}")
            elif not route.path_schema_complete:
                blockers.add("creation_path_schema_unverified")

    selected = selected_operation_ids or {}
    if not isinstance(selected, Mapping) or set(selected) - set(_PHASE_METHODS):
        raise DerivedArtifactOpenAPIDenied("selected_phase_operations_invalid")
    if any(not isinstance(value, str) or not value for value in selected.values()):
        raise DerivedArtifactOpenAPIDenied("selected_phase_operations_invalid")
    by_id = {route.operation_id: route for route in routes if route.operation_id is not None}
    if len(set(selected.values())) != len(selected):
        raise DerivedArtifactOpenAPIDenied("selected_phase_operations_repeated")
    for phase, methods in _PHASE_METHODS.items():
        operation_id = selected.get(phase)
        if operation_id is None:
            blockers.add(f"{phase}_operation_unselected")
            route_bindings[phase] = None
            continue
        route = by_id.get(operation_id)
        if route is None or route.method not in methods:
            raise DerivedArtifactOpenAPIDenied(f"{phase}_operation_invalid")
        route_bindings[phase] = route.route_ref
        if not route.path_schema_complete:
            blockers.add(f"{phase}_path_schema_unverified")

    profile_hints = _capture_profile_hints(
        ledger, candidate,
        creation_source_ref=creation_source_ref,
        creation_route_bound=route_bindings["creation"] is not None,
        route_bindings=route_bindings,
        routes=routes,
    )
    ordered_bindings = tuple(sorted(route_bindings.items()))
    ordered_blockers = tuple(sorted(blockers))
    draft_ref = stable_hash("derived_artifact_openapi_draft", {
        "candidate_id": candidate.candidate_id,
        "artifact_ref": candidate.artifact_ref,
        "document_ref": document_ref,
        "capture_digest": ledger.capture_digest,
        "prerequisites": prerequisites,
        "bindings": ordered_bindings,
        "blockers": ordered_blockers,
        "profile_hints_ref": profile_hints["hints_ref"],
    })
    return DerivedArtifactOpenAPIDraft(
        draft_ref=draft_ref,
        candidate_id=candidate.candidate_id,
        artifact_ref=candidate.artifact_ref,
        document_ref=document_ref,
        capture_digest=ledger.capture_digest,
        prerequisite_source_refs=prerequisites,
        route_bindings=ordered_bindings,
        routes=routes,
        blockers=ordered_blockers,
        profile_hints=profile_hints,
    )


__all__ = [
    "DerivedArtifactOpenAPIDenied",
    "DerivedArtifactOpenAPIDraft",
    "OpenAPIRouteDraft",
    "compile_derived_artifact_openapi_draft",
]
