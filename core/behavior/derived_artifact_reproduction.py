"""Reviewed, non-secret route shapes for a derived-artifact report.

The template describes a fresh reviewer test. It cannot be sent as a request:
credentials, bodies, origins, and concrete resource/handle values are absent.
Promotion checks every route against the exact executed plan.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping
from urllib.parse import quote, urlsplit

from .derived_artifact_experiment import (
    DerivedArtifactExperimentPlan,
    _locator_value,
    _profile_record,
)


_PHASES = ("baseline", "direct_control", "revoke", "stale_read", "cleanup")
_ROLES = {
    "baseline": "member",
    "direct_control": "member",
    "revoke": "owner",
    "stale_read": "member",
    "cleanup": "owner",
}
_PLACEHOLDERS = {
    "{OWNED_RESOURCE_ID}", "{MEMBER_ID}", "{DERIVED_HANDLE}",
}
_STATIC_SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~-]{0,63}\Z")
_QUERY_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")


class DerivedArtifactReproductionDenied(ValueError):
    """A proposed public route shape is unsafe or differs from the executed plan."""


def _valid_route(route: str) -> bool:
    if (
        type(route) is not str
        or not 1 <= len(route) <= 512
        or not route.startswith("/")
        or route.startswith("//")
        or any(ord(character) < 33 or ord(character) > 126 for character in route)
        or any(character in route for character in ("\\", "%", "#", ";", "@", "'", '"'))
    ):
        return False
    path, separator, query = route.partition("?")
    if not path or any(
        not (_STATIC_SEGMENT.fullmatch(segment) or segment in _PLACEHOLDERS)
        for segment in path.split("/")[1:]
    ):
        return False
    if not separator:
        return True
    if not query or "?" in query:
        return False
    pairs = [part.partition("=") for part in query.split("&")]
    return all(
        equal == "=" and _QUERY_KEY.fullmatch(key) and value in _PLACEHOLDERS
        for key, equal, value in pairs
    ) and len({key for key, _, _ in pairs}) == len(pairs)


@dataclass(frozen=True)
class ReproductionRoute:
    method: str
    route_template: str

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "ReproductionRoute":
        if (
            not isinstance(value, Mapping)
            or set(value) != {"method", "route_template"}
            or type(value["method"]) is not str
            or value["method"] not in {"GET", "POST", "PATCH", "DELETE"}
            or not _valid_route(value["route_template"])
        ):
            raise DerivedArtifactReproductionDenied("reproduction route is invalid")
        return cls(value["method"], value["route_template"])

    def to_dict(self) -> dict[str, str]:
        return {"method": self.method, "route_template": self.route_template}


@dataclass(frozen=True)
class DerivedArtifactReproductionTemplate:
    baseline: ReproductionRoute
    direct_control: ReproductionRoute
    revoke: ReproductionRoute
    stale_read: ReproductionRoute
    cleanup: ReproductionRoute

    @classmethod
    def from_mapping(
        cls, value: Mapping[str, Any],
    ) -> "DerivedArtifactReproductionTemplate":
        if (
            not isinstance(value, Mapping)
            or set(value) != {"schema_version", *_PHASES}
            or type(value["schema_version"]) is not int
            or value["schema_version"] != 1
        ):
            raise DerivedArtifactReproductionDenied("reproduction template fields are invalid")
        return cls(**{
            phase: ReproductionRoute.from_mapping(value[phase])
            for phase in _PHASES
        })

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            **{phase: getattr(self, phase).to_dict() for phase in _PHASES},
        }

    def validate_against_plan(self, plan: DerivedArtifactExperimentPlan) -> None:
        if type(plan) is not DerivedArtifactExperimentPlan:
            raise DerivedArtifactReproductionDenied("executed plan is invalid")
        plan.validate()
        checked = self.from_mapping(self.to_dict())
        if checked != self:
            raise DerivedArtifactReproductionDenied("reproduction template changed")
        artifact_handle = _locator_value(
            _profile_record(plan.baseline), plan.candidate.consumer_locator,
        )
        if type(artifact_handle) is not str or not artifact_handle:
            raise DerivedArtifactReproductionDenied("derived handle route binding is unavailable")
        values = {
            "{OWNED_RESOURCE_ID}": plan.owned_resource,
            "{MEMBER_ID}": plan.member_handle,
            "{DERIVED_HANDLE}": artifact_handle,
        }
        for phase in _PHASES:
            proposed = getattr(self, phase)
            executed = getattr(plan, phase)
            route = proposed.route_template
            if any(
                secret and secret in route
                for secret in (
                    plan.owned_resource, plan.member_handle,
                    artifact_handle, plan.marker,
                )
            ):
                raise DerivedArtifactReproductionDenied("reproduction route contains private value")
            for placeholder, actual in values.items():
                route = route.replace(placeholder, quote(actual, safe=""))
            parts = urlsplit(executed.url)
            actual_route = parts.path + ("?" + parts.query if parts.query else "")
            if (
                proposed.method != executed.method
                or route != actual_route
                or _ROLES[phase] == "owner" and executed.actor_persona_id != plan.owner_persona_id
                or _ROLES[phase] == "member" and executed.actor_persona_id != plan.member_persona_id
            ):
                raise DerivedArtifactReproductionDenied("reproduction route differs from executed plan")


__all__ = [
    "DerivedArtifactReproductionDenied",
    "DerivedArtifactReproductionTemplate",
    "ReproductionRoute",
]
