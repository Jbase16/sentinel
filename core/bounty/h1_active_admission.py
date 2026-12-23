"""Current HackerOne admission for one bounded active native research origin.

The policy text and report-category exclusions are review material, never
instructions inferred by this module. A caller must attach an approved Foundry
envelope with the exact current review marker before using the URL predicate.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from typing import Callable

from core.base.scope import ScopeDecision, ScopeRegistry, canonical_origin
from core.foundry.authorization import AuthorizationEnvelope

from .h1_client import (
    H1ProgramSnapshot,
    H1ScopeDTO,
    H1ScopeElement,
    H1ScopeExclusion,
    H1ScopeExclusionsSnapshot,
    H1ScopeSnapshot,
    HackerOneClient,
    parse_to_registry,
)
from .h1_path_scope import H1PathScope, H1PathScopeError, _http_url, host_only_url_origin


class H1ActiveAdmissionError(ValueError):
    """The current program snapshot or its operator review does not admit work."""


@dataclass(frozen=True)
class H1ReportProhibition:
    """A reviewed, non-addressable H1 exclusion retained for report review."""

    source_asset_type: str
    asset_identifier: str
    instruction: str | None

    def to_dict(self) -> dict[str, str | None]:
        return {
            "source_asset_type": self.source_asset_type,
            "asset_identifier": self.asset_identifier,
            "instruction": self.instruction,
        }


@dataclass(frozen=True)
class H1ReportCategoryExclusion:
    """A typed H1 scope-exclusion item that holds report eligibility."""

    exclusion_id: str
    category: str
    details: str | None

    def to_dict(self) -> dict[str, str | None]:
        return {
            "exclusion_id": self.exclusion_id,
            "category": self.category,
            "details": self.details,
        }


def _report_category_exclusions(
    snapshot: H1ScopeExclusionsSnapshot,
) -> tuple[H1ReportCategoryExclusion, ...]:
    """Only the API's explicit scope-exclusion type is report-only material."""

    reviewed: list[H1ReportCategoryExclusion] = []
    seen_ids: set[str] = set()
    for item in snapshot.exclusions:
        if (
            type(item) is not H1ScopeExclusion
            or not isinstance(item.exclusion_id, str)
            or not item.exclusion_id.strip()
            or item.exclusion_id in seen_ids
            or not isinstance(item.category, str)
            or not item.category.strip()
            or (item.details is not None and not isinstance(item.details, str))
        ):
            raise H1ActiveAdmissionError("h1_active_report_category_exclusion_invalid")
        seen_ids.add(item.exclusion_id)
        reviewed.append(H1ReportCategoryExclusion(
            item.exclusion_id, item.category, item.details,
        ))
    return tuple(reviewed)


# These exact records cannot match an HTTP URL. Their meaning remains a report
# prohibition requiring human review, never an inferred report category.
_REVIEWED_NON_ADDRESSABLE_EXCLUSIONS = frozenset({
    ("flickr", "OTHER", "Zero Day Vulnerabilities/Security Upgrades", None),
    ("faraday_inc", "OTHER", "s3://faraday-uploads", "No longer used."),
    (
        "faraday_inc", "OTHER", "Support Live Chat",
        "Support Live Chat is provided by Hubspot. If you have any security "
        "issues to report, use https://hackerone.com/hubspot",
    ),
})

# This addressable OTHER record is outside every eligible HTTP asset in the
# reviewed Doppler scope. Its exact instruction is required; altered prose must
# not silently become an HTTP-scope exception.
_REVIEWED_DISJOINT_OTHER_EXCLUSIONS = frozenset({
    (
        "doppler", "OTHER", "https://github.com/DopplerHQ/awesome-bots",
        "This is a public collection of resources maintained by the community.",
    ),
})


# These exact OTHER records name executable applications, not HTTP resources.
# The instruction gives their download page; it does not exclude that web
# page. Interpret them only for the reviewed staging web origin, retaining the
# original records and binding the native-app classification into its marker.
_REVIEWED_NATIVE_APP_EXCLUSIONS = frozenset({
    (
        "airtable", "https://staging.airtable.com", "OTHER", "Airtable macOS app",
        "The Airtable macOS app is available for download at: "
        "https://staging.airtable.com/downloads",
    ),
    (
        "airtable", "https://staging.airtable.com", "OTHER", "Airtable Windows app",
        "The Airtable Windows app is available for download at: "
        "https://staging.airtable.com/downloads",
    ),
})


def _reviewed_native_app_exclusion(
    dto: H1ScopeDTO, item: object, *, origin: str,
) -> bool:
    """Classify only exact reviewed executable exclusions for one web origin."""

    return bool(
        isinstance(item, H1ScopeElement)
        and not item.eligible_for_bounty
        and (
            dto.handle, origin, item.asset_type, item.asset_identifier, item.instruction
        ) in _REVIEWED_NATIVE_APP_EXCLUSIONS
    )


def _reviewed_disjoint_other_exclusion(
    dto: H1ScopeDTO, item: object, *, target_host: str,
) -> bool:
    """Recognize an exact reviewed OTHER URL only when no web grant overlaps."""

    if (
        not isinstance(item, H1ScopeElement)
        or item.eligible_for_bounty
        or (
            dto.handle, item.asset_type, item.asset_identifier, item.instruction
        ) not in _REVIEWED_DISJOINT_OTHER_EXCLUSIONS
        or not item.asset_identifier.startswith("https://")
    ):
        return False
    try:
        excluded = _http_url(item.asset_identifier, scope_asset=False)
        if (
            excluded.scheme != "https" or excluded.port != 443
            or excluded.query or excluded.path == "/"
            or excluded.path.endswith("/")
            or excluded.host == target_host
        ):
            return False
        for asset in dto.in_scope:
            if not isinstance(asset, H1ScopeElement):
                return False
            if not asset.eligible_for_bounty:
                continue
            kind = asset.asset_type.strip().upper()
            if kind == "URL":
                granted = _http_url(asset.asset_identifier, scope_asset=True)
                if granted.host == excluded.host:
                    return False
            elif kind == "DOMAIN":
                granted = _http_url("https://" + asset.asset_identifier, scope_asset=False)
                if granted.path != "/" or granted.query or granted.host == excluded.host:
                    return False
            elif kind == "WILDCARD":
                if not asset.asset_identifier.startswith("*."):
                    return False
                suffix = asset.asset_identifier[2:]
                if "*" in suffix:
                    return False
                granted = _http_url("https://" + suffix, scope_asset=False)
                if granted.path != "/" or granted.query:
                    return False
                if excluded.host == granted.host or excluded.host.endswith(
                    "." + granted.host
                ):
                    return False
            elif kind in {"IPADDRESS", "CIDR"}:
                # Do not infer that a DNS host cannot resolve into an IP grant.
                return False
    except (H1PathScopeError, AttributeError, TypeError):
        return False
    return True


def _reviewed_report_prohibitions(dto: H1ScopeDTO) -> tuple[H1ReportProhibition, ...]:
    return tuple(
        H1ReportProhibition(
            source_asset_type=item.asset_type,
            asset_identifier=item.asset_identifier,
            instruction=item.instruction,
        )
        for item in dto.out_of_scope
        if (
            dto.handle, item.asset_type, item.asset_identifier, item.instruction
        ) in _REVIEWED_NON_ADDRESSABLE_EXCLUSIONS
        and not item.eligible_for_bounty
    )


def _has_unsupported_target_url_asset(dto: H1ScopeDTO, origin: str) -> bool:
    """Only a bounty-eligible pathless or root URL may bound this origin."""

    for denied, assets in ((False, dto.in_scope), (True, dto.out_of_scope)):
        for item in assets:
            if item.asset_type.strip().upper() != "URL":
                continue
            raw = item.asset_identifier
            asset_origin = canonical_origin(raw if "://" in raw else f"https://{raw}")
            if asset_origin is not None and asset_origin.as_url() == origin:
                if (
                    denied or not item.eligible_for_bounty
                    or host_only_url_origin(raw) != origin
                ):
                    return True
    return False


def _review_digest(
    *, origin: str, scope: H1ScopeSnapshot,
    program: H1ProgramSnapshot, exclusions: H1ScopeExclusionsSnapshot,
    report_prohibitions: tuple[H1ReportProhibition, ...],
    report_category_exclusions: tuple[H1ReportCategoryExclusion, ...],
    reviewed_disjoint_other_exclusions: tuple[H1ScopeElement, ...] = (),
    reviewed_native_app_exclusions: tuple[H1ScopeElement, ...] = (),
) -> str:
    material = {
        "schema_version": 4,
        "native_host_only_url_interpretation": "pathless_url_to_exact_http_origin",
        "handle": scope.handle,
        "target_origin": origin,
        "scope_digest": scope.digest,
        "program_digest": program.digest,
        "exclusions_digest": exclusions.digest,
        "report_prohibitions": [item.to_dict() for item in report_prohibitions],
        "report_category_exclusions": [
            item.to_dict() for item in report_category_exclusions
        ],
        "automatic_report_eligible": False,
        "automatic_submission_eligible": False,
    }
    if any(
        asset.source_asset_type.strip().upper() == "URL"
        and asset.asset_identifier.endswith("/")
        and host_only_url_origin(asset.asset_identifier) == origin
        for asset in scope.assets
    ):
        # Existing pathless URL review markers remain stable. A root URL's
        # native origin interpretation is bound into newly issued markers.
        material["native_explicit_root_url_interpretation"] = (
            "root_directory_to_exact_http_origin"
        )
    if reviewed_disjoint_other_exclusions:
        # Version the applied HTTP interpretation in the signed marker.
        # Raw scope digest alone would not distinguish an older compiler that
        # refused this OTHER record from the reviewed disjoint-host exception.
        material["reviewed_disjoint_other_http_exclusions"] = [
            {
                "asset_type": item.asset_type,
                "asset_identifier": item.asset_identifier,
                "eligible_for_bounty": item.eligible_for_bounty,
                "instruction": item.instruction,
            }
            for item in reviewed_disjoint_other_exclusions
        ]
    if reviewed_native_app_exclusions:
        material["reviewed_native_app_http_exclusions"] = [
            {
                "asset_type": item.asset_type,
                "asset_identifier": item.asset_identifier,
                "eligible_for_bounty": item.eligible_for_bounty,
                "instruction": item.instruction,
                "interpreted_asset_type": "DOWNLOADABLE_EXECUTABLES",
            }
            for item in reviewed_native_app_exclusions
        ]
    return hashlib.sha256(json.dumps(
        material, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")).hexdigest()


def _url_admitted(
    url: str, *, origin: str, path_scope: H1PathScope,
    registry: ScopeRegistry, snapshot: H1ScopeSnapshot,
) -> bool:
    if canonical_origin(url) is None or canonical_origin(url).as_url() != origin:
        return False
    if not path_scope.resolve(url).allowed:
        return False
    decision = registry.resolve(url)
    assets = tuple(
        asset for asset in snapshot.assets
        if asset.rule_id == decision.matched_rule_id
    )
    return bool(
        decision.verdict is ScopeDecision.ALLOW
        and decision.matched_rule_id is not None
        and assets
        and all(asset.in_scope and asset.eligible_for_bounty for asset in assets)
    )


@dataclass(frozen=True)
class H1ActiveSnapshot:
    """Fetched conduct and scope; no target-execution authority by itself."""

    handle: str
    target_url: str
    target_origin: str
    _dto: H1ScopeDTO = field(repr=False, compare=False)
    scope: H1ScopeSnapshot = field(repr=False)
    program: H1ProgramSnapshot = field(repr=False)
    exclusions: H1ScopeExclusionsSnapshot = field(repr=False)
    report_prohibitions: tuple[H1ReportProhibition, ...]
    report_category_exclusions: tuple[H1ReportCategoryExclusion, ...]
    review_digest: str
    _path_scope: H1PathScope = field(repr=False, compare=False)
    _registry: ScopeRegistry = field(repr=False, compare=False)

    @property
    def dto(self) -> H1ScopeDTO:
        """Return an isolated copy of the exact fetched scope used for review."""

        return copy.deepcopy(self._dto)

    @property
    def required_basis_marker(self) -> str:
        return f"h1_active_review_sha256:{self.review_digest}"

    @property
    def report_prohibitions_count(self) -> int:
        return len(self.report_prohibitions) + len(self.report_category_exclusions)

    @property
    def report_hold(self) -> bool:
        return self.report_prohibitions_count > 0

    @property
    def automatic_report_eligible(self) -> bool:
        return False

    @property
    def automatic_submission_eligible(self) -> bool:
        return False

    def allows_native_resource(self, url: str) -> bool:
        """Review a resource against the complete structured HTTP scope.

        This deliberately is not the execution predicate returned by ``admit``.
        Static-resource callers must additionally bind exact URLs, types and
        page context in an approved manifest. Existing active navigation stays
        confined to ``target_origin``.
        """

        origin = canonical_origin(url)
        return bool(
            origin is not None and origin.scheme == "https"
            and _url_admitted(
                url, origin=origin.as_url(), path_scope=self._path_scope,
                registry=self._registry, snapshot=self.scope,
            )
        )

    def admit(
        self,
        authorization: AuthorizationEnvelope,
        *,
        expected_review_digest: str | None = None,
    ) -> "H1ActiveAdmission":
        """Bind the current snapshot to a matching approved operator envelope."""

        if expected_review_digest is not None and expected_review_digest != self.review_digest:
            raise H1ActiveAdmissionError("h1_active_review_drift")
        if (
            not isinstance(authorization, AuthorizationEnvelope)
            or not authorization.is_approved()
            or authorization.target_handle != self.handle
            or not authorization.authorizes_origin(self.target_origin)
            or self.required_basis_marker not in authorization.authorization_basis.split()
        ):
            raise H1ActiveAdmissionError("h1_active_review_not_authorized")
        return H1ActiveAdmission(
            handle=self.handle,
            target_origin=self.target_origin,
            review_digest=self.review_digest,
            scope_digest=self.scope.digest,
            program_digest=self.program.digest,
            exclusions_digest=self.exclusions.digest,
            authorization_envelope_id=authorization.envelope_id,
            authorization_signature=authorization.attestation_signature,
            _authorization=authorization,
            _allows=lambda url: _url_admitted(
                url, origin=self.target_origin, path_scope=self._path_scope,
                registry=self._registry, snapshot=self.scope,
            ),
        )


@dataclass(frozen=True)
class H1ActiveAdmission:
    """Review-bound same-origin predicate for every active request and hop."""

    handle: str
    target_origin: str
    review_digest: str
    scope_digest: str
    program_digest: str
    exclusions_digest: str
    authorization_envelope_id: str
    authorization_signature: str
    _authorization: AuthorizationEnvelope = field(repr=False, compare=False)
    _allows: Callable[[str], bool] = field(repr=False, compare=False)

    def allows(self, url: str) -> bool:
        return bool(
            self._authorization.envelope_id == self.authorization_envelope_id
            and self._authorization.attestation_signature == self.authorization_signature
            and self._authorization.is_approved()
            and self._authorization.target_handle == self.handle
            and self._authorization.authorizes_origin(self.target_origin)
            and f"h1_active_review_sha256:{self.review_digest}"
            in self._authorization.authorization_basis.split()
            and self._allows(url)
        )


def fetch_h1_active_snapshot(
    client: HackerOneClient, *, handle: str, target_url: str,
) -> H1ActiveSnapshot:
    """Fetch all three current H1 sources and check the native-origin contract.

    The returned review marker is for the operator's envelope. This function
    does not grant target traffic or infer authorization from policy prose.
    """

    if not isinstance(client, HackerOneClient):
        raise H1ActiveAdmissionError("h1_active_client_invalid")
    origin = canonical_origin(target_url)
    if origin is None or not isinstance(handle, str) or not handle.strip():
        raise H1ActiveAdmissionError("h1_active_target_invalid")
    handle = handle.strip()
    try:
        program = client.fetch_program_via_api(handle)
        dto = client.fetch_via_api(handle)
        exclusions = client.fetch_scope_exclusions_via_api(handle)
    except ValueError as exc:
        raise H1ActiveAdmissionError("h1_active_snapshot_unavailable") from exc
    if (
        not isinstance(program, H1ProgramSnapshot)
        or not isinstance(dto, H1ScopeDTO)
        or not isinstance(exclusions, H1ScopeExclusionsSnapshot)
        or program.handle != handle
        or dto.handle != handle
        or exclusions.handle != handle
    ):
        raise H1ActiveAdmissionError("h1_active_snapshot_mismatch")
    if not program.accepts_submissions:
        raise H1ActiveAdmissionError("h1_active_program_closed")
    report_category_exclusions = _report_category_exclusions(exclusions)
    registry = ScopeRegistry(bounty_mode=True)
    snapshot = parse_to_registry(dto, registry, native_origin_urls=True)
    report_prohibitions = _reviewed_report_prohibitions(dto)
    if _has_unsupported_target_url_asset(dto, origin.as_url()):
        raise H1ActiveAdmissionError("h1_active_native_path_scope_unsupported")
    reviewed_disjoint_other_exclusions = tuple(
        item for item in dto.out_of_scope
        if _reviewed_disjoint_other_exclusion(
            dto, item, target_host=origin.host,
        )
    )
    reviewed_native_app_exclusions = tuple(
        item for item in dto.out_of_scope
        if _reviewed_native_app_exclusion(dto, item, origin=origin.as_url())
    )
    http_dto = H1ScopeDTO(
        handle=dto.handle,
        in_scope=dto.in_scope,
        out_of_scope=[
            H1ScopeElement(
                item.asset_identifier, "DOWNLOADABLE_EXECUTABLES",
                item.eligible_for_bounty, item.instruction,
            ) if item in reviewed_native_app_exclusions else item
            for item in dto.out_of_scope
            if item not in reviewed_disjoint_other_exclusions and not any(
                item.asset_type == prohibition.source_asset_type
                and item.asset_identifier == prohibition.asset_identifier
                and item.instruction == prohibition.instruction
                and not item.eligible_for_bounty
                for prohibition in report_prohibitions
            )
        ],
    )
    try:
        # The HTTP compiler must model every addressable exclusion remaining
        # after the exact reviewed non-addressable report records are removed.
        path_scope = H1PathScope(http_dto, native_origin_urls=True)
    except H1PathScopeError as exc:
        reason = (
            "h1_active_unmodeled_scope_exclusion"
            if str(exc) == "unmodeled_exclusion"
            else "h1_active_http_scope_invalid"
        )
        raise H1ActiveAdmissionError(reason) from exc
    if (
        not registry.permits_unrestricted_origin(target_url)
        or not _url_admitted(
            target_url, origin=origin.as_url(), path_scope=path_scope,
            registry=registry, snapshot=snapshot,
        )
    ):
        raise H1ActiveAdmissionError("h1_active_target_not_bounty_eligible")
    return H1ActiveSnapshot(
        handle=handle,
        target_url=target_url,
        target_origin=origin.as_url(),
        _dto=copy.deepcopy(dto),
        scope=snapshot,
        program=program,
        exclusions=exclusions,
        report_prohibitions=report_prohibitions,
        report_category_exclusions=report_category_exclusions,
        review_digest=_review_digest(
            origin=origin.as_url(), scope=snapshot,
            program=program, exclusions=exclusions,
            report_prohibitions=report_prohibitions,
            report_category_exclusions=report_category_exclusions,
            reviewed_disjoint_other_exclusions=reviewed_disjoint_other_exclusions,
            reviewed_native_app_exclusions=reviewed_native_app_exclusions,
        ),
        _path_scope=path_scope,
        _registry=registry,
    )


def recheck_h1_active_snapshot(
    client: HackerOneClient, reviewed: H1ActiveSnapshot,
) -> H1ActiveSnapshot:
    """Refresh conduct and scope before a later active phase of one scan.

    A fresh snapshot cannot widen the operator's signed review. Any change to
    the policy, structured scope, exclusions, or selected origin stops the scan
    until a new review and envelope are provided.
    """

    if not isinstance(reviewed, H1ActiveSnapshot):
        raise H1ActiveAdmissionError("h1_active_review_invalid")
    current = fetch_h1_active_snapshot(
        client, handle=reviewed.handle, target_url=reviewed.target_url,
    )
    if current.review_digest != reviewed.review_digest:
        raise H1ActiveAdmissionError("h1_active_review_drift")
    return current


__all__ = [
    "H1ActiveAdmission",
    "H1ActiveAdmissionError",
    "H1ReportProhibition",
    "H1ReportCategoryExclusion",
    "H1ActiveSnapshot",
    "fetch_h1_active_snapshot",
    "recheck_h1_active_snapshot",
]
