"""Resolve target URLs against the authenticated HackerOne program catalog.

Resolution identifies a program; it does not authorize target requests. The
scan caller must still fetch current active admission and bind its reviewed
Foundry envelope. Catalog discovery never visits the submitted target URL.
"""

from __future__ import annotations

from core.base.scope import ScopeDecision, ScopeRegistry, ScopeRule

from .h1_active_admission import H1ActiveAdmissionError, fetch_h1_active_snapshot
from .h1_client import (
    H1ProgramCatalogEntry,
    H1ScopeDTO,
    HackerOneClient,
    parse_to_registry,
)
from .h1_path_scope import H1PathScope, H1PathScopeError, _http_url


# The documented structured-scopes limit is 50 requests/minute. Pace discovery
# across programs and pagination, leaving headroom for the final review fetch.
_SCOPE_REQUEST_INTERVAL = 1.3


class H1TargetResolutionError(ValueError):
    """The current accessible catalog did not identify one eligible program."""


def _matches_target(
    client: HackerOneClient, dto: H1ScopeDTO, *, target_url: str,
) -> bool:
    """Use the same strict HTTP and bounty predicates as active admission."""

    # Unknown exclusions in a wholly unrelated program do not affect this
    # target. This positive precheck cannot authorize or finalize a match.
    positive = H1ScopeDTO(
        dto.handle, [asset for asset in dto.in_scope if asset.eligible_for_bounty], [],
    )
    try:
        if not H1PathScope(positive, native_origin_urls=True).resolve(target_url).allowed:
            return False
        path_scope = H1PathScope(dto, native_origin_urls=True)
    except H1PathScopeError as exc:
        if str(exc) != "unmodeled_exclusion":
            raise H1TargetResolutionError("h1_target_scope_invalid") from exc
        # Active admission already owns exact reviewed non-addressable
        # exceptions (including native-app exclusions). Reuse that authority;
        # do not duplicate its allowlist or classify arbitrary policy prose.
        try:
            fetch_h1_active_snapshot(client, handle=dto.handle, target_url=target_url)
        except H1ActiveAdmissionError as admission_error:
            if str(admission_error) == "h1_active_target_not_bounty_eligible":
                return False
            raise H1TargetResolutionError("h1_target_scope_unavailable") from admission_error
        return True
    if not path_scope.resolve(target_url).allowed:
        return False
    registry = ScopeRegistry(bounty_mode=True)
    snapshot = parse_to_registry(dto, registry, native_origin_urls=True)
    matches: list[tuple[int, bool]] = []
    for asset, bound in zip(dto.in_scope, snapshot.assets):
        if bound.asset_type is None:
            continue
        # Directory matching belongs to H1PathScope; the general registry's
        # exact-URL matcher intentionally does not admit a directory's children.
        # Reuse its specificity ordering for bounty metadata without widening
        # or changing the scanner's later native-origin admission contract.
        if H1PathScope(
            H1ScopeDTO(dto.handle, [asset], []), native_origin_urls=True,
        ).resolve(target_url).allowed:
            rule = ScopeRule(bound.asset_type, asset.asset_identifier, ScopeDecision.ALLOW)
            matches.append((rule.specificity, asset.eligible_for_bounty))
    if not matches:
        return False
    most_specific = max(priority for priority, _eligible in matches)
    return all(eligible for priority, eligible in matches if priority == most_specific)


def resolve_h1_program_handle(client: HackerOneClient, *, target_url: str) -> str:
    """Find one open, bounty-eligible program without guessing from a hostname.

    The list and each structured scope must finish fetching. A partial API
    failure is an unavailable catalog, never evidence that another program
    cannot overlap. Closed programs cannot be selected. Multiple eligible
    matches require the caller to supply the intended program explicitly.
    """

    if not isinstance(client, HackerOneClient):
        raise H1TargetResolutionError("h1_target_client_invalid")
    try:
        _http_url(target_url, scope_asset=False)
    except H1PathScopeError as exc:
        raise H1TargetResolutionError("h1_target_url_invalid") from exc
    try:
        catalog = client.fetch_program_catalog_via_api()
    except ValueError as exc:
        raise H1TargetResolutionError("h1_target_catalog_unavailable") from exc
    if not isinstance(catalog, tuple) or any(
        not isinstance(entry, H1ProgramCatalogEntry) for entry in catalog
    ):
        raise H1TargetResolutionError("h1_target_catalog_invalid")

    matches: list[str] = []
    closed_match = False
    for entry in catalog:
        try:
            dto = client.fetch_via_api(
                entry.handle, minimum_request_interval=_SCOPE_REQUEST_INTERVAL,
            )
        except ValueError as exc:
            raise H1TargetResolutionError("h1_target_scope_unavailable") from exc
        if not isinstance(dto, H1ScopeDTO) or dto.handle != entry.handle:
            raise H1TargetResolutionError("h1_target_scope_mismatch")
        if not _matches_target(client, dto, target_url=target_url):
            continue
        if entry.submission_state != "open":
            closed_match = True
            continue
        matches.append(entry.handle)
        if len(matches) > 1:
            raise H1TargetResolutionError("h1_target_program_ambiguous")
    if matches:
        return matches[0]
    raise H1TargetResolutionError(
        "h1_target_program_closed" if closed_match else "h1_target_out_of_scope"
    )


__all__ = ["H1TargetResolutionError", "resolve_h1_program_handle"]
