"""
core/bounty/h1_client.py
HackerOne Input Adapter

Fetches program records from HackerOne (via API, file, or HTML)
and converts them into a strictly typed H1ScopeDTO, which is
then poured into the universal ScopeRegistry.
"""

import hashlib
import ipaddress
import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, quote, urlsplit

import httpx

from core.base.scope import (
    AssetType,
    ScopeDecision,
    ScopeRegistry,
    ScopeRule,
)
from core.intel import token_store
from core.net.egress import SyncEgressBroker, same_origin_authorizer
from core.net.http_factory import create_sync_client

logger = logging.getLogger(__name__)

H1_API_BASE = "https://api.hackerone.com/v1"
H1_PROGRAM_URL = "https://hackerone.com"

# Timeout for H1 API requests
_H1_TIMEOUT = 30.0
_H1_SCOPE_PAGE_SIZE = 100
_H1_SCOPE_MAX_PAGES = 100
_H1_SCOPE_MAX_ASSETS = 10_000
_H1_PROGRAM_MAX_RESPONSE_BYTES = 512 * 1024
_H1_POLICY_MAX_CHARS = 128 * 1024
_H1_EXCLUSIONS_MAX_RESPONSE_BYTES = 256 * 1024
_H1_EXCLUSIONS_MAX_ITEMS = 1000
_H1_CATALOG_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_H1_CATALOG_MAX_PAGES = 100
_H1_CATALOG_PAGE_SIZE = 100
_H1_NON_WEB_ASSET_TYPES = frozenset({
    "IOSAPPSTORE", "IOSTESTFLIGHT", "IOSIPA",
    "ANDROIDPLAYSTORE", "ANDROIDAPK", "WINDOWSMICROSOFTSTORE",
    "SOURCECODE", "EXECUTABLE", "HARDWARE", "HARDWAREIOT",
    "SMARTCONTRACT", "AIMODEL",
    "AWSCLOUDCONFIG", "AZURECLOUDCONFIG",
    # Legacy spellings currently returned by the Hacker API.
    "APPLE_STORE_APP_ID", "GOOGLE_PLAY_APP_ID", "WINDOWS_APP_STORE_APP_ID",
    "DOWNLOADABLE_EXECUTABLES", "SOURCE_CODE",
})


@dataclass
class H1ScopeElement:
    asset_identifier: str
    asset_type: str  # e.g., 'URL', 'CIDR', 'WILDCARD', 'OTHER'
    eligible_for_bounty: bool
    instruction: Optional[str]


@dataclass
class H1ScopeDTO:
    handle: str
    in_scope: List[H1ScopeElement] = field(default_factory=list)
    out_of_scope: List[H1ScopeElement] = field(default_factory=list)


@dataclass(frozen=True)
class H1BoundAsset:
    """One structured asset and its rule, if HTTP scope can model it."""

    rule_id: Optional[str]
    asset_identifier: str
    source_asset_type: str
    asset_type: Optional[AssetType]
    in_scope: bool
    eligible_for_bounty: bool
    instruction: Optional[str]


@dataclass(frozen=True)
class H1ScopeSnapshot:
    """Immutable conduct metadata for one fetched or supplied H1 scope."""

    handle: str
    assets: Tuple[H1BoundAsset, ...]
    digest: str

    def asset_for_rule(self, rule_id: Optional[str]) -> Optional[H1BoundAsset]:
        if rule_id is None:
            return None
        return next((asset for asset in self.assets if asset.rule_id == rule_id), None)

    @property
    def has_path_specific_assets(self) -> bool:
        """Existing URL/path rules cannot model every H1 directory boundary."""

        return any(
            asset.asset_type in {AssetType.URL, AssetType.PATH}
            for asset in self.assets
        )

    @property
    def has_instructions(self) -> bool:
        return any(asset.instruction and asset.instruction.strip() for asset in self.assets)

    @property
    def has_unmodeled_exclusions(self) -> bool:
        """Unknown excluded asset types could narrow a broader web allowance."""

        return any(
            not asset.in_scope
            and asset.asset_type is None
            and asset.source_asset_type.strip().upper() not in _H1_NON_WEB_ASSET_TYPES
            for asset in self.assets
        )


@dataclass(frozen=True)
class H1ProgramSnapshot:
    """Exact program conduct text and submission state from the H1 API."""

    handle: str
    policy: str
    submission_state: str
    digest: str

    @property
    def accepts_submissions(self) -> bool:
        return self.submission_state == "open"


@dataclass(frozen=True)
class H1ProgramCatalogEntry:
    """Discovery metadata from the authenticated researcher's program list."""

    handle: str
    submission_state: str


@dataclass(frozen=True)
class H1ScopeExclusion:
    exclusion_id: str
    category: Optional[str]
    details: Optional[str]
    created_at: Optional[str]
    updated_at: Optional[str]


@dataclass(frozen=True)
class H1ScopeExclusionsSnapshot:
    """Current report-category exclusions, distinct from HTTP asset scope."""

    handle: str
    exclusions: Tuple[H1ScopeExclusion, ...]
    digest: str


class HackerOneClient:
    """
    Input Adapter for HackerOne scope data.
    Decoupled from execution; strictly responsible for fetching and standardizing inputs.
    """
    def __init__(self, api_token: Optional[str] = None, api_username: Optional[str] = None):
        import os
        # HACKERONE_API_TOKEN is canonical. Keep accepting the legacy name
        # previously advertised by the macOS UI so existing setups still work.
        self.api_token = (
            api_token
            or os.environ.get("HACKERONE_API_TOKEN")
            or os.environ.get("SENTINEL_H1_TOKEN")
        )
        self.api_username = api_username or os.environ.get("HACKERONE_API_USERNAME") or ""
        self._resolved_api_credentials: Optional[Tuple[str, str]] = None
        self._scope_request_not_before = 0.0

    def _api_credentials(self) -> Tuple[str, str]:
        """Pin the effective credential for this client's complete API snapshot."""
        if self._resolved_api_credentials is not None:
            return self._resolved_api_credentials
        username = self.api_username
        token = self.api_token
        if not username or not token:
            try:
                stored = token_store.get("hackerone")
            except token_store.TokenStoreError as exc:
                raise ValueError("HackerOne credential store is unavailable") from exc
            if stored is not None:
                username = username or stored.handle
                token = token or stored.token
        if not username or not token:
            raise ValueError(
                "API fetching requires a HackerOne API username and token "
                "from explicit arguments, environment, or Sentinel's credential store."
            )
        self._resolved_api_credentials = (username, token)
        return self._resolved_api_credentials

    def credential_username(self) -> str:
        """Return the H1 username used by this client's API requests, never its token."""

        username, _token = self._api_credentials()
        return username

    def fetch_program_catalog_via_api(self) -> Tuple[H1ProgramCatalogEntry, ...]:
        """Read the complete accessible program list, without target traffic.

        https://api.hackerone.com/hacker-resources/#get-programs documents
        numbered pages of at most 100 programs. Embedded scope relationships
        are deliberately not used: they do not establish complete asset scope.
        """

        auth = self._api_credentials()
        url = f"{H1_API_BASE}/hackers/programs"
        entries: list[H1ProgramCatalogEntry] = []
        seen_ids: set[str] = set()
        seen_handles: set[str] = set()
        expected_last: Optional[int] = None
        unlinked = False

        def page_number(link: object) -> int:
            if not isinstance(link, str) or not link:
                raise ValueError("HackerOne catalog pagination link is invalid")
            parsed = urlsplit(link)
            if (
                parsed.fragment
                or parsed.scheme and not parsed.netloc
                or parsed.netloc and not same_origin_authorizer(H1_API_BASE)(link)
                or parsed.path and parsed.path != urlsplit(url).path
            ):
                raise ValueError("HackerOne catalog pagination link is invalid")
            query = parse_qs(parsed.query, keep_blank_values=True)
            numbers = query.get("page[number]", [])
            if (
                set(query) - {"page[number]", "page[size]"}
                or len(numbers) != 1
                or query.get("page[size]", [str(_H1_CATALOG_PAGE_SIZE)])
                != [str(_H1_CATALOG_PAGE_SIZE)]
            ):
                raise ValueError("HackerOne catalog pagination is incomplete")
            try:
                number = int(numbers[0])
            except ValueError as exc:
                raise ValueError("HackerOne catalog page is invalid") from exc
            if not 1 <= number <= _H1_CATALOG_MAX_PAGES:
                raise ValueError("HackerOne catalog exceeds the bounded page limit")
            return number

        try:
            with create_sync_client(timeout=httpx.Timeout(_H1_TIMEOUT)) as client:
                broker = SyncEgressBroker(client, same_origin_authorizer(H1_API_BASE))
                for page in range(1, _H1_CATALOG_MAX_PAGES + 1):
                    response = broker.get(
                        url, auth=auth, headers={"Accept": "application/json"},
                        params={"page[number]": page, "page[size]": _H1_CATALOG_PAGE_SIZE},
                    )
                    response.raise_for_status()
                    if len(response.content) > _H1_CATALOG_MAX_RESPONSE_BYTES:
                        raise ValueError("HackerOne catalog response exceeds the size limit")
                    body = response.json()
                    if (
                        not isinstance(body, dict)
                        or not isinstance(body.get("data"), list)
                        or not isinstance(body.get("links"), dict)
                        or len(body["data"]) > _H1_CATALOG_PAGE_SIZE
                    ):
                        raise ValueError("HackerOne catalog response is incomplete")
                    data, links = body["data"], body["links"]
                    if not links:
                        if expected_last is not None:
                            raise ValueError("HackerOne catalog pagination changed mid-fetch")
                        unlinked = True
                        if not data:
                            return tuple(entries)
                    else:
                        if unlinked or not links.get("last"):
                            raise ValueError("HackerOne catalog pagination is incomplete")
                        last = page_number(links["last"])
                        if expected_last is None:
                            expected_last = last
                        if last != expected_last or page > last:
                            raise ValueError("HackerOne catalog pagination changed mid-fetch")
                        if page < last:
                            if not data or page_number(links.get("next")) != page + 1:
                                raise ValueError("HackerOne catalog pagination skipped a page")
                        elif links.get("next") is not None:
                            raise ValueError("HackerOne catalog pagination extends past its last page")
                    for item in data:
                        attrs = item.get("attributes") if isinstance(item, dict) else None
                        identifier = item.get("id") if isinstance(item, dict) else None
                        if (
                            not isinstance(item, dict) or item.get("type") != "program"
                            or type(identifier) not in {str, int} or not str(identifier)
                            or str(identifier) in seen_ids or not isinstance(attrs, dict)
                        ):
                            raise ValueError("HackerOne catalog program is incomplete")
                        handle, state = attrs.get("handle"), attrs.get("submission_state")
                        if (
                            not isinstance(handle, str)
                            or re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", handle) is None
                            or handle in seen_handles
                            or not isinstance(state, str) or not state.strip()
                        ):
                            raise ValueError("HackerOne catalog program fields are incomplete")
                        seen_ids.add(str(identifier))
                        seen_handles.add(handle)
                        entries.append(H1ProgramCatalogEntry(handle, state))
                    if expected_last == page:
                        return tuple(entries)
                raise ValueError("HackerOne catalog exceeds the bounded page limit")
        except httpx.HTTPStatusError as exc:
            raise ValueError(
                f"HackerOne catalog API returned HTTP {exc.response.status_code}"
            ) from exc
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("HackerOne catalog API request failed") from exc

    def fetch_program_via_api(self, handle: str) -> H1ProgramSnapshot:
        """Fetch one program's current policy and submission state.

        See: https://api.hackerone.com/hacker-resources/#get-program
        The policy is review material, never a source of HTTP scope rules.
        """
        auth = self._api_credentials()
        if not isinstance(handle, str) or not handle.strip():
            raise ValueError("HackerOne program handle is required")
        handle = handle.strip()
        url = f"{H1_API_BASE}/hackers/programs/{quote(handle, safe='')}"
        try:
            with create_sync_client(timeout=httpx.Timeout(_H1_TIMEOUT)) as client:
                response = SyncEgressBroker(
                    client, same_origin_authorizer(H1_API_BASE),
                ).get(
                    url,
                    auth=auth,
                    headers={"Accept": "application/json"},
                )
                response.raise_for_status()
                if len(response.content) > _H1_PROGRAM_MAX_RESPONSE_BYTES:
                    raise ValueError("HackerOne program response exceeds the size limit")
                body = response.json()
        except httpx.HTTPStatusError as exc:
            raise ValueError(
                f"HackerOne program API returned HTTP {exc.response.status_code}"
            ) from exc
        except ValueError:
            raise
        except Exception as exc:
            logger.error("HackerOne program API request failed for '%s'", handle)
            raise ValueError("HackerOne program API request failed") from exc

        # The published example wraps the object in ``data``; the current
        # Hacker API also returns the program object directly at top level.
        item = body.get("data", body) if isinstance(body, dict) else None
        attrs = item.get("attributes") if isinstance(item, dict) else None
        if not isinstance(item, dict) or item.get("type") != "program" or not isinstance(attrs, dict):
            raise ValueError("HackerOne program response is incomplete")
        policy = attrs.get("policy")
        submission_state = attrs.get("submission_state")
        if (
            attrs.get("handle") != handle
            or not isinstance(policy, str)
            or not policy.strip()
            or len(policy) > _H1_POLICY_MAX_CHARS
            or not isinstance(submission_state, str)
            or not submission_state.strip()
        ):
            raise ValueError("HackerOne program conduct fields are incomplete")
        digest = hashlib.sha256(json.dumps(
            {
                "handle": handle,
                "policy": policy,
                "submission_state": submission_state,
            },
            sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")).hexdigest()
        return H1ProgramSnapshot(handle, policy, submission_state, digest)

    def fetch_scope_exclusions_via_api(
        self, handle: str
    ) -> H1ScopeExclusionsSnapshot:
        """Fetch the complete unpaginated report-category exclusion list.

        This endpoint does not define network scope. A nonempty list is review
        material, and an unexpected pagination shape fails closed.
        """

        auth = self._api_credentials()
        if not isinstance(handle, str) or not handle.strip():
            raise ValueError("HackerOne program handle is required")
        handle = handle.strip()
        url = (
            f"{H1_API_BASE}/hackers/programs/"
            f"{quote(handle, safe='')}/scope_exclusions"
        )
        try:
            with create_sync_client(timeout=httpx.Timeout(_H1_TIMEOUT)) as client:
                response = SyncEgressBroker(
                    client, same_origin_authorizer(H1_API_BASE),
                ).get(url, auth=auth, headers={"Accept": "application/json"})
                response.raise_for_status()
                if len(response.content) > _H1_EXCLUSIONS_MAX_RESPONSE_BYTES:
                    raise ValueError("HackerOne scope exclusions exceed the size limit")
                body = response.json()
        except httpx.HTTPStatusError as exc:
            raise ValueError(
                f"HackerOne scope exclusions API returned HTTP {exc.response.status_code}"
            ) from exc
        except ValueError:
            raise
        except Exception as exc:
            logger.error("HackerOne scope exclusions API request failed for '%s'", handle)
            raise ValueError("HackerOne scope exclusions API request failed") from exc

        if (
            not isinstance(body, dict)
            or set(body) - {"data", "links"}
            or not isinstance(body.get("data"), list)
            or len(body["data"]) > _H1_EXCLUSIONS_MAX_ITEMS
            or ("links" in body and (
                not isinstance(body["links"], dict)
                or any(value is not None for value in body["links"].values())
            ))
        ):
            raise ValueError("HackerOne scope exclusions are incomplete")
        allowed_attributes = {"category", "details", "created_at", "updated_at"}
        limits = {"category": 256, "details": 8192,
                  "created_at": 64, "updated_at": 64}
        exclusions: list[H1ScopeExclusion] = []
        seen_ids: set[str] = set()
        for item in body["data"]:
            if not isinstance(item, dict) or set(item) != {"id", "type", "attributes"}:
                raise ValueError("HackerOne scope exclusion item is incomplete")
            exclusion_id = item["id"]
            attrs = item["attributes"]
            if (
                not isinstance(exclusion_id, str)
                or not 1 <= len(exclusion_id) <= 128
                or exclusion_id in seen_ids
                or item["type"] != "scope-exclusion"
                or not isinstance(attrs, dict)
                or set(attrs) - allowed_attributes
                or any(
                    value is not None
                    and (not isinstance(value, str) or len(value) > limits[name])
                    for name, value in attrs.items()
                )
            ):
                raise ValueError("HackerOne scope exclusion item is incomplete")
            seen_ids.add(exclusion_id)
            exclusions.append(H1ScopeExclusion(
                exclusion_id, attrs.get("category"), attrs.get("details"),
                attrs.get("created_at"), attrs.get("updated_at"),
            ))
        ordered = tuple(sorted(exclusions, key=lambda item: item.exclusion_id))
        digest = hashlib.sha256(json.dumps({
            "handle": handle,
            "exclusions": [item.__dict__ for item in ordered],
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        return H1ScopeExclusionsSnapshot(handle, ordered, digest)

    def fetch_via_api(
        self, handle: str, *, minimum_request_interval: float = 0.0,
    ) -> H1ScopeDTO:
        """Fetch the complete paginated structured scope from HackerOne.

        Uses the HackerOne API v1 with HTTP Basic Auth.
        Requires api_username (API identifier) and api_token.

        See: https://api.hackerone.com/hacker-resources/#get-structured-scopes
        """
        auth = self._api_credentials()
        if (
            type(minimum_request_interval) not in {int, float}
            or not 0 <= minimum_request_interval <= 60
        ):
            raise ValueError("HackerOne scope request interval is invalid")
        if not isinstance(handle, str) or not handle.strip():
            raise ValueError("HackerOne program handle is required")

        handle = handle.strip()
        url = (
            f"{H1_API_BASE}/hackers/programs/"
            f"{quote(handle, safe='')}/structured_scopes"
        )
        dto = H1ScopeDTO(handle=handle)
        seen_ids: set[str] = set()
        expected_last_page: Optional[int] = None
        unlinked_pagination = False

        def page_number(link: str, *, name: str) -> int:
            if not isinstance(link, str) or not link:
                raise ValueError(f"HackerOne scope pagination has invalid {name} link")
            parsed = urlsplit(link)
            if parsed.netloc and not same_origin_authorizer(H1_API_BASE)(link):
                raise ValueError(f"HackerOne scope pagination has off-origin {name} link")
            if parsed.path and parsed.path != urlsplit(url).path:
                raise ValueError(f"HackerOne scope pagination has wrong {name} path")
            query = parse_qs(parsed.query, keep_blank_values=True)
            numbers = query.get("page[number]")
            if numbers is None or len(numbers) != 1:
                raise ValueError(f"HackerOne scope pagination has invalid {name} page")
            sizes = query.get("page[size]")
            if sizes is not None and sizes != [str(_H1_SCOPE_PAGE_SIZE)]:
                raise ValueError(f"HackerOne scope pagination has invalid {name} size")
            try:
                number = int(numbers[0])
            except ValueError as exc:
                raise ValueError(
                    f"HackerOne scope pagination has invalid {name} page"
                ) from exc
            if number < 1 or number > _H1_SCOPE_MAX_PAGES:
                raise ValueError("HackerOne scope exceeds the bounded page limit")
            return number

        try:
            with create_sync_client(timeout=httpx.Timeout(_H1_TIMEOUT)) as client:
                broker = SyncEgressBroker(
                    client,
                    same_origin_authorizer(H1_API_BASE),
                )
                for page in range(1, _H1_SCOPE_MAX_PAGES + 1):
                    if minimum_request_interval:
                        remaining = self._scope_request_not_before - time.monotonic()
                        if remaining > 0:
                            time.sleep(remaining)
                        self._scope_request_not_before = (
                            time.monotonic() + minimum_request_interval
                        )
                    resp = broker.get(
                        url,
                        auth=auth,
                        params={
                            "page[number]": page,
                            "page[size]": _H1_SCOPE_PAGE_SIZE,
                        },
                        headers={"Accept": "application/json"},
                    )
                    resp.raise_for_status()
                    body = resp.json()
                    if not isinstance(body, dict) or not isinstance(body.get("data"), list):
                        raise ValueError("HackerOne structured scope response is incomplete")
                    scope_data = body["data"]
                    if len(scope_data) > _H1_SCOPE_PAGE_SIZE:
                        raise ValueError("HackerOne scope exceeds the page size limit")
                    links = body.get("links")
                    if not isinstance(links, dict):
                        raise ValueError("HackerOne scope pagination is incomplete")
                    if not links:
                        # Current Hacker API responses use ``links: {}`` even
                        # when page[number] is explicit. Probe the following
                        # page and accept only an empty terminal response.
                        if expected_last_page is not None:
                            raise ValueError("HackerOne scope pagination changed mid-fetch")
                        unlinked_pagination = True
                        if not scope_data:
                            break
                        if page == _H1_SCOPE_MAX_PAGES:
                            raise ValueError("HackerOne scope exceeds the bounded page limit")
                        last_page = None
                    else:
                        if unlinked_pagination or not links.get("last"):
                            raise ValueError("HackerOne scope pagination is incomplete")
                        last_page = page_number(links["last"], name="last")
                        if expected_last_page is None:
                            expected_last_page = last_page
                        if last_page != expected_last_page or page > last_page:
                            raise ValueError("HackerOne scope pagination changed mid-fetch")
                        next_link = links.get("next")
                        if page < last_page:
                            if page_number(next_link, name="next") != page + 1:
                                raise ValueError("HackerOne scope pagination skipped a page")
                            if not scope_data:
                                raise ValueError("HackerOne scope pagination has an empty page")
                        elif next_link is not None:
                            raise ValueError("HackerOne scope pagination extends past its last page")

                    for scope_item in scope_data:
                        if not isinstance(scope_item, dict):
                            raise ValueError("HackerOne structured scope item is invalid")
                        scope_id = scope_item.get("id")
                        attrs = scope_item.get("attributes")
                        if (
                            not isinstance(scope_id, (str, int))
                            or not str(scope_id)
                            or str(scope_id) in seen_ids
                            or not isinstance(attrs, dict)
                        ):
                            raise ValueError("HackerOne structured scope item is incomplete")
                        seen_ids.add(str(scope_id))
                        identifier = attrs.get("asset_identifier")
                        asset_type = attrs.get("asset_type")
                        eligible_for_submission = attrs.get("eligible_for_submission")
                        eligible_for_bounty = attrs.get("eligible_for_bounty")
                        instruction = attrs.get("instruction")
                        if (
                            not isinstance(identifier, str) or not identifier.strip()
                            or not isinstance(asset_type, str) or not asset_type.strip()
                            or type(eligible_for_submission) is not bool
                            or type(eligible_for_bounty) is not bool
                            or (instruction is not None and not isinstance(instruction, str))
                        ):
                            raise ValueError("HackerOne structured scope fields are incomplete")
                        element = H1ScopeElement(
                            asset_identifier=identifier,
                            asset_type=asset_type,
                            eligible_for_bounty=eligible_for_bounty,
                            instruction=instruction,
                        )
                        if eligible_for_submission:
                            dto.in_scope.append(element)
                        else:
                            dto.out_of_scope.append(element)
                    if len(seen_ids) > _H1_SCOPE_MAX_ASSETS:
                        raise ValueError("HackerOne scope exceeds the asset limit")
                    if last_page is not None and page == last_page:
                        break
        except httpx.HTTPStatusError as exc:
            logger.error(
                "HackerOne scope API returned %d for program '%s' (response body redacted)",
                exc.response.status_code, handle,
            )
            raise ValueError(
                f"HackerOne API error for '{handle}': HTTP {exc.response.status_code}"
            ) from exc
        except ValueError:
            raise
        except Exception as exc:
            logger.error("HackerOne scope API request failed for '%s' (details redacted)", handle)
            raise ValueError("HackerOne scope API request failed") from exc

        logger.info(
            "HackerOne API: fetched %d in-scope, %d out-of-scope for '%s'",
            len(dto.in_scope), len(dto.out_of_scope), handle,
        )
        return dto

    def fetch_via_html(self, handle: str) -> H1ScopeDTO:
        """Fetch scope via HTML scraping (brittle, use as last resort).

        Scrapes the public program page for scope information.
        This is fragile and may break if HackerOne changes their HTML structure.
        """
        program_url = f"{H1_PROGRAM_URL}/{handle}"
        dto = H1ScopeDTO(handle=handle)

        try:
            with create_sync_client(
                timeout=httpx.Timeout(_H1_TIMEOUT),
                headers={"User-Agent": "SentinelForge/1.0"},
            ) as client:
                resp = SyncEgressBroker(
                    client,
                    same_origin_authorizer(H1_PROGRAM_URL),
                ).get(program_url)
                resp.raise_for_status()
                html = resp.text
        except Exception as exc:
            logger.error("HackerOne HTML fetch failed for '%s': %s", handle, exc)
            raise ValueError(f"HackerOne HTML fetch failed: {exc}") from exc

        # Try to extract embedded JSON data (HackerOne embeds scope in script tags)
        json_data = self._extract_embedded_json(html)
        if json_data:
            scopes = self._extract_scopes_from_json(json_data)
            for scope in scopes:
                identifier = scope.get("asset_identifier", "")
                if not identifier:
                    continue
                element = H1ScopeElement(
                    asset_identifier=identifier,
                    asset_type=scope.get("asset_type", "URL"),
                    eligible_for_bounty=scope.get("eligible_for_bounty", False),
                    instruction=scope.get("instruction", ""),
                )
                if scope.get("eligible_for_submission", True):
                    dto.in_scope.append(element)
                else:
                    dto.out_of_scope.append(element)

        # Fallback: try to parse scope from visible HTML tables
        if not dto.in_scope and not dto.out_of_scope:
            dto = self._parse_scope_from_html(html, handle, dto)

        logger.info(
            "HackerOne HTML: scraped %d in-scope, %d out-of-scope for '%s'",
            len(dto.in_scope), len(dto.out_of_scope), handle,
        )
        return dto

    def load_from_file(self, path: str) -> H1ScopeDTO:
        """Parse an exported JSON scope file into the normalized DTO."""
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)

        dto = H1ScopeDTO(handle=data.get("handle", "unknown"))

        for item in data.get("in_scope", []):
            dto.in_scope.append(H1ScopeElement(
                asset_identifier=item.get("asset_identifier", ""),
                asset_type=item.get("asset_type", "URL"),
                eligible_for_bounty=item.get("eligible_for_bounty", False),
                instruction=item.get("instruction", "")
            ))

        for item in data.get("out_of_scope", []):
            dto.out_of_scope.append(H1ScopeElement(
                asset_identifier=item.get("asset_identifier", ""),
                asset_type=item.get("asset_type", "URL"),
                eligible_for_bounty=item.get("eligible_for_bounty", False),
                instruction=item.get("instruction", "")
            ))

        return dto

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_flat_policy(
        data: Dict[str, Any], handle: str, dto: H1ScopeDTO
    ) -> H1ScopeDTO:
        """Parse scope from flat policy format (some API responses)."""
        attrs = data.get("attributes", {})
        policy = attrs.get("policy") or ""

        # Very basic regex extraction of domains/URLs from policy text
        url_pattern = re.compile(r"https?://[\w\-.]+(?:/[\w\-./?=&%]*)?", re.I)

        for match in url_pattern.finditer(policy):
            dto.in_scope.append(H1ScopeElement(
                asset_identifier=match.group(0),
                asset_type="URL",
                eligible_for_bounty=True,
                instruction=None,
            ))

        return dto

    @staticmethod
    def _extract_embedded_json(html: str) -> Optional[Dict]:
        """Try to extract JSON data embedded in script tags."""
        # HackerOne often embeds program data in __NEXT_DATA__ or similar
        patterns = [
            re.compile(r'<script\s+id="__NEXT_DATA__"[^>]*>(.*?)</script>', re.S),
            re.compile(r'window\.__APOLLO_STATE__\s*=\s*({.*?});', re.S),
        ]
        for pattern in patterns:
            match = pattern.search(html)
            if match:
                try:
                    return json.loads(match.group(1))
                except json.JSONDecodeError:
                    continue
        return None

    @staticmethod
    def _extract_scopes_from_json(data: Dict) -> List[Dict]:
        """Recursively find scope objects in embedded JSON."""
        scopes: List[Dict] = []

        def walk(obj: Any, depth: int = 0) -> None:
            if depth > 10:
                return
            if isinstance(obj, dict):
                if "asset_identifier" in obj and "asset_type" in obj:
                    scopes.append(obj)
                for v in obj.values():
                    walk(v, depth + 1)
            elif isinstance(obj, list):
                for item in obj:
                    walk(item, depth + 1)

        walk(data)
        return scopes

    @staticmethod
    def _parse_scope_from_html(
        html: str, handle: str, dto: H1ScopeDTO
    ) -> H1ScopeDTO:
        """Last-resort: extract scope targets from visible HTML content."""
        # Look for common scope table patterns
        scope_section = re.search(
            r"(?:in.scope|assets.in.scope)(.*?)(?:out.of.scope|$)",
            html, re.I | re.S,
        )
        if scope_section:
            text = scope_section.group(1)
            # Extract URLs and domains
            for match in re.finditer(r"https?://[\w\-.]+(?:/[\w\-./?=&%]*)?", text):
                dto.in_scope.append(H1ScopeElement(
                    asset_identifier=match.group(0),
                    asset_type="URL",
                    eligible_for_bounty=True,
                    instruction=None,
                ))
            for match in re.finditer(r"\*\.[\w\-.]+", text):
                dto.in_scope.append(H1ScopeElement(
                    asset_identifier=match.group(0),
                    asset_type="WILDCARD",
                    eligible_for_bounty=True,
                    instruction=None,
                ))

        return dto


def parse_to_registry(
    dto: H1ScopeDTO, registry: ScopeRegistry, *, native_origin_urls: bool = False,
) -> H1ScopeSnapshot:
    """
    Translates the normalized HackerOne DTO into the engine's strict ScopeRegistry.
    """
    if native_origin_urls:
        # Import here because the strict HTTP compiler consumes H1ScopeDTO.
        from .h1_path_scope import host_only_url_origin

    def _determine_asset_type(h1_type: str, identifier: str) -> Optional[AssetType]:
        """Only explicit network asset types may grant HTTP scope."""

        kind = h1_type.strip().upper()
        if kind == "CIDR":
            try:
                ipaddress.ip_network(identifier, strict=False)
            except ValueError:
                return None
            return AssetType.CIDR
        if kind == "IPADDRESS":
            try:
                ipaddress.ip_address(identifier)
            except ValueError:
                return None
            return AssetType.DOMAIN
        if kind == "WILDCARD":
            return AssetType.WILDCARD if identifier.startswith("*.") else None
        if kind == "DOMAIN":
            try:
                parsed = urlsplit(f"https://{identifier}")
                invalid = (
                    not parsed.hostname or parsed.netloc != identifier
                    or parsed.path or parsed.query or parsed.fragment
                    or parsed.username is not None or parsed.password is not None
                    or parsed.port is not None or "*" in identifier
                )
            except ValueError:
                invalid = True
            if invalid:
                return None
            return AssetType.DOMAIN
        if kind == "URL":
            # Only reviewed active native capture may treat a pathless or
            # explicit-root URL as its exact HTTP origin. Other callers keep
            # the URL/path boundary.
            if native_origin_urls and host_only_url_origin(identifier) is not None:
                return AssetType.ORIGIN
            return AssetType.URL if "://" in identifier or "/" not in identifier else AssetType.PATH
        return None

    bound_assets: List[H1BoundAsset] = []
    for elements, decision in (
        (dto.in_scope, ScopeDecision.ALLOW),
        (dto.out_of_scope, ScopeDecision.DENY),
    ):
        for element in elements:
            if not element.asset_identifier:
                continue
            asset_type = _determine_asset_type(element.asset_type, element.asset_identifier)
            rule = None
            if asset_type is not None:
                rule_target = element.asset_identifier
                if element.asset_type.strip().upper() == "IPADDRESS" and ":" in rule_target:
                    rule_target = f"[{rule_target}]"
                if asset_type is AssetType.ORIGIN and native_origin_urls:
                    rule_target = host_only_url_origin(rule_target)
                rule = ScopeRule(
                    asset_type=asset_type,
                    target=rule_target,
                    decision=decision,
                )
                registry.add_rule(rule)
            bound_assets.append(H1BoundAsset(
                rule_id=rule.id if rule is not None else None,
                asset_identifier=element.asset_identifier,
                source_asset_type=element.asset_type,
                asset_type=asset_type,
                in_scope=decision == ScopeDecision.ALLOW,
                eligible_for_bounty=bool(element.eligible_for_bounty),
                instruction=element.instruction,
            ))
    material = [
        {
            "asset_identifier": asset.asset_identifier,
            "source_asset_type": asset.source_asset_type,
            "asset_type": asset.asset_type.value if asset.asset_type is not None else None,
            "in_scope": asset.in_scope,
            "eligible_for_bounty": asset.eligible_for_bounty,
            "instruction": asset.instruction or "",
        }
        for asset in bound_assets
    ]
    digest = hashlib.sha256(json.dumps(
        {"handle": dto.handle, "assets": sorted(
            material,
            key=lambda item: (
                item["asset_identifier"], item["source_asset_type"],
                item["asset_type"],
                item["in_scope"], item["eligible_for_bounty"],
                item["instruction"],
            ),
        )},
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")).hexdigest()
    return H1ScopeSnapshot(dto.handle, tuple(bound_assets), digest)
