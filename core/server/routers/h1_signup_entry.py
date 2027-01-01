"""Bounded reviewed H1 signup-entry reads for account acquisition."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Literal
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from core.base.scope import canonical_origin
from core.base.exceptions import ScopePolicyViolationError
from core.behavior.normalize import stable_hash
from core.bounty.h1_active_admission import (
    H1ActiveAdmission, H1ActiveAdmissionError, H1ActiveSnapshot,
    fetch_h1_active_snapshot,
)
from core.bounty.h1_attribution import required_per_request_header
from core.bounty.h1_client import HackerOneClient
from core.bounty.h1_request_pacing import H1RequestPacer
from core.bounty.h1_native_resources import (
    MAX_NATIVE_RESOURCES, authorize_native_resource_manifest,
    exact_native_page_url, exact_native_resource_url, native_page_scope_url,
    native_resource_manifest_digest,
    review_native_resource_manifest, validate_native_resource_manifest,
)
from core.foundry.authorization import AuthorizationDenied, get_envelope
from core.foundry.driver_native import GhostNativeDriver
from core.net.egress import SyncEgressBroker
from core.net.http_factory import create_async_client, create_sync_client
from core.server.routers.auth import verify_sensitive_token


router = APIRouter(tags=["foundry"])
# Server-rendered account pages can include sizable inline application data.
# Bound decoded bytes while allowing ordinary modern signup/login documents.
_BODY_LIMIT = 2 * 1024 * 1024
_MAX_REDIRECTS = 2
_SAFE_PATH = re.compile(
    r"/(?:signup|sign-up|register|registration|create-account|login|sign-in|auth)"
    r"(?:/[A-Za-z-]{1,24})?/?\Z",
    re.I,
)
_HEADER_FORMAT = re.compile(
    r"X-Bug-Bounty\s*:\s*HackerOne-(?:<username>|username)(?![A-Za-z0-9_-])",
    re.I,
)
_POLICY_URL = re.compile(r"https?://[^\s<>`]+", re.I)
_ROOT_REGISTRATION = re.compile(
    r"\bregister all (?:test )?accounts using your "
    r"<username>\+[a-z0-9_-]{1,24}@wearehackerone\.com\b",
)
_ACCOUNT_LIMIT = re.compile(
    r"\b(?:no more than|up to|maximum of) ([1-3]) (?:test )?accounts\b",
)
_POLICY_NAMED = "policy_named_signup_url"
_SCOPE_ROOT = "scope_admitted_origin_root"
_ROOT_DISCOVERY = "scope_root_discovery_only"
_DOCUMENTED_DISCOVERY = "scope_documented_entry_discovery_only"
_RESOURCE_DISCOVERY = "scope_resource_discovery_only"
_DISCOVERY_MODES = frozenset({_ROOT_DISCOVERY, _DOCUMENTED_DISCOVERY, _RESOURCE_DISCOVERY})
_OBSERVED_SIGNUP = "observed_signup_candidate"
_SIGNUP_PATH = re.compile(
    r"/(?:signup|sign-up|register|registration|create-account)"
    r"(?:/[A-Za-z-]{1,24})?/?\Z", re.I,
)
_OBSERVATION_TTL = 15 * 60
_MAX_OBSERVATIONS = 16
_MAX_NATIVE_DECLARATIONS = 512
_USERNAME = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
_LOCK = asyncio.Lock()
_PACERS: dict[str, H1RequestPacer] = {}


class SignupEntryReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    h1_program_handle: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]*$", max_length=128)
    target_url: str = Field(min_length=8, max_length=2048)
    discovery_only: bool = Field(default=False, strict=True)
    resource_discovery_only: bool = Field(default=False, strict=True)
    source_observation_ref: str | None = Field(
        default=None, pattern=r"^h1_signup_entry_observation:[0-9a-f]{64}$",
    )


class SignupEntryObserveRequest(SignupEntryReviewRequest):
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    review_ref: str = Field(pattern=r"^h1_signup_entry_review:[0-9a-f]{64}$")


class NativeResourceSelection(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    url: str = Field(min_length=8, max_length=2048)
    resource_type: str = Field(pattern=r"^(script|style-sheet|image|font)$")
    top_page_url: str = Field(min_length=8, max_length=2048)
    permission_basis: Literal["h1_scope", "observed_page_dependency"] = "h1_scope"


class SignupResourceReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    h1_program_handle: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]*$", max_length=128)
    source_observation_ref: str = Field(pattern=r"^h1_signup_entry_observation:[0-9a-f]{64}$")
    resources: list[NativeResourceSelection] = Field(min_length=1, max_length=MAX_NATIVE_RESOURCES)
    additional_context_observation_refs: list[str] = Field(default_factory=list, max_length=7)


class SignupModuleObserveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    h1_program_handle: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]*$", max_length=128)
    source_observation_ref: str = Field(pattern=r"^h1_signup_entry_observation:[0-9a-f]{64}$")
    native_resource_manifest: dict[str, Any]
    native_resource_manifest_digest: str = Field(pattern=r"^h1_native_resource_sha256:[0-9a-f]{64}$")
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


@dataclass(frozen=True)
class _EntryObservation:
    handle: str
    origin: str
    researcher_identity: str
    review_digest: str
    eligible_signup_urls: tuple[str, ...]
    source_url: str | None
    document_sha256: str
    resource_candidates: tuple[tuple[str, str, str], ...]
    deferred_resource_candidates: tuple[tuple[str, str, str], ...]
    source_kind: str
    review_ref: str
    source_provenance_json: str | None
    module_import_map_present: bool | None
    observed_at: float


_OBSERVATIONS: dict[str, _EntryObservation] = {}


def _purge_observations() -> None:
    now = time.monotonic()
    for ref, observation in tuple(_OBSERVATIONS.items()):
        if observation.observed_at + _OBSERVATION_TTL <= now:
            del _OBSERVATIONS[ref]


def _observed_signup_matches(
    req: SignupEntryReviewRequest, snapshot: H1ActiveSnapshot, username: str,
) -> bool:
    observation = _OBSERVATIONS.get(req.source_observation_ref or "")
    return bool(
        observation is not None
        and observation.observed_at + _OBSERVATION_TTL > time.monotonic()
        and observation.handle == req.h1_program_handle
        and observation.origin == snapshot.target_origin
        and observation.researcher_identity == username
        and observation.review_digest == snapshot.review_digest
        and req.target_url in observation.eligible_signup_urls
    )


class _EntryLinks(HTMLParser):
    def __init__(self, base_url: str, admission: H1ActiveAdmission) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.admission = admission
        self.candidates: list[tuple[str, str]] = []
        self.eligible_signup_urls: list[str] = []
        self.resource_declarations: list[tuple[str, str]] = []
        self.base_href: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # Duplicate attributes have browser-specific first/last-value behavior;
        # they cannot establish an exact resource declaration for review.
        if len({name for name, _ in attrs}) != len(attrs):
            return
        values = dict(attrs)
        if tag == "base" and self.base_href is None:
            self.base_href = values.get("href")
        resource_type = None
        resource_url = None
        if tag == "script":
            resource_type, resource_url = "script", values.get("src")
        elif tag == "img":
            resource_type, resource_url = "image", values.get("src")
        elif tag == "link":
            rel = (values.get("rel") or "").lower().split()
            if "stylesheet" in rel:
                resource_type = "style-sheet"
            elif "preload" in rel or "modulepreload" in rel:
                resource_type = {
                    "script": "script", "style": "style-sheet",
                    "image": "image", "font": "font",
                }.get(values.get("as") or ("script" if "modulepreload" in rel else ""))
            resource_url = values.get("href")
        if (
            resource_type is not None and isinstance(resource_url, str)
            and len(self.resource_declarations) < 128
        ):
            self.resource_declarations.append((resource_url, resource_type))
        raw = values.get("action") if tag == "form" else (
            values.get("href") if tag == "a" else None
        )
        if isinstance(raw, str):
            if len(self.candidates) < 64:
                self.candidates.append((tag, raw))
            # The complete HTML is already bounded by _BODY_LIMIT. Retain signup
            # links separately so unrelated navigation and a preceding form
            # or query-bearing link cannot crowd out an exact signup link.
            if tag == "a" and len(self.eligible_signup_urls) < 8:
                candidate, changed = _safe_candidate(self.base_url, raw, self.admission)
                if (
                    candidate is not None and not changed
                    and _SIGNUP_PATH.fullmatch(urlsplit(candidate).path)
                    and candidate not in self.eligible_signup_urls
                ):
                    self.eligible_signup_urls.append(candidate)


    def resource_candidates(self) -> list[dict[str, str]]:
        """Retain exact static declarations; scope eligibility is a later review."""

        try:
            source = exact_native_resource_url(self.base_url)
            base = exact_native_resource_url(urljoin(source, self.base_href)) if self.base_href else source
        except ValueError:
            return []
        resources: list[dict[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for raw, kind in self.resource_declarations:
            try:
                if not raw or not raw.isascii() or len(raw) > 2048:
                    continue
                url = exact_native_resource_url(urljoin(base, raw))
            except ValueError:
                continue
            if canonical_origin(url) == canonical_origin(source) or (url, kind) in seen:
                continue
            seen.add((url, kind))
            resources.append({"url": url, "resource_type": kind, "top_page_url": source})
            if len(resources) == _MAX_NATIVE_DECLARATIONS:
                break
        return resources


def _safe_target_url(url: str) -> str:
    if any(character.isspace() or ord(character) < 32 for character in url):
        raise ValueError("h1_signup_entry_url_invalid")
    try:
        parts = urlsplit(url)
        origin = canonical_origin(url)
    except ValueError as exc:
        raise ValueError("h1_signup_entry_url_invalid") from exc
    if (
        origin is None or origin.scheme != "https"
        or parts.username is not None or parts.password is not None
        or parts.query or parts.fragment
        or not parts.path.startswith("/") or "//" in parts.path
        or any(character in parts.path for character in ("%", ";", "\\"))
        or any(segment in {".", ".."} for segment in parts.path.split("/"))
    ):
        raise ValueError("h1_signup_entry_url_invalid")
    return origin.as_url()


def _policy_names_signup_url(policy: str, url: str) -> bool:
    for match in re.finditer(re.escape(url), policy, flags=re.I):
        around = policy[max(0, match.start() - 160):match.end() + 160].lower()
        if re.search(r"sign[ -]?up|register|registration|staging access", around):
            return True
    return False


def _policy_names_any_signup_url(policy: str) -> bool:
    return any(
        _policy_names_signup_url(policy, match.group(0).rstrip(".,;"))
        for match in _POLICY_URL.finditer(policy)
    )


def _policy_permits_root_registration(policy: str) -> bool:
    normalized = " ".join(
        policy.casefold().replace("\\", "").replace("`", "")
        .replace("*", "").split()
    )
    return bool(
        _ROOT_REGISTRATION.search(normalized)
        and _ACCOUNT_LIMIT.search(normalized)
        and not _policy_names_any_signup_url(policy)
    )


def _documented_entry_url(snapshot: H1ActiveSnapshot, url: str) -> bool:
    """Require an exact URL in current conduct or an eligible asset's text."""

    sources = [snapshot.program.policy] + [
        item.instruction for item in snapshot.dto.in_scope
        if item.eligible_for_bounty and isinstance(item.instruction, str)
    ]
    return any(
        match.group(0).rstrip(".,;)]}'\"") == url
        for source in sources for match in _POLICY_URL.finditer(source)
    )


def _review_context(req: SignupEntryReviewRequest) -> tuple[
    H1ActiveSnapshot, str, str, str, str, str,
]:
    target_scope_url = native_page_scope_url(req.target_url) if req.resource_discovery_only else req.target_url
    origin = (
        canonical_origin(target_scope_url).as_url() if req.resource_discovery_only
        else _safe_target_url(req.target_url)
    )
    client = HackerOneClient()
    username = client.credential_username()
    if _USERNAME.fullmatch(username) is None:
        raise ValueError("h1_signup_entry_researcher_invalid")
    snapshot = fetch_h1_active_snapshot(
        client, handle=req.h1_program_handle, target_url=target_scope_url,
    )
    if snapshot.target_origin != origin:
        raise ValueError("h1_signup_entry_policy_url_unavailable")
    policy = snapshot.program.policy
    if req.resource_discovery_only:
        if req.discovery_only or req.source_observation_ref is not None:
            raise ValueError("h1_signup_resource_discovery_entry_invalid")
        # The operator may inspect static dependencies on one exact admitted
        # page without inferring either registration permission or a signup URL.
        review_mode = _RESOURCE_DISCOVERY
    elif req.discovery_only:
        if req.source_observation_ref is not None:
            raise ValueError("h1_signup_entry_discovery_entry_invalid")
        if req.target_url == origin + "/":
            review_mode = _ROOT_DISCOVERY
        elif _documented_entry_url(snapshot, req.target_url):
            review_mode = _DOCUMENTED_DISCOVERY
        else:
            raise ValueError("h1_signup_entry_discovery_entry_invalid")
        # This is an explicitly reviewed entry read, not an inference that
        # registration is permitted. Account submission still needs its own
        # reviewed recipe and separately signed signup envelope.
    elif req.source_observation_ref is not None:
        if (
            not _observed_signup_matches(req, snapshot, username)
            or _policy_names_any_signup_url(policy)
            and not _policy_names_signup_url(policy, req.target_url)
        ):
            raise ValueError("h1_signup_entry_observed_candidate_unavailable")
        review_mode = _OBSERVED_SIGNUP
    elif _policy_names_signup_url(policy, req.target_url):
        review_mode = _POLICY_NAMED
    elif (
        req.target_url == origin + "/"
        and _policy_permits_root_registration(policy)
    ):
        review_mode = _SCOPE_ROOT
    else:
        raise ValueError("h1_signup_entry_policy_url_unavailable")
    if "x-bug-bounty" in policy.casefold():
        if _HEADER_FORMAT.search(policy) is None:
            raise ValueError("h1_signup_entry_attribution_format_unmodeled")
        header_name = "X-Bug-Bounty"
        header_value = f"HackerOne-{username}"
    else:
        header_name = "X-HackerOne-Research"
        header_value = username
    review_material = {
        "handle": req.h1_program_handle,
        "target_url": req.target_url,
        "review_digest": snapshot.review_digest,
        "researcher_identity": username,
        "attribution_header": header_name,
        "attribution_value": header_value,
    }
    if review_mode != _POLICY_NAMED:
        review_material["review_mode"] = review_mode
    if req.source_observation_ref is not None:
        review_material["source_observation_ref"] = req.source_observation_ref
    review_ref = stable_hash("h1_signup_entry_review", review_material)
    return snapshot, username, header_name, header_value, review_ref, review_mode


def _workflow(review_ref: str) -> str:
    return "h1_signup_entry_observation_v1:" + review_ref.rsplit(":", 1)[1]


def _authorize_observation(
    req: SignupEntryObserveRequest, snapshot: H1ActiveSnapshot,
    username: str, review_ref: str, review_mode: str,
    *, require_zero_accounts: bool = False,
) -> H1ActiveAdmission:
    envelope = get_envelope(req.envelope_id)
    workflow = _workflow(review_ref)
    if (
        req.review_ref != review_ref
        or envelope is None
        or envelope.researcher_identity != username
        or envelope.target_handle != req.h1_program_handle
        or envelope.authorized_origins != [snapshot.target_origin]
        or envelope.allowed_workflows != [workflow]
        or review_ref not in envelope.authorization_basis.split()
        or snapshot.required_basis_marker not in envelope.authorization_basis.split()
        or envelope.provisioned_persona_ids_by_origin
        or envelope.signup_persona_ids_by_origin
        or envelope.signup_recipe_ids_by_origin
        or envelope.signup_recipe_ids_by_origin_and_persona
        or envelope.h1_capture_urls_by_origin_and_persona
        or (require_zero_accounts or review_mode == _RESOURCE_DISCOVERY)
        and envelope.max_accounts_per_service != 0
    ):
        raise ValueError("h1_signup_entry_envelope_invalid")
    envelope.authorize_action(target_origin=snapshot.target_origin, workflow=workflow)
    admission = snapshot.admit(envelope)
    target_scope_url = native_page_scope_url(req.target_url) if review_mode == _RESOURCE_DISCOVERY else req.target_url
    if not admission.allows(target_scope_url):
        raise ValueError("h1_signup_entry_path_outside_scope")
    return admission


def _retain_observation(
    snapshot: H1ActiveSnapshot, username: str, review_ref: str,
    observed: dict[str, object], *, source_kind: str = "http_entry",
    source_provenance: dict[str, Any] | None = None,
) -> str:
    """Store a bounded receipt while the route lock is held."""

    eligible_signup_urls = observed["eligible_signup_urls"]
    material = {
        "review_ref": review_ref, "source_kind": source_kind,
        "document_sha256": observed["document_sha256"],
        "eligible_signup_urls": eligible_signup_urls,
        "source_url": observed["source_url"],
        "resource_candidates": observed["resource_candidates"],
    }
    if source_provenance is not None:
        material["source_provenance"] = source_provenance
    if "module_import_map_present" in observed:
        material["module_import_map_present"] = observed["module_import_map_present"]
    observation_ref = stable_hash("h1_signup_entry_observation", material)
    _purge_observations()
    if observation_ref not in _OBSERVATIONS and len(_OBSERVATIONS) >= _MAX_OBSERVATIONS:
        oldest = min(_OBSERVATIONS, key=lambda ref: _OBSERVATIONS[ref].observed_at)
        del _OBSERVATIONS[oldest]
    _OBSERVATIONS[observation_ref] = _EntryObservation(
        handle=snapshot.handle, origin=snapshot.target_origin,
        researcher_identity=username, review_digest=snapshot.review_digest,
        eligible_signup_urls=tuple(eligible_signup_urls),
        source_url=observed["source_url"], document_sha256=observed["document_sha256"],
        resource_candidates=tuple(
            (item["url"], item["resource_type"], item["top_page_url"])
            for item in observed["resource_candidates"]
        ),
        deferred_resource_candidates=tuple(
            (item["url"], item["resource_type"], item["top_page_url"])
            for item in observed["resource_candidates"] if item.get("deferred") is True
        ),
        source_kind=source_kind,
        review_ref=review_ref,
        source_provenance_json=json.dumps(source_provenance, sort_keys=True)
        if source_provenance is not None else None,
        module_import_map_present=observed.get("module_import_map_present"),
        observed_at=time.monotonic(),
    )
    observed["resource_candidates"] = [
        {**item, "scope_eligible": snapshot.allows_native_resource(item["url"])}
        for item in observed["resource_candidates"]
    ]
    return observation_ref


def _safe_candidate(
    base: str, raw: str, admission: H1ActiveAdmission,
) -> tuple[str | None, bool]:
    if not raw or len(raw) > 2048 or any(ord(character) < 32 for character in raw):
        return None, False
    try:
        parts = urlsplit(urljoin(base, raw))
        candidate = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        if (
            parts.username is not None or parts.password is not None
            or canonical_origin(candidate) != canonical_origin(base)
            or not (parts.path == "/" or _SAFE_PATH.fullmatch(parts.path))
            or any(character in parts.path for character in ("%", ";", "\\"))
            or not admission.allows(candidate)
        ):
            return None, False
    except ValueError:
        return None, False
    return candidate, bool(parts.query or parts.fragment)


def _admitted_redirect(
    base: str, raw: str, admission: H1ActiveAdmission,
) -> tuple[str | None, str]:
    """Admit the complete next hop while keeping its URL private."""

    if not raw or len(raw) > 2048 or any(
        character.isspace() or ord(character) < 32 for character in raw
    ):
        return None, "invalid_location"
    try:
        parts = urlsplit(urljoin(base, raw))
        candidate = urlunsplit((
            parts.scheme, parts.netloc, parts.path or "/", parts.query, "",
        ))
        if (
            parts.username is not None or parts.password is not None
            or parts.scheme != "https" or len(candidate) > 2048
        ):
            return None, "invalid_location"
        if canonical_origin(candidate) != canonical_origin(base):
            return None, "other_origin"
        if not admission.allows(candidate):
            return None, "outside_admitted_scope"
    except ValueError:
        return None, "invalid_location"
    return candidate, "admitted"


def _observe_entry(
    target_url: str, admission: H1ActiveAdmission,
    header_name: str, header_value: str,
) -> dict[str, object]:
    """Admit and pace at most three attributed, no-auto-follow GETs."""

    with create_sync_client(timeout=httpx.Timeout(20.0)) as transport:
        broker = SyncEgressBroker(transport, admission.allows, max_redirects=0)
        current_url = target_url
        visited = {current_url}
        result: dict[str, object] = {
            "target_requests_sent": 0,
            "redirects_followed": 0,
            "attribution_header": header_name,
            "candidate_urls": [],
        }
        for hop in range(_MAX_REDIRECTS + 1):
            if hop:
                # This runs in asyncio.to_thread while the route's lock is held.
                time.sleep(1.0)
            broker.admit(current_url)
            with transport.stream(
                "GET", current_url,
                headers={"Accept": "text/html", header_name: header_value},
                follow_redirects=False,
            ) as response:
                result["target_requests_sent"] = hop + 1
                result["response_status"] = response.status_code
                if hop == 0:
                    result["entry_response_status"] = response.status_code
                if response.status_code in {301, 302, 303, 307, 308}:
                    destination, disposition = _admitted_redirect(
                        current_url, response.headers.get("location", ""),
                        admission,
                    )
                    if destination is None:
                        result["observation_status"] = "redirect_refused"
                        result["redirect_disposition"] = disposition
                        return result
                    if hop == _MAX_REDIRECTS:
                        result["observation_status"] = "redirect_limit_reached"
                        result["redirect_disposition"] = "hop_limit"
                        return result
                    if destination in visited:
                        result["observation_status"] = "redirect_refused"
                        result["redirect_disposition"] = "cycle"
                        return result
                    visited.add(destination)
                    current_url = destination
                    result["redirects_followed"] = hop + 1
                    continue
                if (
                    response.status_code != 200
                    or "text/html" not in response.headers.get(
                        "content-type", "",
                    ).lower()
                ):
                    result["observation_status"] = "no_html_entry"
                    return result
                body = bytearray()
                for chunk in response.iter_bytes(chunk_size=4096):
                    if len(body) + len(chunk) > _BODY_LIMIT:
                        result["observation_status"] = "body_limit_refused"
                        return result
                    body.extend(chunk)
                links = _EntryLinks(current_url, admission)
                links.feed(body.decode("utf-8", errors="replace"))
                candidates: list[dict[str, object]] = []
                seen: set[str] = set()
                for source, raw in links.candidates:
                    candidate, had_query = _safe_candidate(
                        current_url, raw, admission,
                    )
                    if candidate is None or candidate in seen:
                        continue
                    seen.add(candidate)
                    candidates.append({
                        "source": "form" if source == "form" else "link",
                        "url": candidate,
                        "query_or_fragment_removed": had_query,
                    })
                    if len(candidates) >= 8:
                        break
                result["candidate_urls"] = candidates
                # Existing entry reads conceal opaque redirect locations and
                # their query tokens. Only an explicitly reviewed URL or a
                # query-free recognized account page may expose exact context
                # for a later resource review.
                source_parts = urlsplit(current_url)
                public_source = current_url == target_url or (
                    not source_parts.query
                    and _SAFE_PATH.fullmatch(source_parts.path) is not None
                )
                result["source_url"] = current_url if public_source else None
                result["resource_candidates"] = links.resource_candidates() if public_source else []
                result["eligible_signup_urls"] = links.eligible_signup_urls
                result["document_sha256"] = hashlib.sha256(body).hexdigest()
                result["document_bytes"] = len(body)
                result["observation_status"] = "html_entry_observed"
                return result
        raise AssertionError("bounded redirect loop exhausted")


@router.post("/h1-signup-entry/review")
async def review_h1_signup_entry_endpoint(
    req: SignupEntryReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, object]:
    try:
        snapshot, username, header_name, _, review_ref, review_mode = await asyncio.to_thread(
            _review_context, req,
        )
    except (H1ActiveAdmissionError, ValueError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    required_header = required_per_request_header(
        snapshot.program.policy, target_url=req.target_url,
    )
    return {
        "target_handle": snapshot.handle,
        "target_url": req.target_url,
        "target_origin": snapshot.target_origin,
        "researcher_identity": username,
        "review_marker": snapshot.required_basis_marker,
        "review_ref": review_ref,
        "review_mode": review_mode,
        "workflow": _workflow(review_ref),
        "attribution_header": header_name,
        "native_signup_supported": required_header is None and review_mode not in _DISCOVERY_MODES,
        "native_signup_unavailable_reason": (
            "entry_discovery_only" if review_mode in _DISCOVERY_MODES
            else "per_request_header_required" if required_header else None
        ),
        "recipe_authoring_supported": review_mode not in _DISCOVERY_MODES,
        "source_observation_ref": req.source_observation_ref,
        "report_hold": snapshot.report_hold,
    }


@router.post("/h1-signup-entry/observe")
async def observe_h1_signup_entry_endpoint(
    req: SignupEntryObserveRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, object]:
    async with _LOCK:
        pacer = _PACERS.setdefault(
            req.h1_program_handle, H1RequestPacer(minimum_interval_seconds=1.0),
        )
        try:
            snapshot, username, header_name, header_value, review_ref, review_mode = (
                await asyncio.to_thread(_review_context, req)
            )
            _safe_target_url(req.target_url)
            admission = _authorize_observation(
                req, snapshot, username, review_ref, review_mode,
            )
        except (H1ActiveAdmissionError, AuthorizationDenied, ValueError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        try:
            await pacer.before_request()
            observed = await asyncio.to_thread(
                _observe_entry, req.target_url, admission,
                header_name, header_value,
            )
        except ScopePolicyViolationError as exc:
            raise HTTPException(
                status_code=409, detail="h1_signup_entry_path_outside_scope",
            ) from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise HTTPException(
                status_code=502, detail="h1_signup_entry_observation_unavailable",
            ) from exc
        finally:
            # Reserve one quiet interval after the last possible hop before
            # another observation may start for this program.
            await pacer.before_request()
        observation_ref = None
        eligible_signup_urls: list[str] = []
        if observed.get("observation_status") == "html_entry_observed":
            if review_mode == _RESOURCE_DISCOVERY:
                # Resource inspection cannot mint a reusable signup-link
                # observation, even if the document contains a signup anchor.
                observed["eligible_signup_urls"] = []
            eligible_signup_urls = observed["eligible_signup_urls"]
            observation_ref = _retain_observation(
                snapshot, username, review_ref, observed,
            )
    return {
        "review_ref": review_ref, "review_mode": review_mode, **observed,
        "observation_ref": observation_ref,
        "eligible_signup_urls": eligible_signup_urls,
        "observation_expires_in_seconds": _OBSERVATION_TTL if observation_ref else None,
        "account_creation_authority": False,
    }


def _resource_shape_page_url(page_url: str) -> str:
    """Provide a resource-schema validation shim, never a page or scope URL.

    The caller first checks the real exact top-page binding, then restores that
    page after validating the static resource entries against the v1 shape.
    """

    return native_page_scope_url(page_url).partition("?")[0]


def _native_resource_snapshot(
    raw: object, req: SignupEntryReviewRequest, snapshot: H1ActiveSnapshot,
) -> dict[str, object]:
    if (
        type(raw) is not dict or set(raw) - {"module_import_map_present"} != {
            "source_url", "document_sha256", "document_bytes", "resource_candidates",
        }
        or raw["source_url"] != req.target_url
        or type(raw["document_sha256"]) is not str
        or re.fullmatch(r"[0-9a-f]{64}", raw["document_sha256"]) is None
        or type(raw["document_bytes"]) is not int
        or not 1 <= raw["document_bytes"] <= _BODY_LIMIT
        or type(raw["resource_candidates"]) is not list
        or len(raw["resource_candidates"]) > _MAX_NATIVE_DECLARATIONS
        or "module_import_map_present" in raw and type(raw["module_import_map_present"]) is not bool
    ):
        raise ValueError("h1_native_resource_snapshot_invalid")
    exact_native_page_url(raw["source_url"])
    resources = []
    if raw["resource_candidates"]:
        if any(type(item) is not dict or item.get("top_page_url") != raw["source_url"]
               for item in raw["resource_candidates"]):
            raise ValueError("h1_native_resource_snapshot_invalid")
        # Validate resource URLs/types with the existing strict v1 shape, while
        # preserving the observed page's exact local fragment in its receipt.
        scope_source = _resource_shape_page_url(raw["source_url"])
        resources = validate_native_resource_manifest({
            "schema_version": 1, "h1_program_handle": snapshot.handle,
            "target_origin": snapshot.target_origin,
            "h1_review_marker": snapshot.required_basis_marker,
            "source_url": scope_source, "document_sha256": raw["document_sha256"],
            "resources": [{**item, "top_page_url": scope_source} for item in raw["resource_candidates"]],
        })["resources"]
        resources = [{**item, "top_page_url": raw["source_url"]} for item in resources]
    return {
        "source_url": raw["source_url"], "document_sha256": raw["document_sha256"],
        "document_bytes": raw["document_bytes"], "resource_candidates": resources,
        "eligible_signup_urls": [], "candidate_urls": [],
        **({"module_import_map_present": raw["module_import_map_present"]}
           if "module_import_map_present" in raw else {}),
    }


@router.post("/h1-signup-entry/resources/observe-native")
async def observe_h1_native_resources_endpoint(
    req: SignupEntryObserveRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, object]:
    """Observe the real native representation without field or account actions."""

    async with _LOCK:
        try:
            snapshot, username, _, _, review_ref, review_mode = await asyncio.to_thread(
                _review_context, req,
            )
            if review_mode != _RESOURCE_DISCOVERY:
                raise ValueError("h1_native_resource_review_mode_invalid")
            _authorize_observation(
                req, snapshot, username, review_ref, review_mode, require_zero_accounts=True,
            )
            if required_per_request_header(snapshot.program.policy, target_url=req.target_url) is not None:
                raise ValueError("h1_native_per_request_attribution_unavailable")
        except (H1ActiveAdmissionError, AuthorizationDenied, ValueError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        pacer = _PACERS.setdefault(
            req.h1_program_handle, H1RequestPacer(minimum_interval_seconds=1.0),
        )
        await pacer.before_request()
        driver = None
        launch = asyncio.create_task(GhostNativeDriver.launch(headless=False))
        try:
            try:
                driver = await asyncio.shield(launch)
            except asyncio.CancelledError:
                # A cancelled caller must still recover the launched window so
                # the finally block can close it before propagating cancellation.
                driver = await launch
                raise
            await driver.restrict_to_origins([snapshot.target_origin], lockdown_mode=True)
            driver.set_h1_research_username(username)
            await driver.navigate(req.target_url)
            await driver.wait_for({"by": "css", "value": "body"}, 10.0)
            observed = _native_resource_snapshot(
                await driver.h1_page_resource_snapshot(req.target_url), req, snapshot,
            )
            observation_ref = _retain_observation(
                snapshot, username, review_ref, observed, source_kind="native_dom",
            )
            return {
                "review_ref": review_ref, "review_mode": review_mode, **observed,
                "observation_status": "native_resources_observed",
                "observation_ref": observation_ref,
                "observation_expires_in_seconds": _OBSERVATION_TTL,
                "account_creation_authority": False,
                "target_requests_sent": None, "navigation_count": 1,
                "request_count_kind": "native_main_navigation_only",
            }
        except (RuntimeError, ValueError, TimeoutError) as exc:
            raise HTTPException(status_code=502, detail="h1_native_resource_observation_unavailable") from exc
        finally:
            if driver is not None:
                closing = asyncio.create_task(driver.close())
                try:
                    await asyncio.shield(closing)
                except asyncio.CancelledError:
                    await closing
                    raise


def _module_observation_workflow(observation_ref: str, manifest_digest: str) -> str:
    digest = stable_hash("h1_native_module_observation", {
        "source_observation_ref": observation_ref,
        "native_resource_manifest_digest": manifest_digest,
    }).rsplit(":", 1)[1]
    return "h1_native_module_observation_v1:" + digest


@router.post("/h1-signup-entry/resources/observe-modules")
async def observe_h1_module_resources_endpoint(
    req: SignupModuleObserveRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, object]:
    """Read bounded module sources under separately signed resource authority."""

    from core.bounty.h1_module_resources import H1ModuleResourceError, observe_native_module_graph

    async with _LOCK:
        try:
            _purge_observations()
            observation = _OBSERVATIONS.get(req.source_observation_ref)
            if (
                observation is None or observation.handle != req.h1_program_handle
                or observation.source_url is None
                or observation.source_kind not in {"native_dom", "native_authenticated_dom", "native_module_graph"}
            ):
                raise ValueError("h1_native_module_observation_unavailable")
            if observation.module_import_map_present is not False:
                raise ValueError("h1_native_module_import_map_unsupported")
            client = HackerOneClient()
            username = client.credential_username()
            if username != observation.researcher_identity:
                raise ValueError("h1_native_module_observation_unavailable")
            snapshot = await asyncio.to_thread(
                fetch_h1_active_snapshot, client, handle=req.h1_program_handle,
                target_url=native_page_scope_url(observation.source_url),
            )
            if (
                snapshot.target_origin != observation.origin
                or snapshot.review_digest != observation.review_digest
                or observation.observed_at + _OBSERVATION_TTL <= time.monotonic()
            ):
                raise ValueError("h1_native_module_observation_unavailable")
            envelope = get_envelope(req.envelope_id)
            workflow = _module_observation_workflow(
                req.source_observation_ref, req.native_resource_manifest_digest,
            )
            if (
                envelope is None or envelope.researcher_identity != username
                or envelope.target_handle != req.h1_program_handle
                or envelope.authorized_origins != [snapshot.target_origin]
                or envelope.allowed_workflows != [workflow]
                or envelope.max_accounts_per_service != 0
                or req.source_observation_ref not in envelope.authorization_basis.split()
                or envelope.provisioned_persona_ids_by_origin
                or envelope.signup_persona_ids_by_origin
                or envelope.signup_recipe_ids_by_origin
                or envelope.signup_recipe_ids_by_origin_and_persona
                or envelope.h1_capture_urls_by_origin_and_persona
            ):
                raise ValueError("h1_native_module_envelope_invalid")
            envelope.authorize_action(target_origin=snapshot.target_origin, workflow=workflow)
            manifest = authorize_native_resource_manifest(req.native_resource_manifest, snapshot, envelope)
            if (
                native_resource_manifest_digest(manifest) != req.native_resource_manifest_digest
                or manifest["source_url"] != observation.source_url
                or manifest["document_sha256"] != observation.document_sha256
                or any(
                    (item["url"], item["resource_type"], item["top_page_url"])
                    not in observation.resource_candidates for item in manifest["resources"]
                )
                or not any(item["resource_type"] == "script" for item in manifest["resources"])
            ):
                raise ValueError("h1_native_module_manifest_binding_invalid")
        except (H1ActiveAdmissionError, AuthorizationDenied, ValueError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        pacer = _PACERS.setdefault(
            req.h1_program_handle, H1RequestPacer(minimum_interval_seconds=1.0),
        )
        def authorize_request() -> None:
            envelope.authorize_action(target_origin=snapshot.target_origin, workflow=workflow)

        try:
            async with create_async_client(
                timeout=httpx.Timeout(20.0), follow_redirects=False, trust_env=False,
            ) as transport:
                graph = await observe_native_module_graph(
                    manifest=manifest, snapshot=snapshot, researcher_username=username,
                    pacer=pacer, client=transport, authorize_request=authorize_request,
                )
            authorize_request()
            current = await asyncio.to_thread(
                fetch_h1_active_snapshot, client, handle=req.h1_program_handle,
                target_url=native_page_scope_url(observation.source_url),
            )
            if (
                current.target_origin != observation.origin
                or current.review_digest != observation.review_digest
                or observation.observed_at + _OBSERVATION_TTL <= time.monotonic()
            ):
                raise ValueError("h1_native_module_observation_changed")
            candidates = dict.fromkeys(observation.resource_candidates)
            for item in graph["resource_candidates"]:
                if canonical_origin(item["url"]).as_url() != snapshot.target_origin:
                    candidates[(item["url"], item["resource_type"], item["top_page_url"])] = None
            merged = validate_native_resource_manifest({
                "schema_version": 1, "h1_program_handle": snapshot.handle,
                "target_origin": snapshot.target_origin,
                "h1_review_marker": snapshot.required_basis_marker,
                "source_url": _resource_shape_page_url(observation.source_url),
                "document_sha256": observation.document_sha256,
                "resources": [
                    {"url": url, "resource_type": kind, "top_page_url": _resource_shape_page_url(page)}
                    for url, kind, page in candidates
                ],
            })["resources"]
            merged = [{**item, "top_page_url": observation.source_url} for item in merged]
            fetched_urls = {item["url"] for item in graph["module_sources"]}
            static_urls = {
                url for item in graph["module_sources"] for url in item["static_dependencies"]
            }
            deferred_urls = {
                url for item in graph["module_sources"] for url in item["deferred_dependencies"]
            } | {url for url, _, _ in observation.deferred_resource_candidates}
            deferred_urls -= fetched_urls | static_urls
            existing_startup_resources = set(observation.resource_candidates) - set(observation.deferred_resource_candidates)
            for item in merged:
                item["deferred"] = (
                    item["url"] in deferred_urls
                    and (item["url"], item["resource_type"], item["top_page_url"]) not in existing_startup_resources
                )
            provenance = {
                "source_observation_ref": req.source_observation_ref,
                "native_resource_manifest_digest": req.native_resource_manifest_digest,
                "graph_sha256": graph["graph_sha256"],
                "module_sources": graph["module_sources"],
                "unresolved_dynamic_imports": graph["unresolved_dynamic_imports"],
            }
            observed = {
                "source_url": observation.source_url,
                "document_sha256": observation.document_sha256,
                "resource_candidates": merged, "eligible_signup_urls": [], "candidate_urls": [],
                "module_import_map_present": False,
            }
            authorize_request()
            observation_ref = _retain_observation(
                current, username, observation.review_ref, observed,
                source_kind="native_module_graph", source_provenance=provenance,
            )
        except AuthorizationDenied as exc:
            raise HTTPException(status_code=409, detail="h1_native_module_authorization_expired_or_changed") from exc
        except H1ModuleResourceError as exc:
            return JSONResponse(status_code=502, content={
                "detail": str(exc), "module_diagnostic": exc.diagnostic,
            })
        except (H1ActiveAdmissionError, ValueError, RuntimeError, httpx.HTTPError) as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return {
            "review_ref": observation.review_ref, "review_mode": _RESOURCE_DISCOVERY, **observed,
            "observation_status": "native_module_resources_observed",
            "observation_ref": observation_ref,
            "observation_expires_in_seconds": _OBSERVATION_TTL,
            "account_creation_authority": False,
            "target_requests_sent": graph["target_requests_sent"], "navigation_count": 0,
            "request_count_kind": "module_source_gets_only",
            "module_provenance": provenance, "module_bytes": graph["total_bytes"],
        }


@router.post("/h1-signup-entry/resources/review")
async def review_h1_signup_resources_endpoint(
    req: SignupResourceReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, object]:
    """Review selected declarations without granting traffic or account actions."""

    async with _LOCK:
        try:
            _purge_observations()
            observation = _OBSERVATIONS.get(req.source_observation_ref)
            if (
                observation is None or observation.handle != req.h1_program_handle
                or observation.source_url is None
            ):
                raise ValueError("h1_native_resource_observation_unavailable")
            client = HackerOneClient()
            username = client.credential_username()
            if username != observation.researcher_identity:
                raise ValueError("h1_native_resource_observation_unavailable")
            snapshot = await asyncio.to_thread(
                fetch_h1_active_snapshot, client, handle=req.h1_program_handle,
                target_url=native_page_scope_url(observation.source_url),
            )
            if (
                snapshot.target_origin != observation.origin
                or snapshot.review_digest != observation.review_digest
                or observation.observed_at + _OBSERVATION_TTL <= time.monotonic()
                or any(
                    (item.url, item.resource_type, item.top_page_url)
                    not in observation.resource_candidates for item in req.resources
                )
            ):
                raise ValueError("h1_native_resource_observation_unavailable")
            has_page_dependency = any(
                item.permission_basis == "observed_page_dependency" for item in req.resources
            )
            if has_page_dependency and observation.source_kind not in {"native_dom", "native_authenticated_dom", "native_module_graph"}:
                raise ValueError("h1_native_resource_dependency_requires_native_observation")
            contexts = []
            if req.additional_context_observation_refs:
                if (
                    observation.source_kind not in {"native_dom", "native_authenticated_dom", "native_module_graph"}
                    or len(set(req.additional_context_observation_refs)) != len(req.additional_context_observation_refs)
                    or req.source_observation_ref in req.additional_context_observation_refs
                ):
                    raise ValueError("h1_native_resource_context_observation_unavailable")
                contexts.append({
                    "source_url": observation.source_url, "document_sha256": observation.document_sha256,
                })
                for reference in req.additional_context_observation_refs:
                    context = _OBSERVATIONS.get(reference)
                    if (
                        context is None or context.source_kind not in {"native_dom", "native_authenticated_dom"}
                        or context.handle != snapshot.handle or context.origin != snapshot.target_origin
                        or context.researcher_identity != username or context.review_digest != snapshot.review_digest
                        or context.source_url is None
                        or context.observed_at + _OBSERVATION_TTL <= time.monotonic()
                        or not snapshot.allows_native_resource(native_page_scope_url(context.source_url))
                    ):
                        raise ValueError("h1_native_resource_context_observation_unavailable")
                    contexts.append({
                        "source_url": context.source_url, "document_sha256": context.document_sha256,
                    })
            version = 3 if contexts else 2 if has_page_dependency else 1
            manifest = review_native_resource_manifest({
                "schema_version": version,
                "h1_program_handle": snapshot.handle,
                "target_origin": snapshot.target_origin,
                "h1_review_marker": snapshot.required_basis_marker,
                "source_url": observation.source_url,
                "document_sha256": observation.document_sha256,
                "resources": [
                    item.model_dump(exclude={"permission_basis"} if version == 1 else set())
                    for item in req.resources
                ],
                **({"page_contexts": contexts} if contexts else {}),
            }, snapshot)
        except (H1ActiveAdmissionError, ValueError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    digest = native_resource_manifest_digest(manifest)
    from core.server.routers.h1_module_collections import collection_workflow

    return {
        "native_resource_manifest": manifest,
        "native_resource_manifest_digest": digest,
        "review_marker": snapshot.required_basis_marker,
        "target_origin": snapshot.target_origin,
        "source_observation_ref": req.source_observation_ref,
        "additional_context_observation_refs": req.additional_context_observation_refs,
        "account_creation_authority": False,
        "module_observation_workflow": _module_observation_workflow(req.source_observation_ref, digest)
        if observation.source_kind in {"native_dom", "native_authenticated_dom", "native_module_graph"}
        and observation.module_import_map_present is False
        and any(item["resource_type"] == "script" for item in manifest["resources"]) else None,
        "module_collection_workflow": collection_workflow(req.source_observation_ref, digest)
        if observation.source_kind in {"native_dom", "native_authenticated_dom", "native_module_graph"}
        and observation.module_import_map_present is False
        and any(item["resource_type"] == "script" for item in manifest["resources"]) else None,
    }


__all__ = [
    "router", "SignupEntryReviewRequest", "SignupEntryObserveRequest",
    "review_h1_signup_entry_endpoint", "observe_h1_signup_entry_endpoint",
    "SignupResourceReviewRequest", "review_h1_signup_resources_endpoint",
    "observe_h1_native_resources_endpoint",
    "SignupModuleObserveRequest", "observe_h1_module_resources_endpoint",
]
