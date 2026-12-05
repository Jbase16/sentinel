"""Bounded reviewed H1 signup-entry reads for account acquisition."""

from __future__ import annotations

import asyncio
import re
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from fastapi import APIRouter, Depends, HTTPException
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
from core.foundry.authorization import AuthorizationDenied, get_envelope
from core.net.egress import SyncEgressBroker
from core.net.http_factory import create_sync_client
from core.server.routers.auth import verify_sensitive_token


router = APIRouter(tags=["foundry"])
_BODY_LIMIT = 128 * 1024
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
_USERNAME = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
_LOCK = asyncio.Lock()
_PACERS: dict[str, H1RequestPacer] = {}


class SignupEntryReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    h1_program_handle: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]*$", max_length=128)
    target_url: str = Field(min_length=8, max_length=2048)


class SignupEntryObserveRequest(SignupEntryReviewRequest):
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    review_ref: str = Field(pattern=r"^h1_signup_entry_review:[0-9a-f]{64}$")


class _EntryLinks(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.candidates: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if len(self.candidates) >= 64:
            return
        values = dict(attrs)
        raw = values.get("action") if tag == "form" else (
            values.get("href") if tag == "a" else None
        )
        if isinstance(raw, str):
            self.candidates.append((tag, raw))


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


def _review_context(req: SignupEntryReviewRequest) -> tuple[
    H1ActiveSnapshot, str, str, str, str, str,
]:
    origin = _safe_target_url(req.target_url)
    client = HackerOneClient()
    username = client.credential_username()
    if _USERNAME.fullmatch(username) is None:
        raise ValueError("h1_signup_entry_researcher_invalid")
    snapshot = fetch_h1_active_snapshot(
        client, handle=req.h1_program_handle, target_url=req.target_url,
    )
    if snapshot.target_origin != origin:
        raise ValueError("h1_signup_entry_policy_url_unavailable")
    policy = snapshot.program.policy
    if _policy_names_signup_url(policy, req.target_url):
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
    if review_mode == _SCOPE_ROOT:
        review_material["review_mode"] = review_mode
    review_ref = stable_hash("h1_signup_entry_review", review_material)
    return snapshot, username, header_name, header_value, review_ref, review_mode


def _workflow(review_ref: str) -> str:
    return "h1_signup_entry_observation_v1:" + review_ref.rsplit(":", 1)[1]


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
                links = _EntryLinks()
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
        "native_signup_supported": required_header is None,
        "native_signup_unavailable_reason": (
            "per_request_header_required" if required_header else None
        ),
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
            ):
                raise ValueError("h1_signup_entry_envelope_invalid")
            envelope.authorize_action(
                target_origin=snapshot.target_origin, workflow=workflow,
            )
            admission = snapshot.admit(envelope)
            if not admission.allows(req.target_url):
                raise ValueError("h1_signup_entry_path_outside_scope")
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
    return {"review_ref": review_ref, "review_mode": review_mode, **observed}


__all__ = [
    "router", "SignupEntryReviewRequest", "SignupEntryObserveRequest",
    "review_h1_signup_entry_endpoint", "observe_h1_signup_entry_endpoint",
]
