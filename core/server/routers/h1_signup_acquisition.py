"""Reviewed, single-page SMTP2GO account-acquisition observation."""

from __future__ import annotations

import asyncio
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.bounty.h1_client import HackerOneClient
from core.bounty.h1_request_pacing import H1RequestPacer
from core.foundry.authorization import AuthorizationDenied, get_envelope
from core.foundry.h1_signup_acquisition import (
    ORIGIN, PRICING_URL, WORKFLOW, H1SignupAcquisitionAdmission,
    H1SignupAcquisitionError, fetch_smtp2go_acquisition_review,
)
from core.foundry.vault import PersonaVault
from core.net.egress import SyncEgressBroker
from core.net.http_factory import create_sync_client
from core.server.routers.auth import verify_sensitive_token


router = APIRouter(tags=["foundry"])
_PACER = H1RequestPacer(minimum_interval_seconds=1.0)
_PROBE_LOCK = asyncio.Lock()
_SAFE_NEXT_PATH = re.compile(r"/(?:pricing|signup|sign-up|register|create-account)/?\Z", re.I)
_CANDIDATE_HOSTS = frozenset({
    "smtp2go.com", "www.smtp2go.com", "app.smtp2go.com",
})
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class SMTP2GOAcquisitionProbeRequest(BaseModel):
    envelope_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    persona_ids: tuple[str, str]


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            href = dict(attrs).get("href")
            if isinstance(href, str):
                self.hrefs.append(href)


def _safe_next_url(base: str, raw: str) -> tuple[str | None, bool]:
    """Strip query/fragment and refuse paths that may contain URL secrets."""

    if not isinstance(raw, str) or not raw or len(raw) > 2048 or any(
        ord(character) < 32 for character in raw
    ):
        return None, False
    try:
        parts = urlsplit(urljoin(base, raw))
        if (
            parts.scheme != "https"
            or parts.hostname not in _CANDIDATE_HOSTS
            or parts.username is not None
            or parts.password is not None
            or parts.port not in (None, 443)
            or _SAFE_NEXT_PATH.fullmatch(parts.path or "/") is None
        ):
            return None, False
    except ValueError:
        return None, False
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", "")), bool(
        parts.query or parts.fragment
    )


def _observe_pricing_page(
    admission: H1SignupAcquisitionAdmission, username: str,
) -> dict[str, object]:
    """Send one exact GET. No redirect or discovered link is followed."""

    admission.reserve_once()
    with create_sync_client(timeout=httpx.Timeout(20.0)) as transport:
        response = SyncEgressBroker(
            transport, admission.allows, max_redirects=0,
        ).get(
            PRICING_URL,
            headers={
                "Accept": "text/html",
                "X-HackerOne-Research": username,
            },
            follow_redirects=False,
        )
    result: dict[str, object] = {
        "target_url": PRICING_URL,
        "target_requests_sent": 1,
        "response_status": response.status_code,
    }
    if response.status_code in _REDIRECT_STATUSES:
        raw_location = response.headers.get("location")
        next_url, stripped = _safe_next_url(PRICING_URL, raw_location or "")
        result.update({
            "next_url": next_url,
            "next_url_had_query_or_fragment": stripped,
            "refusal": "smtp2go_acquisition_redirect_unreviewed",
        })
        return result
    if response.status_code == 200 and "text/html" in response.headers.get(
        "content-type", ""
    ).lower() and len(response.content) <= 256 * 1024:
        links = _Links()
        links.feed(response.text)
        for href in links.hrefs[:200]:
            next_url, stripped = _safe_next_url(PRICING_URL, href)
            if next_url is not None and urlsplit(next_url).path.rstrip("/") != "/pricing":
                result.update({
                    "signup_link_candidate": next_url,
                    "candidate_had_query_or_fragment": stripped,
                    "refusal": "smtp2go_acquisition_link_unreviewed",
                })
                return result
    result["refusal"] = "smtp2go_acquisition_signup_path_not_observed"
    return result


@router.get("/signup-acquisition/smtp2go/review")
async def review_smtp2go_acquisition_endpoint(
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, object]:
    """Give the operator current tokens to bind to a signed envelope."""

    try:
        review = await asyncio.to_thread(
            fetch_smtp2go_acquisition_review, HackerOneClient(),
        )
    except H1SignupAcquisitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "target_handle": "smtp2go",
        "target_url": PRICING_URL,
        "acquisition_origin": ORIGIN,
        "workflow": WORKFLOW,
        "researcher_identity": review.researcher_username,
        "expected_aliases": list(review.expected_aliases),
        "review_marker": review.required_basis_marker,
        "policy_marker": review.policy_basis_marker,
        "scope_digest": review.scope_digest,
        "exclusions_digest": review.exclusions_digest,
        "scan_scope_exception": False,
    }


@router.post("/signup-acquisition/smtp2go/probe")
async def probe_smtp2go_acquisition_endpoint(
    req: SMTP2GOAcquisitionProbeRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, object]:
    """Read only the policy-named pricing page under current signed review."""

    async with _PROBE_LOCK:
        await _PACER.before_request()
        # Re-read the persisted envelope, personas, and all H1 sources after
        # pacing so a changed policy or signature cannot reach the GET.
        try:
            review = await asyncio.to_thread(
                fetch_smtp2go_acquisition_review, HackerOneClient(),
            )
            envelope = get_envelope(req.envelope_id)
            vault = PersonaVault()
            personas = tuple(
                vault.get_persona(persona_id) for persona_id in req.persona_ids
            )
            if envelope is None or any(persona is None for persona in personas):
                raise H1SignupAcquisitionError("h1_signup_acquisition_binding_invalid")
            admission = review.admit(envelope, personas)
        except (H1SignupAcquisitionError, AuthorizationDenied) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        try:
            observed = await asyncio.to_thread(
                _observe_pricing_page, admission, review.researcher_username,
            )
        except H1SignupAcquisitionError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise HTTPException(
                status_code=502, detail="smtp2go_acquisition_probe_unavailable",
            ) from exc
    return {
        "review_marker": review.required_basis_marker,
        **observed,
    }


__all__ = [
    "router", "SMTP2GOAcquisitionProbeRequest",
    "review_smtp2go_acquisition_endpoint",
    "probe_smtp2go_acquisition_endpoint",
]
