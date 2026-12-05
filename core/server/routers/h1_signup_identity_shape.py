"""Bounded response-shape probe for a pending, reviewed H1 signup session.

This reveals only structural email-field paths. It never verifies an account
or returns target response values.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from core.base.scope import canonical_origin
from core.behavior.native_account_binding import _json_email
from core.behavior.normalize import stable_hash
from core.bounty.h1_active_admission import H1ActiveAdmissionError
from core.bounty.h1_attribution import required_per_request_header
from core.cortex.execution_policy import CandidateAction, ExecutionPolicy, PolicyExecutor
from core.foundry.authorization import AuthorizationDenied, get_envelope
from core.foundry.signup import SignupJobState
from core.safety.proof_budget import ProofBudget
from core.safety.provenance import ProvenanceSink, body_hash
from core.server.routers.auth import verify_sensitive_token
from core.server.routers.driver import (
    DriverUnavailable, PersonaWindowUnavailable,
    persona_session_binding,
)
from core.server.routers.h1_signup_verification import (
    _PACERS, _pending_job, _review,
)
from core.bounty.h1_request_pacing import H1RequestPacer
from core.wraith.bola_replay import ReplayRequest, SNDReplayTransport


router = APIRouter(tags=["foundry"])
_WORKFLOW_PREFIX = "h1_identity_shape_probe_v1:"
_LOCK = asyncio.Lock()
_SAFE_KEY = re.compile(r"[A-Za-z_][A-Za-z_0-9]{0,39}\Z")
_EMAIL_KEYS = frozenset({
    "email", "emailaddress", "useremail", "accountemail", "primaryemail",
})
_SAFE_PATH_SEGMENT = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")
_DOPPLER_CONFIG_ASSIGNMENT = re.compile(r"\b(?:window\.)?DOPPLER_CONFIG\s*=\s*")


class IdentityShapeReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identity_url: str = Field(min_length=8, max_length=2048)


class IdentityShapeProbeRequest(IdentityShapeReviewRequest):
    probe_ref: str = Field(pattern=r"^h1_identity_shape_probe:[0-9a-f]{64}$")
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


def _context(job_id: str, identity_url: str) -> tuple[Any, Any, Any, str, str]:
    job = _pending_job(job_id)
    if job.state is not SignupJobState.UNVERIFIED or job.h1_recovery:
        raise ValueError("H1 identity shape requires unverified signup")
    profile_ref, current, persona, username = _review(
        job, identity_url=identity_url, email_pointer="/email",
        auth_mode="cookie_only",
    )
    if (
        current.target_origin != job.h1_target_origin
        or required_per_request_header(
            current.program.policy, target_url=identity_url,
        ) is not None
    ):
        raise ValueError("H1 identity shape requires same-origin native attribution")
    probe_ref = stable_hash("h1_identity_shape_probe", {
        "job_id": job.job_id,
        "attempt_id": job.h1_attempt_id,
        "pending_window_id": job.pending_window_id,
        "native_session_id": job.native_session_id,
        "identity_url": identity_url,
        "verification_profile_ref": profile_ref,
        "review_marker": current.required_basis_marker,
    })
    return job, current, persona, username, probe_ref


def _email_field_paths(body: str) -> tuple[str, list[str]]:
    try:
        parsed = json.loads(body)
    except (TypeError, ValueError):
        return "invalid_json", []
    if not isinstance(parsed, (dict, list)):
        return "json_scalar", []
    paths: list[str] = []
    visited = 0

    def walk(value: Any, segments: tuple[str, ...]) -> None:
        nonlocal visited
        if visited >= 256 or len(segments) > 6 or len(paths) >= 16:
            return
        visited += 1
        if isinstance(value, dict):
            for key, child in value.items():
                if not isinstance(key, str) or _SAFE_KEY.fullmatch(key) is None:
                    continue
                path = (*segments, key)
                if (
                    key.replace("_", "").casefold() in _EMAIL_KEYS
                    and isinstance(child, str)
                    and len(child) <= 320
                ):
                    pointer = "/" + "/".join(path)
                    if pointer not in paths:
                        paths.append(pointer)
                    if len(paths) >= 16:
                        return
                elif isinstance(child, (dict, list)):
                    walk(child, path)
        elif isinstance(value, list):
            for child in value[:8]:
                if isinstance(child, (dict, list)):
                    walk(child, (*segments, "*"))

    walk(parsed, ())
    return ("json_object" if isinstance(parsed, dict) else "json_array"), paths


def _email_literal_in(text: str, email: str) -> bool:
    """Match one complete literal address, not a substring of another one."""

    escaped = re.escape(email.strip())
    return bool(re.search(
        rf"(?<![A-Za-z0-9._%+@-]){escaped}(?![A-Za-z0-9._%+@-])",
        text, flags=re.IGNORECASE,
    ))


def _inline_config_email_paths(scripts: list[str], email: str) -> list[str]:
    """Parse only literal JSON assigned to a known page config object."""

    paths: list[str] = []
    decoder = json.JSONDecoder()
    for script in scripts[:16]:
        for match in list(_DOPPLER_CONFIG_ASSIGNMENT.finditer(script))[:4]:
            try:
                value, _ = decoder.raw_decode(script[match.end():].lstrip())
            except (TypeError, ValueError):
                continue
            if not isinstance(value, dict):
                continue
            material = json.dumps(value)
            _, found = _email_field_paths(material)
            for path in found:
                if "*" in path or not hmac.compare_digest(
                    (_json_email(material, path) or "").strip().casefold(),
                    email.strip().casefold(),
                ):
                    continue
                prefixed = "/DOPPLER_CONFIG" + path
                if prefixed not in paths:
                    paths.append(prefixed)
                if len(paths) >= 16:
                    return paths
    return paths


def _script_path(raw: str, page_url: str, origin: str) -> str | None:
    if not raw or len(raw) > 2048 or any(ord(char) < 32 for char in raw):
        return None
    try:
        url = urljoin(page_url, raw)
        parts = urlsplit(url)
        if (
            canonical_origin(url) is None
            or canonical_origin(url).as_url() != origin
            or parts.scheme != "https"
            or parts.username is not None or parts.password is not None
            or not parts.path.endswith(".js")
            or not parts.path.startswith("/")
        ):
            return None
        segments = parts.path.split("/")[1:]
        if (
            not segments or len(segments) > 8
            or any(_SAFE_PATH_SEGMENT.fullmatch(part) is None for part in segments)
        ):
            return None
        return "/" + "/".join(
            "{opaque}" if len(part) >= 48 or re.fullmatch(r"[0-9a-fA-F]{32,}", part)
            else part for part in segments
        )
    except ValueError:
        return None


class _HTMLShapeParser(HTMLParser):
    def __init__(self, *, page_url: str, origin: str) -> None:
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.origin = origin
        self.in_script = False
        self.in_style = False
        self.inline_script = False
        self.text_parts: list[str] = []
        self.script_parts: list[str] = []
        self.script_paths: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script":
            self.in_script = True
            source = next((value for name, value in attrs if name == "src"), None)
            self.inline_script = source is None
            if source is not None:
                path = _script_path(source, self.page_url, self.origin)
                if path is not None and path not in self.script_paths and len(self.script_paths) < 16:
                    self.script_paths.append(path)
        elif tag == "style":
            self.in_style = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self.in_script = False
            self.inline_script = False
        elif tag == "style":
            self.in_style = False

    def handle_data(self, data: str) -> None:
        if self.in_script:
            if self.inline_script:
                self.script_parts.append(data)
        elif not self.in_style:
            self.text_parts.append(data)


def _html_shape(body: str, *, email: str, page_url: str, origin: str) -> dict[str, Any]:
    parser = _HTMLShapeParser(page_url=page_url, origin=origin)
    parser.feed(body)
    parser.close()
    return {
        "exact_email_literal_in_html_text": _email_literal_in(
            " ".join(parser.text_parts), email,
        ),
        "exact_email_literal_in_inline_script": _email_literal_in(
            " ".join(parser.script_parts), email,
        ),
        "inline_config_email_paths": _inline_config_email_paths(
            parser.script_parts, email,
        ),
        "same_origin_script_paths": parser.script_paths,
    }


@router.post("/signup/{job_id}/identity-shape-review")
async def review_h1_signup_identity_shape(
    job_id: str, req: IdentityShapeReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    try:
        job, current, _persona, username, probe_ref = _context(
            job_id, req.identity_url,
        )
    except (H1ActiveAdmissionError, ValueError) as exc:
        raise HTTPException(status_code=409, detail="h1_identity_shape_review_unavailable") from exc
    return {
        "probe_ref": probe_ref,
        "workflow": _WORKFLOW_PREFIX + probe_ref,
        "review_marker": current.required_basis_marker,
        "target_origin": current.target_origin,
        "target_handle": job.h1_target_handle,
        "researcher_identity": username,
        "identity_url": req.identity_url,
        "account_verified": False,
    }


@router.post("/signup/{job_id}/identity-shape-probe")
async def probe_h1_signup_identity_shape(
    job_id: str, req: IdentityShapeProbeRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    async with _LOCK:
        try:
            job, current, persona, username, probe_ref = _context(
                job_id, req.identity_url,
            )
            envelope = get_envelope(req.envelope_id)
            workflow = _WORKFLOW_PREFIX + probe_ref
            if (
                req.probe_ref != probe_ref
                or envelope is None
                or envelope.envelope_id == job.envelope_id
                or envelope.researcher_identity != username
                or envelope.target_handle != job.h1_target_handle
                or envelope.authorized_origins != [current.target_origin]
                or envelope.allowed_workflows != [workflow]
                or envelope.max_accounts_per_service != 0
                or envelope.provisioned_persona_ids_by_origin
                or envelope.signup_persona_ids_by_origin
                or envelope.signup_recipe_ids_by_origin
                or envelope.signup_recipe_ids_by_origin_and_persona
                or envelope.h1_capture_urls_by_origin_and_persona
                or current.required_basis_marker not in envelope.authorization_basis.split()
                or probe_ref not in envelope.authorization_basis.split()
            ):
                raise ValueError("H1 identity shape envelope invalid")
            envelope.authorize_action(
                target_origin=current.target_origin, workflow=workflow,
            )
            admission = current.admit(envelope)
            if not admission.allows(req.identity_url):
                raise ValueError("H1 identity shape path outside scope")
            before = await persona_session_binding(job.pending_window_id or "")
            if (
                before.session_id != job.native_session_id
                or canonical_origin(before.current_url) is None
                or canonical_origin(before.current_url).as_url()
                != job.h1_target_origin
            ):
                raise ValueError("H1 identity shape native binding changed")
        except (H1ActiveAdmissionError, AuthorizationDenied, ValueError,
                DriverUnavailable, PersonaWindowUnavailable) as exc:
            raise HTTPException(status_code=409, detail="h1_identity_shape_admission_unavailable") from exc

        def allowed(url: str) -> bool:
            return url == req.identity_url and admission.allows(url)

        transport = SNDReplayTransport(scope_filter=allowed)
        pacer = _PACERS.setdefault(
            job.h1_target_handle or "",
            H1RequestPacer(minimum_interval_seconds=1.0),
        )
        response = None

        async def raw_send(method: str, url: str, body: Any, **kw: Any) -> tuple[int, Any]:
            nonlocal response
            await pacer.before_request()
            native = await transport.send_bound(
                job.pending_window_id or "", job.native_session_id or "",
                ReplayRequest(
                    method=method, url=url, body=body,
                    headers=kw.get("headers", {}),
                    max_response_chars=32768,
                    redirect_mode="manual",
                ),
                identity_verification=True,
            )
            if native.auth_mode != "cookie_only":
                raise ValueError("H1 identity shape native auth mode changed")
            response = native.response
            return response.status, response.body

        provenance = ProvenanceSink()
        provenance.record_context(
            target=current.target_origin, proof_mode="bounty_safe",
            policy_digest=current.review_digest,
        )
        executor = PolicyExecutor(
            raw_send,
            ExecutionPolicy(
                "bounty_safe", scope_filter=allowed,
                budget=ProofBudget(
                    max_total_requests=1, max_requests_per_endpoint=1,
                    max_cross_object_reads=0, max_privilege_mutations=0,
                    max_creates=0, allow_delete=False,
                    allow_real_user_data_access=False,
                ),
            ),
            provenance,
        )
        try:
            await executor.send_action(
                CandidateAction(
                    "GET", req.identity_url,
                    actor_persona_id=job.persona_id,
                    target_owner_persona_id=job.persona_id,
                    target_is_researcher_owned=True,
                    expected_side_effect="none",
                    proof_goal="h1_identity_response_shape",
                ),
                headers={
                    "X-HackerOne-Research": username,
                    "X-Requested-With": "XMLHttpRequest",
                    "Accept": "application/json",
                },
            )
            after = await persona_session_binding(job.pending_window_id or "")
            if (
                response is None
                or response.body_truncated
                or not isinstance(response.body, str)
                or len(response.body) > 32768
                or after.session_id != before.session_id
                or after.current_url != before.current_url
                or job.state is not SignupJobState.UNVERIFIED
            ):
                raise ValueError("H1 identity shape result changed")
        except Exception as exc:
            raise HTTPException(status_code=409, detail="h1_identity_shape_probe_unavailable") from exc
        content_type = next((value for key, value in response.headers.items()
                             if key.casefold() == "content-type"), "")
        media_type = content_type.split(";", 1)[0].strip().casefold()
        json_format, paths = (
            _email_field_paths(response.body)
            if media_type == "application/json"
            else ("non_json", [])
        )
        html_shape = (
            _html_shape(
                response.body, email=persona.email,
                page_url=req.identity_url, origin=current.target_origin,
            )
            if media_type == "text/html"
            else None
        )
        return {
            "probe_ref": probe_ref,
            "status": response.status,
            "content_type": (
                media_type if media_type in {"application/json", "text/html"}
                else "other"
            ),
            "response_format": "html_document" if html_shape is not None else json_format,
            "email_like_paths": paths,
            "html_shape": html_shape,
            "body_hash": body_hash(response.body),
            "provenance_root": provenance.root(),
            "target_requests_sent": 1,
            "account_verified": False,
        }
