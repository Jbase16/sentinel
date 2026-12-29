"""One separately authorized confirmation of an owned pending Airtable email.

This is account setup, not scan proof or independent account verification.
The original pending native window and signup recipe remain unchanged.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field

from core.base.scope import canonical_origin
from core.behavior.normalize import stable_hash
from core.bounty.h1_active_admission import fetch_h1_active_snapshot
from core.bounty.h1_attribution import required_per_request_header
from core.bounty.h1_client import HackerOneClient
from core.bounty.h1_request_pacing import H1RequestPacer
from core.foundry.authorization import get_envelope
from core.foundry.h1_airtable_identity import (
    MAX_AIRTABLE_IDENTITY_BYTES, airtable_confirmation_bootstrap, airtable_hydration_identity,
)
from core.foundry.h1_pending_signup_receipt import load_pending_h1_receipt
from core.foundry.recipe_store import load_recipe
from core.foundry.signup import SignupJobState, get_orchestrator
from core.foundry.vault import _vault_dir
from core.server.routers.auth import verify_sensitive_token
from core.server.routers.driver import persona_session_binding
from core.server.routers.h1_signup_verification import _AIRTABLE_EMAIL_POINTER, _pending_job, _review
from core.wraith.bola_replay import ReplayRequest, SNDReplayTransport


class _ConfirmationRoute(APIRoute):
    """Keep mail tokens out of FastAPI's request-validation response."""

    def get_route_handler(self):
        handler = super().get_route_handler()

        async def redacted_handler(request: Request):
            try:
                return await handler(request)
            except RequestValidationError as exc:
                raise HTTPException(status_code=422, detail="h1_email_confirmation_request_invalid") from exc

        return redacted_handler


router = APIRouter(tags=["foundry"], route_class=_ConfirmationRoute)
_ORIGIN = "https://staging.airtable.com"
_IDENTITY_URL = _ORIGIN + "/"
_ENDPOINT = _ORIGIN + "/auth/verifyEmail"
_CONFIRMATION_URL = re.compile(
    r"https://staging\.airtable\.com/auth/verifyEmail/(usr[A-Za-z0-9]{14})/([0-9a-f]{64})\Z"
)
_ID = re.compile(r"[0-9a-f]{32}\Z")
_WORKFLOW = "h1_owned_email_confirmation_v1:"
_PACERS: dict[str, H1RequestPacer] = {}
_SOURCE_CONTRACT = {
    "entrypoint_sha256": "7a8484dc782e54d1bcecfaa96a5abb78ff3f1d63da6bdc976589291f3d27ac1f",
    "request_helper_sha256": "ff9b95cadda42636c86433cd1dce9fd11a569b5d9dded5113afe000247b07c26",
}


class EmailConfirmationReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    confirmation_url: str = Field(repr=False, min_length=8, max_length=2048)


class EmailConfirmationRequest(EmailConfirmationReviewRequest):
    profile_ref: str = Field(pattern=r"^h1_email_confirmation_profile:[0-9a-f]{64}$")
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _confirmation_store() -> Path:
    root = _vault_dir().parent / "h1_email_confirmation"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("confirmation_store_invalid")
    return root


def _claim_path(job_id: str, envelope_id: str) -> Path:
    if _ID.fullmatch(job_id) is None or _ID.fullmatch(envelope_id) is None:
        raise ValueError("confirmation_claim_identifier_invalid")
    return _confirmation_store() / f"job-{job_id}-envelope-{envelope_id}.claim"


def _claim_dispatch(job_id: str, envelope_id: str, profile_ref: str) -> None:
    path = _claim_path(job_id, envelope_id)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump({"job_id": job_id, "envelope_id": envelope_id, "profile_ref": profile_ref}, stream)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _save_receipt(*, job_id: str, envelope_id: str, profile_ref: str,
                  outcome: str, records: list[dict[str, Any]]) -> str:
    material = {
        "version": 1, "job_id": job_id, "envelope_id": envelope_id,
        "profile_ref": profile_ref, "outcome": outcome, "records": records,
        "source_contract": _SOURCE_CONTRACT, "account_verified": False,
        "created_at": time.time(),
    }
    receipt_id = stable_hash("h1_email_confirmation_receipt", material)
    path = _confirmation_store() / (receipt_id.rsplit(":", 1)[1] + ".json")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump({"receipt_id": receipt_id, **material}, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    return receipt_id


async def _confirmation_context(job_id: str, confirmation_url: str):
    if _CONFIRMATION_URL.fullmatch(confirmation_url) is None:
        raise ValueError("confirmation_url_invalid")
    job = _pending_job(job_id)
    if (job.state is not SignupJobState.UNVERIFIED or job.h1_recovery
            or job.h1_target_handle != "airtable" or job.h1_target_origin != _ORIGIN):
        raise ValueError("confirmation_pending_job_invalid")
    receipt = load_pending_h1_receipt(job_id)
    if any(receipt[key] != value for key, value in {
        "job_id": job.job_id, "attempt_id": job.h1_attempt_id,
        "recipe_id": job.recipe_id, "persona_id": job.persona_id,
        "native_session_id": job.native_session_id, "pending_window_id": job.pending_window_id,
        "envelope_id": job.envelope_id,
    }.items()):
        raise ValueError("confirmation_original_attempt_changed")
    _, root, persona, username = await asyncio.to_thread(
        _review, job, identity_url=_IDENTITY_URL,
        email_pointer=_AIRTABLE_EMAIL_POINTER, auth_mode="airtable_hydration_cookie",
    )
    client = HackerOneClient()
    if client.credential_username() != username:
        raise ValueError("confirmation_researcher_changed")
    snapshots = [root]
    for url in (confirmation_url, _ENDPOINT):
        snapshot = await asyncio.to_thread(fetch_h1_active_snapshot, client,
            handle="airtable", target_url=url)
        if (snapshot.target_origin != _ORIGIN or snapshot.target_url != url
                or snapshot.required_basis_marker != root.required_basis_marker
                or not snapshot.allows_native_resource(url)):
            raise ValueError("confirmation_path_not_admitted")
        snapshots.append(snapshot)
    if any(required_per_request_header(item.program.policy, target_url=item.target_url) is not None
           for item in snapshots):
        raise ValueError("confirmation_attribution_unavailable")
    binding = await persona_session_binding(job.pending_window_id or "")
    recipe = load_recipe(job.recipe_id)
    if (recipe is None or binding.session_id != job.native_session_id
            or canonical_origin(binding.current_url) is None
            or canonical_origin(binding.current_url).as_url() != _ORIGIN
            or getattr(binding, "native_resource_manifest_digest", None)
            != recipe.provenance.get("native_resource_manifest_digest")):
        raise ValueError("confirmation_native_binding_changed")
    profile_ref = stable_hash("h1_email_confirmation_profile", {
        "job_id": job.job_id, "attempt_id": job.h1_attempt_id,
        "persona_id": job.persona_id, "persona_email_hash": job.h1_persona_email_hash,
        "recipe_id": job.recipe_id, "recipe_token": job.h1_recipe_token,
        "original_envelope_id": job.envelope_id,
        "original_envelope_signature": job.h1_envelope_signature,
        "pending_window_id": job.pending_window_id, "native_session_id": job.native_session_id,
        "native_resource_manifest_digest": getattr(binding, "native_resource_manifest_digest", None),
        "confirmation_url_sha256": _hash(confirmation_url),
        "review_marker": root.required_basis_marker,
        "identity_url": _IDENTITY_URL, "confirmation_endpoint": _ENDPOINT,
        "method": "POST", "body_fields": ["userId", "verificationToken", "_csrf"],
        "headers": {"Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest",
                    "X-HackerOne-Research": username},
        "maximum_requests": 3, "maximum_owned_confirmation_posts": 1,
        "redirects": False, "source_contract": _SOURCE_CONTRACT,
    })
    return job, persona, username, snapshots, binding, profile_ref


@router.post("/signup/{job_id}/email-confirmation-review")
async def review_airtable_email_confirmation_endpoint(
    job_id: str, req: EmailConfirmationReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    try:
        job, _, username, snapshots, _, profile_ref = await _confirmation_context(job_id, req.confirmation_url)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=409, detail="h1_email_confirmation_review_unavailable") from exc
    return {
        "profile_ref": profile_ref, "workflow": _WORKFLOW + profile_ref.rsplit(":", 1)[1],
        "review_marker": snapshots[0].required_basis_marker, "target_origin": _ORIGIN,
        "target_handle": "airtable", "researcher_identity": username,
        "persona_id": job.persona_id, "pending_window_id": job.pending_window_id,
        "confirmation_endpoint": _ENDPOINT,
    }


def _unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("ambiguous_confirmation_response")
        value[key] = item
    return value


def _reject_json_constant(_value):
    raise ValueError("invalid_confirmation_response_json")


@router.post("/signup/{job_id}/confirm-email")
async def confirm_airtable_email_endpoint(
    job_id: str, req: EmailConfirmationRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    _pending_job(job_id)
    async with get_orchestrator().verification_lock(job_id):
        try:
            job, persona, username, snapshots, binding, profile = await _confirmation_context(job_id, req.confirmation_url)
            envelope = get_envelope(req.envelope_id)
            workflow = _WORKFLOW + profile.rsplit(":", 1)[1]
            if (req.profile_ref != profile or envelope is None
                    or envelope.envelope_id == job.envelope_id
                    or envelope.researcher_identity != username or envelope.target_handle != "airtable"
                    or envelope.authorized_origins != [_ORIGIN] or envelope.allowed_workflows != [workflow]
                    or envelope.max_accounts_per_service != 0
                    or envelope.provisioned_persona_ids_by_origin or envelope.signup_persona_ids_by_origin
                    or envelope.signup_recipe_ids_by_origin or envelope.signup_recipe_ids_by_origin_and_persona
                    or envelope.h1_capture_urls_by_origin_and_persona
                    or profile not in envelope.authorization_basis.split()
                    or snapshots[0].required_basis_marker not in envelope.authorization_basis.split()):
                raise ValueError("confirmation_envelope_invalid")
            envelope.authorize_action(target_origin=_ORIGIN, workflow=workflow)
            admissions = {snapshot.target_url: snapshot.admit(envelope) for snapshot in snapshots}
            if any(not admissions[url].allows(url) for url in admissions):
                raise ValueError("confirmation_scope_changed")
            if _claim_path(job_id, req.envelope_id).exists():
                raise ValueError("confirmation_envelope_already_dispatched")
        except Exception as exc:
            raise HTTPException(status_code=409, detail="h1_email_confirmation_authority_unavailable") from exc

        def authorize(url):
            retained = get_envelope(req.envelope_id)
            if retained is None or retained.to_dict() != envelope.to_dict():
                raise ValueError("confirmation_envelope_changed")
            retained.authorize_action(target_origin=_ORIGIN, workflow=workflow)
            if url not in admissions or not admissions[url].allows(url):
                raise ValueError("confirmation_path_changed")

        async def check_binding(url):
            authorize(url)
            observed = await persona_session_binding(job.pending_window_id or "")
            if (observed.session_id != binding.session_id or observed.current_url != binding.current_url
                    or getattr(observed, "native_resource_manifest_digest", None)
                    != getattr(binding, "native_resource_manifest_digest", None)
                    or job.state is not SignupJobState.UNVERIFIED):
                raise ValueError("confirmation_native_binding_changed")
            authorize(url)

        transport = SNDReplayTransport(scope_filter=lambda url: url in admissions and admissions[url].allows(url))
        pacer = _PACERS.setdefault("airtable", H1RequestPacer(minimum_interval_seconds=1.0))
        records: list[dict[str, Any]] = []
        request_count = 0
        post_claimed = False

        async def send(method, url, body=None):
            nonlocal request_count, post_claimed
            if request_count >= 3 or (method, url) not in {
                ("GET", _IDENTITY_URL), ("GET", req.confirmation_url), ("POST", _ENDPOINT),
            }:
                raise ValueError("confirmation_request_budget_exceeded")
            fresh_client = HackerOneClient()
            if fresh_client.credential_username() != username:
                raise ValueError("confirmation_researcher_changed")
            fresh = await asyncio.to_thread(fetch_h1_active_snapshot, fresh_client,
                handle="airtable", target_url=url)
            if (fresh.target_origin != _ORIGIN or fresh.target_url != url
                    or fresh.required_basis_marker != snapshots[0].required_basis_marker
                    or required_per_request_header(fresh.program.policy, target_url=url) is not None):
                raise ValueError("confirmation_current_scope_changed")
            admissions[url] = fresh.admit(envelope)
            await check_binding(url)
            await pacer.before_request()
            await check_binding(url)
            if method == "POST":
                _claim_dispatch(job_id, req.envelope_id, profile)
                post_claimed = True
            authorize(url)
            request_count += 1
            record = {"method": method, "url_sha256": _hash(url),
                "request_body_sha256": _hash(body) if body is not None else None,
                "response_status": None, "response_body_sha256": None}
            records.append(record)
            headers = {"X-HackerOne-Research": username}
            if method == "POST":
                headers.update({"Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest"})
            cap = 16384 if method == "POST" else MAX_AIRTABLE_IDENTITY_BYTES
            native = await transport.send_bound(job.pending_window_id or "", job.native_session_id or "",
                ReplayRequest(method=method, url=url, body=body, headers=headers,
                    max_response_chars=cap, redirect_mode="manual"),
                identity_verification=method == "GET")
            response = native.response
            if isinstance(response.body, str):
                record["response_body_sha256"] = _hash(response.body)
            record["response_status"] = response.status
            await check_binding(url)
            mime = next((value for key, value in response.headers.items()
                if key.casefold() == "content-type"), "").split(";", 1)[0].strip().lower()
            if (native.auth_mode != "cookie_only" or response.body_truncated
                    or not isinstance(response.body, str) or len(response.body) > cap
                    or len(response.body.encode("utf-8")) > cap
                    or not 200 <= response.status < 300
                    or mime != ("application/json" if method == "POST" else "text/html")):
                raise ValueError("confirmation_response_unavailable")
            return response.body

        try:
            root_body = await send("GET", _IDENTITY_URL)
            identity = airtable_hydration_identity(root_body)
            url_match = _CONFIRMATION_URL.fullmatch(req.confirmation_url)
            if (identity is None or identity.user_id != url_match.group(1)
                    or not hmac.compare_digest(identity.email.casefold().encode(), persona.email.strip().casefold().encode())):
                raise ValueError("confirmation_owned_identity_mismatch")
            if identity.is_email_verified:
                outcome = "already_confirmed"
            else:
                page = await send("GET", req.confirmation_url)
                bootstrap = airtable_confirmation_bootstrap(page, expected_url=req.confirmation_url)
                if bootstrap is None or bootstrap.user_id != identity.user_id or bootstrap.endpoint != "/auth/verifyEmail":
                    raise ValueError("confirmation_bootstrap_mismatch")
                body = json.dumps({"userId": bootstrap.user_id,
                    "verificationToken": bootstrap.verification_token, "_csrf": bootstrap.csrf_token}, separators=(",", ":"))
                result = json.loads(await send("POST", _ENDPOINT, body),
                    object_pairs_hook=_unique_object, parse_constant=_reject_json_constant)
                redirect = result.get("redirectUrl") if isinstance(result, dict) else None
                if (not isinstance(redirect, str) or not 1 <= len(redirect) <= 2048
                        or any(ord(char) < 32 or ord(char) == 127 for char in redirect)):
                    raise ValueError("confirmation_success_shape_unavailable")
                outcome = "submitted"
            await check_binding(_IDENTITY_URL)
            receipt_id = _save_receipt(job_id=job_id, envelope_id=req.envelope_id,
                profile_ref=profile, outcome=outcome, records=records)
        except (Exception, asyncio.CancelledError) as exc:
            if post_claimed:
                try:
                    _save_receipt(job_id=job_id, envelope_id=req.envelope_id,
                        profile_ref=profile, outcome="dispatch_unconfirmed", records=records)
                except (OSError, ValueError):
                    pass  # The durable pre-dispatch claim still prevents a repeat.
            if isinstance(exc, asyncio.CancelledError):
                raise
            raise HTTPException(status_code=409, detail=("h1_email_confirmation_dispatch_unconfirmed"
                if post_claimed else "h1_email_confirmation_unavailable")) from exc
        return {"job_id": job_id, "outcome": outcome, "receipt_id": receipt_id, "account_verified": False}


__all__ = ["router", "EmailConfirmationReviewRequest", "EmailConfirmationRequest",
    "review_airtable_email_confirmation_endpoint", "confirm_airtable_email_endpoint"]
