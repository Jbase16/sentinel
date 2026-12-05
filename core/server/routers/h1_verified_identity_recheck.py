"""One-use own-user proof in the retained session of a verified H1 account."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import stat
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from core.base.scope import canonical_origin
from core.behavior.normalize import stable_hash
from core.bounty.h1_active_admission import H1ActiveAdmissionError
from core.bounty.h1_attribution import required_per_request_header
from core.bounty.h1_request_pacing import H1RequestPacer
from core.cortex.execution_policy import (
    CandidateAction, ExecutionPolicy, PolicyExecutor,
)
from core.foundry.authorization import AuthorizationDenied, get_envelope
from core.foundry.h1_doppler_identity import doppler_hydration_email
from core.foundry.h1_verified_signup_receipt import load_verified_h1_receipt
from core.foundry.signup import SignupJobState, get_orchestrator
from core.foundry.vault import PersonaVault, _vault_dir
from core.safety.proof_budget import ProofBudget
from core.safety.provenance import ProvenanceSink, body_hash
from core.server.routers.auth import verify_sensitive_token
from core.server.routers.driver import (
    DriverUnavailable, PersonaWindowUnavailable, persona_session_binding,
)
from core.server.routers.h1_signup_verification import (
    _anonymous_xhr_login_redirect, _review,
)
from core.wraith.bola_replay import ReplayRequest, SNDReplayTransport


router = APIRouter(tags=["foundry"])
_LOCK = asyncio.Lock()
_PACERS: dict[str, H1RequestPacer] = {}
_WORKFLOW_PREFIX = "h1_verified_identity_recheck_v1:"
_DOPPLER_ORIGIN = "https://dashboard.doppler.com"
_DOPPLER_POINTER = "/DOPPLER_CONFIG/hydrationContext/user/email"


class VerifiedIdentityRecheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    job_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class ExecuteVerifiedIdentityRecheckRequest(VerifiedIdentityRecheckRequest):
    review_ref: str = Field(pattern=r"^h1_verified_identity_recheck:[0-9a-f]{64}$")
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


def _claim_root() -> Path:
    root = _vault_dir().parent / "h1_verified_identity_rechecks"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("H1 identity recheck store is not private")
    return root


def _write_private(path: Path, value: dict[str, Any]) -> None:
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    with os.fdopen(descriptor, "w") as stream:
        json.dump(value, stream, sort_keys=True, separators=(",", ":"))
        stream.flush()
        os.fsync(stream.fileno())
    directory_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _require_private_persona(persona_id: str) -> None:
    root = _vault_dir()
    directory = root.lstat()
    file = (root / f"persona-{persona_id}.json").lstat()
    if (
        not stat.S_ISDIR(directory.st_mode)
        or directory.st_uid != os.geteuid()
        or stat.S_IMODE(directory.st_mode) != 0o700
        or not stat.S_ISREG(file.st_mode)
        or file.st_uid != os.geteuid()
        or stat.S_IMODE(file.st_mode) != 0o600
        or not 0 < file.st_size <= 1024 * 1024
    ):
        raise ValueError("H1 identity recheck persona is not private")


def _context(job_id: str) -> tuple[dict[str, Any], Any, Any, Any, str, str]:
    receipt = load_verified_h1_receipt(job_id)
    _require_private_persona(receipt["persona_id"])
    job = get_orchestrator().get_job(job_id)
    if (
        job is None
        or job.state is not SignupJobState.VERIFIED
        or job.h1_recovery
        or receipt["target_handle"] != "doppler"
        or receipt["target_origin"] != _DOPPLER_ORIGIN
        or receipt["verification_auth_mode"] != "doppler_hydration_cookie"
        or receipt["verification_email_pointer"] != _DOPPLER_POINTER
        or any(getattr(job, field) != receipt[key] for field, key in (
            ("job_id", "job_id"), ("recipe_id", "recipe_id"),
            ("persona_id", "persona_id"), ("service_handle", "service_handle"),
            ("envelope_id", "envelope_id"),
            ("native_session_id", "native_session_id"),
            ("h1_attempt_id", "attempt_id"),
            ("h1_review_marker", "review_marker"),
            ("h1_recipe_token", "recipe_token"),
            ("h1_envelope_signature", "envelope_signature"),
            ("h1_persona_email_hash", "persona_email_hash"),
            ("h1_target_origin", "target_origin"),
            ("h1_target_handle", "target_handle"),
            ("h1_submit_at", "submit_at"),
            ("verified_account_record_id", "verified_account_record_id"),
            ("identity_provenance_root", "identity_provenance_root"),
            ("identity_capsule_id", "identity_capsule_id"),
            ("identity_capsule_sha256", "identity_capsule_sha256"),
            ("verification_envelope_id", "verification_envelope_id"),
            ("verification_profile_ref", "verification_profile_ref"),
            ("verification_identity_url", "verification_identity_url"),
            ("verification_email_pointer", "verification_email_pointer"),
            ("verification_auth_mode", "verification_auth_mode"),
        ))
    ):
        raise ValueError("H1 verified account state changed")
    historical = replace(
        job, state=SignupJobState.UNVERIFIED,
        pending_window_id=receipt["pending_window_id"],
    )
    old_profile, current, persona, username = _review(
        historical,
        identity_url=receipt["verification_identity_url"],
        email_pointer=receipt["verification_email_pointer"],
        auth_mode=receipt["verification_auth_mode"],
    )
    if (
        old_profile != receipt["verification_profile_ref"]
        or current.required_basis_marker != receipt["review_marker"]
        or current.target_origin != _DOPPLER_ORIGIN
        or current.target_url != receipt["verification_identity_url"]
        or required_per_request_header(
            current.program.policy,
            target_url=receipt["verification_identity_url"],
        ) is not None
    ):
        raise ValueError("H1 verified identity review changed")
    review_ref = stable_hash("h1_verified_identity_recheck", {
        "version": 1,
        "job_id": job_id,
        "attempt_id": receipt["attempt_id"],
        "account_success_id": receipt["verified_account_record_id"],
        "original_capsule_sha256": receipt["identity_capsule_sha256"],
        "persona_id": receipt["persona_id"],
        "native_session_id": receipt["native_session_id"],
        "identity_url": receipt["verification_identity_url"],
        "original_profile_ref": old_profile,
        "review_marker": current.required_basis_marker,
    })
    return receipt, job, current, persona, username, review_ref


async def _bound_context(job_id: str) -> tuple[dict[str, Any], Any, Any, Any, str, str]:
    context = await asyncio.to_thread(_context, job_id)
    receipt = context[0]
    binding = await persona_session_binding(receipt["persona_id"])
    origin = canonical_origin(binding.current_url)
    if (
        binding.session_id != receipt["native_session_id"]
        or origin is None
        or origin.as_url() != _DOPPLER_ORIGIN
    ):
        raise ValueError("H1 verified native window changed")
    return context


@router.post("/signup/h1-verified-identity-recheck/review")
async def review_verified_identity_recheck_endpoint(
    req: VerifiedIdentityRecheckRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    try:
        receipt, _, current, _, username, review_ref = await _bound_context(
            req.job_id,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="h1_verified_signup_receipt_unavailable") from exc
    except (
        H1ActiveAdmissionError, OSError, ValueError, TypeError, KeyError,
        DriverUnavailable, PersonaWindowUnavailable,
    ) as exc:
        raise HTTPException(status_code=409, detail="h1_verified_identity_recheck_unavailable") from exc
    return {
        "review_ref": review_ref,
        "workflow": _WORKFLOW_PREFIX + review_ref,
        "review_marker": current.required_basis_marker,
        "target_origin": _DOPPLER_ORIGIN,
        "target_handle": receipt["target_handle"],
        "researcher_identity": username,
        "identity_url": receipt["verification_identity_url"],
        "request_budget": {"method": "GET", "maximum": 2},
    }


@router.post("/signup/h1-verified-identity-recheck/execute")
async def execute_verified_identity_recheck_endpoint(
    req: ExecuteVerifiedIdentityRecheckRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    async with _LOCK:
        try:
            receipt, _, current, persona, username, review_ref = (
                await _bound_context(req.job_id)
            )
            if req.review_ref != review_ref:
                raise ValueError("H1 identity recheck review changed")
            envelope = get_envelope(req.envelope_id)
            workflow = _WORKFLOW_PREFIX + review_ref
            if (
                envelope is None
                or req.envelope_id in {
                    receipt["envelope_id"], receipt["verification_envelope_id"],
                }
                or envelope.researcher_identity != username
                or envelope.target_handle != receipt["target_handle"]
                or envelope.authorized_origins != [_DOPPLER_ORIGIN]
                or envelope.allowed_workflows != [workflow]
                or envelope.max_accounts_per_service != 0
                or envelope.provisioned_persona_ids_by_origin
                or envelope.signup_persona_ids_by_origin
                or envelope.signup_recipe_ids_by_origin
                or envelope.signup_recipe_ids_by_origin_and_persona
                or envelope.h1_capture_urls_by_origin_and_persona
                or current.required_basis_marker not in envelope.authorization_basis.split()
                or review_ref not in envelope.authorization_basis.split()
            ):
                raise ValueError("H1 identity recheck envelope invalid")
            envelope.authorize_action(
                target_origin=_DOPPLER_ORIGIN, workflow=workflow,
            )
            admission = current.admit(envelope)
            identity_url = receipt["verification_identity_url"]
            if not admission.allows(identity_url):
                raise ValueError("H1 identity recheck path outside scope")
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail="h1_verified_signup_receipt_unavailable") from exc
        except AuthorizationDenied as exc:
            raise HTTPException(status_code=403, detail="h1_verified_identity_recheck_denied") from exc
        except (
            H1ActiveAdmissionError, OSError, ValueError, TypeError, KeyError,
            DriverUnavailable, PersonaWindowUnavailable,
        ) as exc:
            raise HTTPException(status_code=409, detail="h1_verified_identity_recheck_unavailable") from exc

        def scope_filter(url: str) -> bool:
            return url == identity_url and admission.allows(url)

        try:
            _write_private(_claim_root() / f"claim-{req.envelope_id}.json", {
                "version": 1,
                "job_id": req.job_id,
                "review_ref": review_ref,
                "envelope_id": req.envelope_id,
                "envelope_signature": envelope.attestation_signature,
                "native_session_id": receipt["native_session_id"],
                "state": "two_gets_may_have_dispatched",
                "created_at": time.time(),
            })
        except FileExistsError as exc:
            raise HTTPException(status_code=409, detail="h1_verified_identity_recheck_envelope_used") from exc
        except (OSError, ValueError) as exc:
            raise HTTPException(status_code=409, detail="h1_verified_identity_recheck_claim_unavailable") from exc

        transport = SNDReplayTransport(scope_filter=scope_filter)
        pacer = _PACERS.setdefault(
            receipt["target_handle"], H1RequestPacer(minimum_interval_seconds=1.0),
        )
        response_truncated = False
        response_content_type = ""

        async def raw_send(method: str, url: str, body: Any, **kw: Any) -> tuple[int, Any]:
            nonlocal response_truncated, response_content_type
            omit_credentials = kw.get("omit_credentials") is True
            await pacer.before_request()
            native = await transport.send_bound(
                receipt["persona_id"], receipt["native_session_id"],
                ReplayRequest(
                    method=method, url=url, body=body,
                    headers=kw.get("headers", {}),
                    max_response_chars=1024 if omit_credentials else 32768,
                    redirect_mode="manual",
                ),
                omit_credentials=omit_credentials,
                provisioned_identity_verification=True,
            )
            if native.auth_mode != (
                "provisioned_anonymous_cookie_omit" if omit_credentials
                else "provisioned_cookie_only"
            ):
                raise ValueError("H1 identity recheck native auth changed")
            response_truncated = native.response.body_truncated
            response_content_type = next(
                (value for key, value in native.response.headers.items()
                 if key.casefold() == "content-type"),
                "",
            ).split(";", 1)[0].strip().casefold()
            return native.response.status, native.response.body

        provenance = ProvenanceSink()
        provenance.record_context(
            target=_DOPPLER_ORIGIN, proof_mode="bounty_safe",
            policy_digest=current.review_digest,
        )
        executor = PolicyExecutor(
            raw_send,
            ExecutionPolicy(
                "bounty_safe", scope_filter=scope_filter,
                budget=ProofBudget(
                    max_total_requests=2, max_requests_per_endpoint=2,
                    max_cross_object_reads=0, max_privilege_mutations=0,
                    max_creates=0, allow_delete=False,
                    allow_real_user_data_access=False,
                ),
            ), provenance,
        )
        action = CandidateAction(
            "GET", identity_url, actor_persona_id=receipt["persona_id"],
            target_owner_persona_id=receipt["persona_id"],
            target_is_researcher_owned=True,
            expected_side_effect="none", proof_goal="h1_account_identity",
        )
        headers = {
            "X-HackerOne-Research": username,
            "X-Requested-With": "XMLHttpRequest",
            "Accept": "application/json",
        }
        try:
            anonymous_status, anonymous_body = await executor.send_action(
                action, headers=headers, omit_credentials=True,
            )
        except Exception as exc:
            raise HTTPException(status_code=409, detail="h1_verified_identity_recheck_unavailable") from exc
        if (
            anonymous_status != 200
            or response_truncated
            or response_content_type != "application/json"
            or not _anonymous_xhr_login_redirect(anonymous_body)
        ):
            raise HTTPException(status_code=409, detail="h1_verified_identity_recheck_public_or_unproven")
        try:
            status, body = await executor.send_action(action, headers=headers)
        except Exception as exc:
            raise HTTPException(status_code=409, detail="h1_verified_identity_recheck_unavailable") from exc
        if (
            status != 200 or response_truncated
            or response_content_type != "text/html"
            or not isinstance(body, str) or len(body) > 32768
        ):
            raise HTTPException(status_code=409, detail="h1_verified_identity_recheck_unavailable")
        selected = doppler_hydration_email(body)
        if selected is None or not hmac.compare_digest(
            selected.strip().casefold().encode("utf-8"),
            persona.email.strip().casefold().encode("utf-8"),
        ):
            raise HTTPException(status_code=409, detail="h1_verified_identity_recheck_mismatch")

        profile_ref = "h1_account_verification_profile:" + review_ref.split(":", 1)[1]
        vault = get_orchestrator()._vault or PersonaVault()
        try:
            capsule_id, capsule_sha256 = vault.persist_h1_identity_capsule(
                provenance=provenance, policy_digest=current.review_digest,
                auth_mode="doppler_hydration_cookie", profile_ref=profile_ref,
            )
            root = provenance.root()
            if root is None:
                raise ValueError("H1 identity recheck root unavailable")
            result = {
                "version": 1,
                "state": "verified",
                "proof_kind": "current_own_user_identity",
                "reauth_completion_proven": False,
                "job_id": req.job_id,
                "verified_account_record_id": receipt["verified_account_record_id"],
                "review_ref": review_ref,
                "review_marker": current.required_basis_marker,
                "envelope_id": req.envelope_id,
                "envelope_signature": envelope.attestation_signature,
                "native_session_id": receipt["native_session_id"],
                "anonymous_control": "xhr_json_login",
                "authenticated_status": status,
                "identity_body_hash": body_hash(body),
                "identity_provenance_root": root,
                "identity_capsule_id": capsule_id,
                "identity_capsule_sha256": capsule_sha256,
            }
            _write_private(
                _claim_root() / f"result-{req.envelope_id}.json", result,
            )
        except (OSError, ValueError) as exc:
            raise HTTPException(status_code=409, detail="h1_verified_identity_recheck_evidence_unavailable") from exc
        return {
            key: value for key, value in result.items()
            if key not in {"native_session_id", "envelope_signature"}
        }
