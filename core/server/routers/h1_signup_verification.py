"""Independent account proof for a reviewed HackerOne staged signup window."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import time
import uuid
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.base.scope import canonical_origin
from core.behavior.native_account_binding import _json_email
from core.behavior.normalize import stable_hash
from core.bounty.h1_active_admission import (
    H1ActiveAdmissionError,
    fetch_h1_active_snapshot,
)
from core.bounty.h1_attribution import required_per_request_header
from core.bounty.h1_client import HackerOneClient
from core.bounty.h1_request_pacing import H1RequestPacer
from core.cortex.execution_policy import (
    CandidateAction,
    DENIED_STATUS,
    ExecutionPolicy,
    PolicyExecutor,
)
from core.foundry.authorization import get_envelope
from core.foundry.driver_native import GhostNativeDriver
from core.foundry.h1_airtable_anonymous import (
    AIRTABLE_ANONYMOUS_BODY, AIRTABLE_ANONYMOUS_BODY_SHA256,
    AIRTABLE_ANONYMOUS_REDIRECT, AIRTABLE_ANONYMOUS_TRANSPORT, AIRTABLE_IDENTITY_URL,
    AirtableAnonymousControl, airtable_anonymous_headers, fetch_airtable_anonymous_control,
)
from core.foundry.h1_airtable_identity import (
    MAX_AIRTABLE_IDENTITY_BYTES, airtable_hydration_identity,
)
from core.foundry.h1_doppler_identity import doppler_hydration_email
from core.foundry.h1_staged_signup import MENDER_STAGE_OWN_USER_URL
from core.foundry.h1_staged_signup import (
    h1_signup_recipe_review_token, h1_signup_resource_manifest,
)
from core.foundry.h1_staged_email_code import reviewed_h1_email_code_suffix
from core.foundry.krisp_stage_recipe import (
    API_ORIGIN as KRISP_API_ORIGIN,
    API_SIGNUP_URLS as KRISP_API_SIGNUP_URLS,
    AUTHORIZED_ORIGINS as KRISP_AUTHORIZED_ORIGINS,
    CHALLENGE_RESOURCE_PROFILE as KRISP_CHALLENGE_RESOURCE_PROFILE,
    ORIGIN as KRISP_APP_ORIGIN,
    SERVICE_HANDLE as KRISP_SERVICE_HANDLE,
    SIGNUP_URL as KRISP_SIGNUP_URL,
    is_reviewed_krisp_stage_signup_recipe,
)
from core.foundry.recipe import StepKind
from core.foundry.recipe_store import load_recipe
from core.foundry.signup import SignupJob, SignupJobState, get_orchestrator
from core.foundry.vault import PersonaVault
from core.safety.proof_budget import ProofBudget
from core.safety.provenance import ProvenanceSink, body_hash
from core.server.routers.auth import verify_sensitive_token
from core.server.routers.driver import (
    DriverCommandError,
    DriverUnavailable,
    PersonaWindowUnavailable,
    node_manager,
    persona_session_binding,
    rekey_pending_persona_window,
)
from core.wraith.bola_replay import ReplayRequest, SNDReplayTransport

router = APIRouter(tags=["foundry"])
_WORKFLOW_PREFIX = "h1_account_verification_v1:"
_PACERS: dict[str, H1RequestPacer] = {}
_KRISP_IDENTITY_URL = f"{KRISP_API_ORIGIN}/v2/user/profile/2"
_DOPPLER_IDENTITY_ORIGIN = "https://dashboard.doppler.com"
_DOPPLER_EMAIL_POINTER = "/DOPPLER_CONFIG/hydrationContext/user/email"
_AIRTABLE_EMAIL_POINTER = "/resolveLiveappDataPromise/rawUsers/{sessionUserId}/email"
_DOPPLER_OWN_WORKSPACE_PATH = re.compile(
    r"/workplace/[0-9a-f]{20}/getting-started\Z"
)
_KRISP_RECOVERY_ENTRY_URL = KRISP_APP_ORIGIN + "/"
_RECOVERY_WORKFLOW_PREFIX = "h1_krisp_account_recovery_v1:"
_RECOVERY_LOCK = asyncio.Lock()


class AccountVerificationRequest(BaseModel):
    identity_url: str = Field(..., min_length=1, max_length=2048)
    email_pointer: str = Field(..., min_length=2, max_length=256)
    auth_mode: Literal[
        "cookie_only", "mender_stage_own_user_jwt",
        "krisp_stage_user_profile_bearer",
        "cookie_only_xhr_login_redirect",
        "doppler_hydration_cookie",
        "airtable_hydration_cookie",
    ] = "cookie_only"


class VerifyAccountRequest(AccountVerificationRequest):
    profile_ref: str = Field(..., pattern=r"^h1_account_verification_profile:[0-9a-f]{64}$")
    envelope_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")


class H1SignupRecipeReviewRequest(BaseModel):
    target_handle: str = Field(..., pattern=r"^[A-Za-z0-9_-]{1,64}$")


class KrispRecoveryReviewRequest(BaseModel):
    attempt_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")


class KrispRecoveryStartRequest(KrispRecoveryReviewRequest):
    review_ref: str = Field(..., pattern=r"^h1_krisp_account_recovery_ref:[0-9a-f]{64}$")
    envelope_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")


@router.post("/recipes/{recipe_id}/h1-signup-review")
async def review_h1_signup_recipe_endpoint(
    recipe_id: str, req: H1SignupRecipeReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, str | list[str]]:
    """Return current H1 and exact stored-recipe tokens for operator signing."""

    recipe = load_recipe(recipe_id)
    if recipe is None:
        raise HTTPException(status_code=404, detail="h1_signup_recipe_unavailable")
    api_review_marker = None
    try:
        recipe.validate()
        if (
            not recipe.steps
            or recipe.steps[0].kind is not StepKind.NAVIGATE
            or not isinstance(recipe.steps[0].url, str)
            or canonical_origin(recipe.origin) is None
            or canonical_origin(recipe.origin).as_url() != recipe.origin
            or recipe.provenance.get("reviewed_url") != recipe.steps[0].url
            or any(not isinstance(step.metadata, dict) for step in recipe.steps)
            or not all(
                step.kind is not StepKind.NAVIGATE
                or isinstance(step.url, str)
                and canonical_origin(step.url) is not None
                and canonical_origin(step.url).as_url() == recipe.origin
                for step in recipe.steps
            )
        ):
            raise ValueError("h1_signup_recipe_unreviewed")
        submit_indices = [
            index for index, step in enumerate(recipe.steps)
            if step.metadata.get("account_creation_submit") is True
        ]
        if (
            len(submit_indices) != 1
            or any(
                "account_creation_submit" in step.metadata
                and step.metadata["account_creation_submit"] is not True
                for step in recipe.steps
            )
            or recipe.steps[submit_indices[0]].kind is not StepKind.CLICK
            or not reviewed_h1_email_code_suffix(recipe, submit_indices[0])
        ):
            raise ValueError("h1_signup_recipe_submit_unreviewed")
        challenge_profile = recipe.provenance.get("challenge_resource_profile")
        if challenge_profile is not None:
            from core.foundry.h1_recaptcha_profile import (
                RECAPTCHA_V3_SIGNUP_PROFILE,
                recaptcha_v3_signup_page_url,
            )

            if (
                recipe.service_handle == KRISP_SERVICE_HANDLE
                or challenge_profile != RECAPTCHA_V3_SIGNUP_PROFILE
                or recaptcha_v3_signup_page_url(recipe) != recipe.steps[0].url
            ):
                raise ValueError("h1_signup_challenge_resource_profile_unreviewed")
        client = HackerOneClient()
        credential_username = client.credential_username()
        if recipe.provenance.get("h1_researcher_username") != credential_username:
            raise ValueError("h1_signup_researcher_identity_changed")
        current = fetch_h1_active_snapshot(
            client, handle=req.target_handle,
            target_url=recipe.steps[0].url,
        )
        if (
            current.target_origin != recipe.origin
            or current.target_url != recipe.steps[0].url
            or recipe.provenance.get("h1_review_marker")
            != current.required_basis_marker
        ):
            raise ValueError("h1_signup_recipe_current_review_changed")
        resource_manifest = h1_signup_resource_manifest(
            recipe, current.required_basis_marker,
        )
        if resource_manifest is not None:
            from core.bounty.h1_native_resources import (
                native_resource_scope_url, review_native_resource_manifest,
            )

            review_native_resource_manifest(resource_manifest, current)
            if resource_manifest["schema_version"] == 3 and any(
                step.kind is StepKind.NAVIGATE
                and not current.allows_native_resource(
                    native_resource_scope_url(step.url, resource_manifest),
                )
                for step in recipe.steps
            ):
                raise ValueError("h1_signup_recipe_navigation_unreviewed")
        if recipe.service_handle == "krisp_staging_signup":
            from core.foundry.krisp_stage_recipe import (
                API_ORIGIN,
                API_SIGNUP_URLS,
                is_reviewed_krisp_stage_signup_recipe,
            )

            if (
                req.target_handle != "krisp"
                or not is_reviewed_krisp_stage_signup_recipe(
                    recipe, current.required_basis_marker,
                    api_review_marker=recipe.provenance.get("h1_api_review_marker"),
                    credential_username=credential_username,
                )
            ):
                raise ValueError("h1_signup_recipe_unreviewed")
            for api_url in API_SIGNUP_URLS:
                api_current = fetch_h1_active_snapshot(
                    client, handle="krisp", target_url=api_url,
                )
                if (
                    api_current.target_origin != API_ORIGIN
                    or api_current.target_url != api_url
                    or recipe.provenance.get("h1_api_review_marker")
                    != api_current.required_basis_marker
                ):
                    raise ValueError("h1_signup_api_current_review_changed")
                api_review_marker = api_current.required_basis_marker
    except (H1ActiveAdmissionError, ValueError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    response: dict[str, str | list[str]] = {
        "recipe_id": recipe.recipe_id,
        "service_handle": recipe.service_handle,
        "target_handle": req.target_handle,
        "target_origin": recipe.origin,
        "reviewed_url": recipe.steps[0].url,
        "researcher_identity": credential_username,
        "review_marker": current.required_basis_marker,
        "recipe_token": h1_signup_recipe_review_token(recipe),
    }
    if api_review_marker is not None:
        response.update({
            "api_origin": API_ORIGIN,
            "api_review_marker": api_review_marker,
            "api_signup_urls": list(API_SIGNUP_URLS),
        })
    if resource_manifest is not None:
        response["native_resource_manifest_digest"] = recipe.provenance[
            "native_resource_manifest_digest"
        ]
    return response


def _validated_identity_url(url: str, pointer: str, origin: str) -> None:
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise ValueError("h1_account_identity_url_invalid") from exc
    if (
        not isinstance(url, str)
        or canonical_origin(url) is None
        or canonical_origin(url).as_url() != origin
        or parts.username is not None
        or parts.password is not None
        or not parts.path.startswith("/")
        or "//" in parts.path
        or any(character in parts.path for character in ("%", ";", "\\"))
        or any(segment in {".", ".."} for segment in parts.path.split("/"))
        or any(character.isspace() or ord(character) < 32 for character in url)
        or parts.query or parts.fragment
        or not isinstance(pointer, str)
        or not 1 < len(pointer) <= 256
        or not pointer.startswith("/")
        or any(ord(character) < 32 for character in pointer)
    ):
        raise ValueError("h1_account_identity_url_invalid")


def _anonymous_xhr_login_redirect(body: Any) -> bool:
    """Accept only a bounded, unambiguous anonymous login handoff."""

    if not isinstance(body, str) or len(body) > 1024:
        return False

    def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate anonymous control key")
            result[key] = value
        return result

    try:
        parsed = json.loads(body, object_pairs_hook=unique_pairs)
    except (TypeError, ValueError):
        return False
    return (
        isinstance(parsed, dict)
        and set(parsed) in ({"success", "next"}, {"success", "next", "csrf"})
        and parsed["success"] is True
        and parsed["next"] == "/login"
        and (
            "csrf" not in parsed
            or isinstance(parsed["csrf"], str)
            and 0 < len(parsed["csrf"]) <= 512
        )
    )


def _pending_job(job_id: str) -> SignupJob:
    job = get_orchestrator().get_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="h1_signup_job_unavailable")
    if (
        job.state not in {SignupJobState.UNVERIFIED, SignupJobState.VERIFIED_PENDING_WINDOW}
        or not job.h1_attempt_id
        or not job.pending_window_id
        or not job.native_session_id
        or not job.h1_review_marker
        or not job.h1_recipe_token
        or not job.h1_envelope_signature
        or job.h1_submit_at is None
        or not job.h1_persona_email_hash
        or not job.h1_target_origin
        or not job.h1_target_handle
        or not job.envelope_id
    ):
        raise HTTPException(status_code=409, detail="h1_signup_job_not_pending_verification")
    return job


_DIAGNOSTIC_STATIC_PATH_SEGMENTS = frozenset({
    "account", "auth", "check-email", "confirm", "dashboard", "email",
    "login", "mfa", "onboarding", "register", "sign-up", "signup",
    "verification", "verify", "welcome",
})
_DIAGNOSTIC_ERROR_CATEGORIES = frozenset({
    "none", "challenge", "rate_limited", "email_validation",
    "password_validation", "visible_error",
})
_DIAGNOSTIC_COUNT_KEYS = (
    "form_count", "input_count", "email_input_count", "password_input_count",
)


def _diagnostic_path_template(url: str) -> str:
    """Expose route shape without query, fragment, or dynamic path values."""

    segments = [part for part in urlsplit(url).path.split("/") if part]
    if not segments:
        return "/"
    visible = [
        part.lower() if part.lower() in _DIAGNOSTIC_STATIC_PATH_SEGMENTS
        else "{opaque}"
        for part in segments[:6]
    ]
    if len(segments) > 6:
        visible.append("{more}")
    return "/" + "/".join(visible)


@router.get("/signup/{job_id}/native-diagnostic")
async def h1_signup_native_diagnostic_endpoint(
    job_id: str,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Read one pending native signup page without target network traffic.

    This is a form/error heuristic, never account identity proof.
    """

    orch = get_orchestrator()
    _pending_job(job_id)
    async with orch.verification_lock(job_id):
        job = _pending_job(job_id)
        if job.state is not SignupJobState.UNVERIFIED or job.h1_recovery:
            raise HTTPException(status_code=409, detail="h1_signup_diagnostic_state_invalid")
        try:
            original, submitted = (
                orch._vault or PersonaVault()
            ).submitted_h1_attempt(
                attempt_id=job.h1_attempt_id or "",
                service_handle=job.service_handle,
            )
            envelope = get_envelope(job.envelope_id or "")
            if (
                original.persona_id != job.persona_id
                or original.recipe_id != job.recipe_id
                or submitted.created_at != job.h1_submit_at
                or envelope is None
                or envelope.attestation_signature != job.h1_envelope_signature
                or not envelope.is_approved(now=job.h1_submit_at)
            ):
                raise ValueError("H1 signup diagnostic audit binding changed")
            before = await persona_session_binding(job.pending_window_id or "")
            if (
                before.session_id != job.native_session_id
                or canonical_origin(before.current_url) is None
                or canonical_origin(before.current_url).as_url()
                != job.h1_target_origin
            ):
                raise ValueError("H1 signup diagnostic native binding changed")
            observed = await node_manager.send_command({
                "request_id": uuid.uuid4().hex,
                "command": "h1_signup_page_diagnostic",
                "session_id": job.native_session_id,
                "args": {
                    "persona": job.pending_window_id,
                    "expected_origin": job.h1_target_origin,
                },
            }, timeout=5.0)
            after = await persona_session_binding(job.pending_window_id or "")
            if (
                after.session_id != job.native_session_id
                or after.current_url != before.current_url
            ):
                raise ValueError("H1 signup diagnostic native binding changed")
            if (
                not isinstance(observed, dict)
                or set(observed) != (
                    set(_DIAGNOSTIC_COUNT_KEYS) | {
                        "visible_error_category", "verification_prompt_visible",
                    }
                )
                or any(
                    type(observed[key]) is not int or not 0 <= observed[key] <= 64
                    for key in _DIAGNOSTIC_COUNT_KEYS
                )
                or not isinstance(observed["visible_error_category"], str)
                or observed["visible_error_category"]
                not in _DIAGNOSTIC_ERROR_CATEGORIES
                or type(observed["verification_prompt_visible"]) is not bool
            ):
                raise ValueError("H1 signup diagnostic native result invalid")
        except (
            ValueError, DriverCommandError, DriverUnavailable,
            PersonaWindowUnavailable,
        ) as exc:
            raise HTTPException(
                status_code=409, detail="h1_signup_diagnostic_unavailable",
            ) from exc
        return {
            "job_id": job_id,
            "path_template": _diagnostic_path_template(after.current_url),
            **observed,
            "identity_verification": "not_performed",
        }


def _krisp_recovery_context(attempt_id: str) -> tuple[Any, ...]:
    """Review a counted attempt and current scope without inferring its old envelope."""

    vault = get_orchestrator()._vault or PersonaVault()
    original, submitted = vault.submitted_h1_attempt(
        attempt_id=attempt_id, service_handle=KRISP_SERVICE_HANDLE,
    )
    recipe = load_recipe(original.recipe_id or "")
    persona = vault.get_persona(original.persona_id)
    client = HackerOneClient()
    username = client.credential_username()
    old_app_marker = (
        recipe.provenance.get("h1_review_marker") if recipe is not None else None
    )
    old_api_marker = (
        recipe.provenance.get("h1_api_review_marker") if recipe is not None else None
    )
    if (
        recipe is None
        or persona is None
        or not persona.email.strip().lower().endswith("@wearehackerone.com")
        or not is_reviewed_krisp_stage_signup_recipe(
            recipe, old_app_marker, api_review_marker=old_api_marker,
            credential_username=username,
        )
    ):
        raise ValueError("h1_krisp_recovery_attempt_binding_invalid")
    app = fetch_h1_active_snapshot(
        client, handle="krisp", target_url=_KRISP_RECOVERY_ENTRY_URL,
    )
    identity = fetch_h1_active_snapshot(
        client, handle="krisp", target_url=_KRISP_IDENTITY_URL,
    )
    if (
        app.target_origin != KRISP_APP_ORIGIN
        or app.target_url != _KRISP_RECOVERY_ENTRY_URL
        or identity.target_origin != KRISP_API_ORIGIN
        or identity.target_url != _KRISP_IDENTITY_URL
    ):
        raise ValueError("h1_krisp_recovery_scope_changed")
    recipe_token = h1_signup_recipe_review_token(recipe)
    email_hash = hashlib.sha256(
        persona.email.strip().casefold().encode("utf-8")
    ).hexdigest()
    review_ref = stable_hash("h1_krisp_account_recovery_ref", {
        "attempt_id": original.record_id,
        "submit_record_id": submitted.record_id,
        "submit_evidence_ref": submitted.evidence_ref,
        "submit_at": submitted.created_at,
        "persona_id": persona.persona_id,
        "persona_email_hash": email_hash,
        "recipe_id": recipe.recipe_id,
        "recipe_token": recipe_token,
        "researcher_identity": username,
        "entry_url": _KRISP_RECOVERY_ENTRY_URL,
        "entry_review_marker": app.required_basis_marker,
        "identity_url": _KRISP_IDENTITY_URL,
        "identity_review_marker": identity.required_basis_marker,
    })
    return original, submitted, recipe, persona, username, app, identity, review_ref


@router.post("/signup/h1-krisp-recovery/review")
async def review_krisp_account_recovery_endpoint(
    req: KrispRecoveryReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Return exact current authority tokens for a login-only native window."""

    try:
        original, _, recipe, _, username, app, identity, review_ref = (
            _krisp_recovery_context(req.attempt_id)
        )
    except (H1ActiveAdmissionError, ValueError, OSError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "attempt_id": original.record_id,
        "persona_id": original.persona_id,
        "recipe_id": recipe.recipe_id,
        "researcher_identity": username,
        "target_handle": "krisp",
        "entry_url": _KRISP_RECOVERY_ENTRY_URL,
        "identity_url": _KRISP_IDENTITY_URL,
        "authorized_origins": list(KRISP_AUTHORIZED_ORIGINS),
        "entry_review_marker": app.required_basis_marker,
        "identity_review_marker": identity.required_basis_marker,
        "review_ref": review_ref,
        "workflow": _RECOVERY_WORKFLOW_PREFIX + review_ref,
        "historical_signup_envelope_attribution": "unproven",
        "submitted_attempt_remains_counted": True,
    }


@router.post("/signup/h1-krisp-recovery/start")
async def start_krisp_account_recovery_endpoint(
    req: KrispRecoveryStartRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Open one reviewed first-party window; the operator performs login."""

    async with _RECOVERY_LOCK:
        try:
            original, submitted, recipe, persona, username, app, identity, review_ref = (
                _krisp_recovery_context(req.attempt_id)
            )
            if req.review_ref != review_ref:
                raise ValueError("h1_krisp_recovery_review_changed")
            envelope = get_envelope(req.envelope_id)
            workflow = _RECOVERY_WORKFLOW_PREFIX + review_ref
            if (
                envelope is None
                or envelope.researcher_identity != username
                or envelope.target_handle != "krisp"
                or envelope.authorized_origins != list(KRISP_AUTHORIZED_ORIGINS)
                or envelope.allowed_workflows != [workflow]
                or envelope.provisioned_persona_ids_by_origin
                or envelope.signup_persona_ids_by_origin
                or envelope.signup_recipe_ids_by_origin
                or envelope.signup_recipe_ids_by_origin_and_persona
                or envelope.h1_capture_urls_by_origin_and_persona
                or review_ref not in envelope.authorization_basis.split()
                or app.required_basis_marker not in envelope.authorization_basis.split()
                or identity.required_basis_marker not in envelope.authorization_basis.split()
            ):
                raise ValueError("h1_krisp_recovery_envelope_invalid")
            envelope.authorize_action(
                target_origin=KRISP_APP_ORIGIN, workflow=workflow,
            )
            envelope.authorize_action(
                target_origin=KRISP_API_ORIGIN, workflow=workflow,
            )
            if (
                not app.admit(envelope).allows(_KRISP_RECOVERY_ENTRY_URL)
                or not identity.admit(envelope).allows(_KRISP_IDENTITY_URL)
            ):
                raise ValueError("h1_krisp_recovery_path_outside_scope")
            orch = get_orchestrator()
            job = SignupJob(
                job_id=uuid.uuid4().hex,
                recipe_id=recipe.recipe_id,
                persona_id=persona.persona_id,
                service_handle=KRISP_SERVICE_HANDLE,
                state=SignupJobState.RUNNING,
                envelope_id=envelope.envelope_id,
                native_session_id=None,
                h1_attempt_id=original.record_id,
                pending_window_id=uuid.uuid4().hex,
                h1_review_marker=recipe.provenance["h1_review_marker"],
                h1_recipe_token=h1_signup_recipe_review_token(recipe),
                h1_envelope_signature=envelope.attestation_signature,
                h1_persona_email_hash=hashlib.sha256(
                    persona.email.strip().casefold().encode("utf-8")
                ).hexdigest(),
                h1_target_origin=KRISP_APP_ORIGIN,
                h1_target_handle="krisp",
                h1_submit_at=submitted.created_at,
                h1_recovery=True,
                h1_recovery_review_ref=review_ref,
            )
            if any(
                existing.h1_attempt_id == req.attempt_id
                and existing.state in {
                    SignupJobState.PENDING, SignupJobState.RUNNING,
                    SignupJobState.UNVERIFIED,
                    SignupJobState.VERIFIED_PENDING_WINDOW,
                    SignupJobState.VERIFIED,
                }
                for existing in orch.list_jobs()
            ):
                raise ValueError("h1_krisp_recovery_job_already_active")
        except (H1ActiveAdmissionError, ValueError, OSError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except Exception as exc:
            from core.foundry.authorization import AuthorizationDenied

            if isinstance(exc, AuthorizationDenied):
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            raise
        driver = None
        try:
            driver = await GhostNativeDriver.launch(headless=False)
            job.native_session_id = driver.session_id
            await driver.restrict_to_origins(
                list(KRISP_AUTHORIZED_ORIGINS), lockdown_mode=True,
                challenge_resource_profile=KRISP_CHALLENGE_RESOURCE_PROFILE,
            )
            driver.set_h1_research_username(username)
            _, _, _, _, _, fresh_app, fresh_identity, fresh_ref = (
                _krisp_recovery_context(req.attempt_id)
            )
            fresh_envelope = get_envelope(req.envelope_id)
            if (
                fresh_ref != review_ref
                or fresh_envelope is None
                or fresh_envelope.to_dict() != envelope.to_dict()
                or not fresh_envelope.is_approved()
                or not fresh_app.admit(fresh_envelope).allows(
                    _KRISP_RECOVERY_ENTRY_URL
                )
                or not fresh_identity.admit(fresh_envelope).allows(
                    _KRISP_IDENTITY_URL
                )
            ):
                raise ValueError("h1_krisp_recovery_review_changed_before_navigation")
            orch.register_h1_recovery_job(job)
            await driver.navigate(_KRISP_RECOVERY_ENTRY_URL)
            current_url = await driver.current_url()
            if (
                canonical_origin(current_url) is None
                or canonical_origin(current_url).as_url() != KRISP_APP_ORIGIN
            ):
                raise ValueError("h1_krisp_recovery_navigation_changed")
            await driver.retain_for_persona(
                job.pending_window_id or "", pending_verification=True,
            )
            job.state = SignupJobState.UNVERIFIED
            return job.to_dict()
        except Exception as exc:
            orch.abandon_h1_recovery_job(job)
            if driver is not None:
                await driver.close()
            raise HTTPException(
                status_code=409, detail="h1_krisp_recovery_window_unavailable",
            ) from exc


def _review(
    job: SignupJob, *, identity_url: str, email_pointer: str, auth_mode: str,
) -> tuple[str, Any, Any, str]:
    """Refresh policy and bind the exact submitted job to one identity profile."""

    if job.h1_recovery:
        if (
            identity_url != _KRISP_IDENTITY_URL
            or email_pointer != "/email"
            or auth_mode != "krisp_stage_user_profile_bearer"
            or job.service_handle != KRISP_SERVICE_HANDLE
            or job.h1_target_handle != "krisp"
            or job.h1_target_origin != KRISP_APP_ORIGIN
        ):
            raise ValueError("h1_account_verification_auth_mode_invalid")
        original, submitted, recipe, persona, username, _, current, review_ref = (
            _krisp_recovery_context(job.h1_attempt_id or "")
        )
        launch = get_envelope(job.envelope_id or "")
        if (
            job.h1_recovery_review_ref != review_ref
            or job.h1_submit_at != submitted.created_at
            or job.recipe_id != recipe.recipe_id
            or job.persona_id != persona.persona_id
            or job.h1_attempt_id != original.record_id
            or job.h1_recipe_token != h1_signup_recipe_review_token(recipe)
            or job.h1_persona_email_hash != hashlib.sha256(
                persona.email.strip().casefold().encode("utf-8")
            ).hexdigest()
            or launch is None
            or launch.attestation_signature != job.h1_envelope_signature
            or launch.researcher_identity != username
            or launch.target_handle != "krisp"
            or launch.authorized_origins != list(KRISP_AUTHORIZED_ORIGINS)
            or launch.allowed_workflows != [_RECOVERY_WORKFLOW_PREFIX + review_ref]
            or review_ref not in launch.authorization_basis.split()
            or not launch.is_approved(now=job.created_at)
        ):
            raise ValueError("h1_krisp_recovery_binding_changed")
        profile_ref = stable_hash("h1_account_verification_profile", {
            "recovery_review_ref": review_ref,
            "job_id": job.job_id,
            "attempt_id": job.h1_attempt_id,
            "pending_window_id": job.pending_window_id,
            "native_session_id": job.native_session_id,
            "persona_id": job.persona_id,
            "persona_email_hash": job.h1_persona_email_hash,
            "recovery_launch_envelope_id": job.envelope_id,
            "recovery_launch_envelope_signature": job.h1_envelope_signature,
            "identity_url": identity_url,
            "email_pointer": email_pointer,
            "auth_mode": auth_mode,
            "authentication_differential": (
                "same_session_anonymous_denied_then_bearer_authenticated"
            ),
            "review_marker": current.required_basis_marker,
        })
        return profile_ref, current, persona, username

    krisp = job.service_handle == KRISP_SERVICE_HANDLE
    identity_origin = KRISP_API_ORIGIN if krisp else job.h1_target_origin or ""
    _validated_identity_url(identity_url, email_pointer, identity_origin)
    if (
        krisp and (
            job.h1_target_handle != "krisp"
            or job.h1_target_origin != KRISP_APP_ORIGIN
            or auth_mode != "krisp_stage_user_profile_bearer"
            or identity_url != _KRISP_IDENTITY_URL
            or email_pointer != "/email"
        )
        or not krisp and (
            auth_mode not in {
                "cookie_only", "mender_stage_own_user_jwt",
                "cookie_only_xhr_login_redirect",
                "doppler_hydration_cookie",
                "airtable_hydration_cookie",
            }
            or auth_mode == "mender_stage_own_user_jwt"
            and (identity_url != MENDER_STAGE_OWN_USER_URL or email_pointer != "/email")
        )
    ):
        raise ValueError("h1_account_verification_auth_mode_invalid")
    if auth_mode == "doppler_hydration_cookie" and (
        job.h1_target_handle != "doppler"
        or job.h1_target_origin != _DOPPLER_IDENTITY_ORIGIN
        or identity_url != _DOPPLER_IDENTITY_ORIGIN
        + urlsplit(identity_url).path
        or _DOPPLER_OWN_WORKSPACE_PATH.fullmatch(
            urlsplit(identity_url).path
        ) is None
        or email_pointer != _DOPPLER_EMAIL_POINTER
    ):
        raise ValueError("h1_account_verification_auth_mode_invalid")
    if auth_mode == "airtable_hydration_cookie" and (
        job.h1_target_handle != "airtable"
        or job.h1_target_origin != "https://staging.airtable.com"
        or identity_url != AIRTABLE_IDENTITY_URL
        or email_pointer != _AIRTABLE_EMAIL_POINTER
    ):
        raise ValueError("h1_account_verification_auth_mode_invalid")
    original = get_envelope(job.envelope_id or "")
    if (
        original is None
        or original.attestation_signature != job.h1_envelope_signature
        or original.target_handle != job.h1_target_handle
        or original.authorized_origins != (
            list(KRISP_AUTHORIZED_ORIGINS) if krisp else [job.h1_target_origin]
        )
        or original.signup_recipe_ids_by_origin.get(job.h1_target_origin)
        != job.recipe_id
        or original.signup_recipe_ids_by_origin_and_persona
        or original.h1_capture_urls_by_origin_and_persona
        or job.persona_id not in original.signup_persona_ids_by_origin.get(
            job.h1_target_origin, []
        )
        or job.h1_recipe_token not in original.authorization_basis.split()
        or job.h1_review_marker not in original.authorization_basis.split()
        or not original.is_approved(now=job.h1_submit_at)
    ):
        raise ValueError("h1_signup_original_review_changed")
    client = HackerOneClient()
    credential_username = client.credential_username()
    if original.researcher_identity != credential_username:
        raise ValueError("h1_signup_researcher_identity_changed")
    if krisp:
        recipe = load_recipe(job.recipe_id)
        api_marker = (
            recipe.provenance.get("h1_api_review_marker")
            if recipe is not None else None
        )
        if (
            recipe is None
            or h1_signup_recipe_review_token(recipe) != job.h1_recipe_token
            or not is_reviewed_krisp_stage_signup_recipe(
                recipe, job.h1_review_marker,
                api_review_marker=api_marker,
                credential_username=credential_username,
            )
            or api_marker not in original.authorization_basis.split()
        ):
            raise ValueError("h1_signup_original_review_changed")
        app_current = fetch_h1_active_snapshot(
            client, handle="krisp", target_url=KRISP_SIGNUP_URL,
        )
        if (
            app_current.target_origin != KRISP_APP_ORIGIN
            or app_current.target_url != KRISP_SIGNUP_URL
            or app_current.required_basis_marker != job.h1_review_marker
        ):
            raise ValueError("h1_signup_original_review_changed")
        for api_url in KRISP_API_SIGNUP_URLS:
            api_current = fetch_h1_active_snapshot(
                client, handle="krisp", target_url=api_url,
            )
            if (
                api_current.target_origin != KRISP_API_ORIGIN
                or api_current.target_url != api_url
                or api_current.required_basis_marker != api_marker
            ):
                raise ValueError("h1_signup_api_current_review_changed")
    current = fetch_h1_active_snapshot(
        client, handle=job.h1_target_handle or "", target_url=identity_url,
    )
    if (
        current.target_origin != identity_origin
        or current.target_url != identity_url
        or krisp and current.required_basis_marker != api_marker
    ):
        raise ValueError("h1_signup_identity_path_outside_scope")
    vault = get_orchestrator()._vault or PersonaVault()
    persona = vault.get_persona(job.persona_id)
    if (
        persona is None
        or not persona.email.strip()
        or hashlib.sha256(
            persona.email.strip().casefold().encode("utf-8")
        ).hexdigest() != job.h1_persona_email_hash
    ):
        raise ValueError("h1_signup_persona_changed")
    profile_ref = stable_hash("h1_account_verification_profile", {
        "job_id": job.job_id,
        "attempt_id": job.h1_attempt_id,
        "pending_window_id": job.pending_window_id,
        "native_session_id": job.native_session_id,
        "persona_id": job.persona_id,
        "persona_email_hash": job.h1_persona_email_hash,
        "recipe_id": job.recipe_id,
        "recipe_token": job.h1_recipe_token,
        "original_envelope_id": job.envelope_id,
        "original_envelope_signature": job.h1_envelope_signature,
        "target_origin": identity_origin,
        "identity_url": identity_url,
        "email_pointer": email_pointer,
        "auth_mode": auth_mode,
        "authentication_differential": (
            "credential_free_httpx_exact_redirect_then_bound_native_cookie_hydration"
            if auth_mode == "airtable_hydration_cookie"
            else "same_session_anonymous_denied_then_bearer_authenticated"
            if krisp else "same_session_xhr_login_redirect_then_authenticated"
            if auth_mode in {
                "cookie_only_xhr_login_redirect", "doppler_hydration_cookie",
            }
            else "same_session_cookie_omit_denied_then_authenticated"
        ),
        **({"airtable_identity_contract": {
            "anonymous_transport": AIRTABLE_ANONYMOUS_TRANSPORT,
            "authenticated_transport": "session_bound_native_cookie",
            "request_headers": airtable_anonymous_headers(credential_username),
            "anonymous_status": 301, "anonymous_location": AIRTABLE_ANONYMOUS_REDIRECT,
            "anonymous_content_type": "text/plain",
            "anonymous_body_bytes": len(AIRTABLE_ANONYMOUS_BODY),
            "anonymous_body_sha256": AIRTABLE_ANONYMOUS_BODY_SHA256,
            "authenticated_content_type": "text/html",
            "authenticated_max_bytes": MAX_AIRTABLE_IDENTITY_BYTES,
            "require_email_verified": True,
        }} if auth_mode == "airtable_hydration_cookie" else {}),
        "review_marker": current.required_basis_marker,
    })
    return profile_ref, current, persona, credential_username


@router.post("/signup/{job_id}/verification-review")
async def review_h1_signup_account_endpoint(
    job_id: str, req: AccountVerificationRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    job = _pending_job(job_id)
    try:
        profile_ref, current, _, credential_username = _review(
            job, identity_url=req.identity_url, email_pointer=req.email_pointer,
            auth_mode=req.auth_mode,
        )
    except (H1ActiveAdmissionError, ValueError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "profile_ref": profile_ref,
        "workflow": _WORKFLOW_PREFIX + profile_ref,
        "review_marker": current.required_basis_marker,
        "target_origin": current.target_origin,
        "target_handle": job.h1_target_handle,
        "researcher_identity": credential_username,
        "auth_mode": req.auth_mode,
        "pending_window_id": job.pending_window_id,
        "persona_id": job.persona_id,
    }


async def _confirm_rekey(job: SignupJob) -> bool:
    try:
        binding = await persona_session_binding(job.persona_id)
    except (DriverUnavailable, PersonaWindowUnavailable, ValueError):
        return False
    return binding.session_id == job.native_session_id and (
        canonical_origin(binding.current_url) is not None
        and canonical_origin(binding.current_url).as_url() == job.h1_target_origin
    )


async def _rekey_verified(job: SignupJob) -> None:
    try:
        await rekey_pending_persona_window(
            job.pending_window_id or "", job.persona_id, job.native_session_id or "",
        )
    except (DriverUnavailable, PersonaWindowUnavailable, ValueError):
        if not await _confirm_rekey(job):
            try:
                pending = await persona_session_binding(job.pending_window_id or "")
            except PersonaWindowUnavailable:
                job.state = SignupJobState.VERIFIED_WINDOW_LOST
                job.pending_window_id = None
                return
            except (DriverUnavailable, ValueError):
                job.state = SignupJobState.VERIFIED_PENDING_WINDOW
                return
            job.state = (
                SignupJobState.VERIFIED_PENDING_WINDOW
                if pending.session_id == job.native_session_id
                and canonical_origin(pending.current_url) is not None
                and canonical_origin(pending.current_url).as_url() == job.h1_target_origin
                else SignupJobState.VERIFIED_WINDOW_LOST
            )
            if job.state is SignupJobState.VERIFIED_WINDOW_LOST:
                job.pending_window_id = None
            return
    job.state = SignupJobState.VERIFIED
    job.pending_window_id = None


def _persist_verified_resume_receipt(job: SignupJob) -> None:
    """Keep same-origin, independently proven signups recoverable on restart."""

    identity_origin = canonical_origin(job.verification_identity_url or "")
    if (
        job.h1_recovery
        or job.state is not SignupJobState.VERIFIED
        or identity_origin is None
        or identity_origin.as_url() != job.h1_target_origin
    ):
        return
    from core.foundry.h1_verified_signup_receipt import save_verified_h1_receipt

    try:
        save_verified_h1_receipt(job)
    except (OSError, ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=409, detail="h1_verified_signup_receipt_unavailable",
        ) from exc


@router.post("/signup/{job_id}/verify-account")
async def verify_h1_signup_account_endpoint(
    job_id: str, req: VerifyAccountRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    job = _pending_job(job_id)
    async with get_orchestrator().verification_lock(job_id):
        if job.state is SignupJobState.VERIFIED:
            raise HTTPException(status_code=409, detail="h1_account_already_verified")
        if job.state is SignupJobState.VERIFIED_PENDING_WINDOW:
            if (
                job.verification_profile_ref != req.profile_ref
                or job.verification_envelope_id != req.envelope_id
                or job.verification_identity_url != req.identity_url
                or job.verification_email_pointer != req.email_pointer
                or job.verification_auth_mode != req.auth_mode
                or not (job.verified_account_record_id or job.recovery_session_record_id)
            ):
                raise HTTPException(status_code=409, detail="h1_account_rekey_proof_changed")
            await _rekey_verified(job)
            return job.to_dict()
        try:
            profile_ref, current, persona, credential_username = _review(
                job, identity_url=req.identity_url, email_pointer=req.email_pointer,
                auth_mode=req.auth_mode,
            )
            if required_per_request_header(
                current.program.policy, target_url=req.identity_url,
            ) is not None:
                raise ValueError("h1_native_per_request_attribution_unavailable")
            if req.profile_ref != profile_ref:
                raise ValueError("h1_account_verification_profile_changed")
            verification = get_envelope(req.envelope_id)
            workflow = _WORKFLOW_PREFIX + profile_ref
            if (
                verification is None
                or verification.envelope_id == job.envelope_id
                or verification.researcher_identity != credential_username
                or verification.target_handle != job.h1_target_handle
                or verification.authorized_origins != [current.target_origin]
                or verification.allowed_workflows != [workflow]
                or verification.provisioned_persona_ids_by_origin
                or verification.signup_persona_ids_by_origin
                or verification.signup_recipe_ids_by_origin
                or verification.signup_recipe_ids_by_origin_and_persona
                or verification.h1_capture_urls_by_origin_and_persona
                or current.required_basis_marker not in verification.authorization_basis.split()
                or profile_ref not in verification.authorization_basis.split()
                or req.auth_mode == "airtable_hydration_cookie"
                and verification.max_accounts_per_service != 0
            ):
                raise ValueError("h1_account_verification_envelope_invalid")
            verification.authorize_action(
                target_origin=current.target_origin, workflow=workflow,
            )
            verified_admission = current.admit(verification)
            if not verified_admission.allows(req.identity_url):
                raise ValueError("h1_account_verification_path_outside_scope")
        except (H1ActiveAdmissionError, ValueError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except Exception as exc:
            from core.foundry.authorization import AuthorizationDenied

            if isinstance(exc, AuthorizationDenied):
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            raise

        if req.envelope_id in job.verification_envelope_ids_used:
            raise HTTPException(status_code=409, detail="h1_account_verification_envelope_used")
        binding = await persona_session_binding(job.pending_window_id or "")
        if (
            binding.session_id != job.native_session_id
            or canonical_origin(binding.current_url) is None
            or canonical_origin(binding.current_url).as_url() != job.h1_target_origin
        ):
            raise HTTPException(status_code=409, detail="h1_account_pending_window_changed")

        def scope_filter(url: str) -> bool:
            return (
                url == req.identity_url
                and verified_admission.allows(url)
            )
        transport = SNDReplayTransport(scope_filter=scope_filter)
        pacer = _PACERS.setdefault(
            job.h1_target_handle or "", H1RequestPacer(minimum_interval_seconds=1.0),
        )
        response_truncated = False
        response_content_type = ""
        airtable_control: AirtableAnonymousControl | None = None
        is_airtable = req.auth_mode == "airtable_hydration_cookie"

        def authorize_airtable_request() -> None:
            retained = get_envelope(req.envelope_id)
            if retained is None or retained.to_dict() != verification.to_dict():
                raise ValueError("h1_account_verification_envelope_changed")
            retained.authorize_action(target_origin=current.target_origin, workflow=workflow)
            if not scope_filter(req.identity_url):
                raise ValueError("h1_account_verification_path_outside_scope")

        async def check_airtable_binding() -> None:
            authorize_airtable_request()
            observed = await persona_session_binding(job.pending_window_id or "")
            if (
                observed.session_id != binding.session_id
                or observed.current_url != binding.current_url
                or getattr(observed, "native_resource_manifest_digest", None)
                != getattr(binding, "native_resource_manifest_digest", None)
            ):
                raise ValueError("h1_account_pending_window_changed")
            authorize_airtable_request()

        async def raw_send(method: str, url: str, body: Any, **kw: Any) -> tuple[int, Any]:
            nonlocal response_truncated, response_content_type, airtable_control, verified_admission
            omit_credentials = kw.get("omit_credentials") is True
            if is_airtable:
                fresh_client = HackerOneClient()
                if fresh_client.credential_username() != credential_username:
                    raise ValueError("h1_signup_researcher_identity_changed")
                fresh = await asyncio.to_thread(
                    fetch_h1_active_snapshot, fresh_client,
                    handle=job.h1_target_handle or "", target_url=req.identity_url,
                )
                if (fresh.required_basis_marker != current.required_basis_marker
                        or fresh.target_origin != current.target_origin
                        or fresh.target_url != req.identity_url
                        or required_per_request_header(fresh.program.policy, target_url=req.identity_url) is not None):
                    raise ValueError("h1_account_verification_scope_changed")
                verified_admission = fresh.admit(verification)
                await check_airtable_binding()
            if job.h1_submit_at is not None:
                remaining = job.h1_submit_at + 1.0 - time.time()
                if remaining > 0:
                    await asyncio.sleep(remaining)
            await pacer.before_request()
            if is_airtable:
                await check_airtable_binding()
                if omit_credentials:
                    airtable_control = await fetch_airtable_anonymous_control(
                        researcher_username=credential_username,
                        authorize_request=authorize_airtable_request,
                    )
                    await check_airtable_binding()
                    response_truncated = airtable_control.body_truncated
                    response_content_type = airtable_control.content_type or ""
                    return airtable_control.status, airtable_control.normalized()
            native = await transport.send_bound(
                job.pending_window_id or "",
                job.native_session_id or "",
                ReplayRequest(
                    method=method, url=url, body=body,
                    headers=kw.get("headers", {}),
                    max_response_chars=(MAX_AIRTABLE_IDENTITY_BYTES if is_airtable
                                        else 1024 if omit_credentials else 32768),
                    redirect_mode="manual",
                ),
                **({"mender_stage_own_user_jwt": True}
                   if req.auth_mode == "mender_stage_own_user_jwt"
                   and not omit_credentials else {}),
                **({"krisp_stage_user_profile_bearer": True}
                   if req.auth_mode == "krisp_stage_user_profile_bearer"
                   and not omit_credentials else {}),
                **({"omit_credentials": True} if omit_credentials else {}),
                identity_verification=True,
            )
            if native.auth_mode != (
                "anonymous_cookie_omit" if omit_credentials else (
                    "cookie_only" if req.auth_mode in {
                        "cookie_only_xhr_login_redirect", "doppler_hydration_cookie",
                        "airtable_hydration_cookie",
                    }
                    else req.auth_mode
                )
            ):
                raise ValueError("native account verification auth mode changed")
            if is_airtable:
                await check_airtable_binding()
            response_truncated = native.response.body_truncated
            response_content_type = next(
                (value for key, value in native.response.headers.items()
                 if key.casefold() == "content-type"),
                "",
            ).split(";", 1)[0].strip().casefold()
            return native.response.status, native.response.body

        provenance = ProvenanceSink()
        provenance.record_context(
            target=current.target_origin, proof_mode="bounty_safe",
            policy_digest=current.review_digest,
        )
        executor = PolicyExecutor(
            raw_send,
            ExecutionPolicy(
                "bounty_safe", scope_filter=scope_filter,
                budget=ProofBudget(
                    max_total_requests=2,
                    max_requests_per_endpoint=2,
                    max_cross_object_reads=0,
                    max_privilege_mutations=0,
                    max_creates=0,
                    allow_delete=False,
                    allow_real_user_data_access=False,
                ),
            ),
            provenance,
        )
        job.verification_envelope_ids_used.add(req.envelope_id)
        identity_action = CandidateAction(
            "GET", req.identity_url,
            actor_persona_id=job.persona_id,
            target_owner_persona_id=job.persona_id,
            target_is_researcher_owned=True,
            expected_side_effect="none",
            proof_goal="h1_account_identity",
        )
        identity_headers = (
            {} if req.auth_mode == "krisp_stage_user_profile_bearer"
            else {"X-HackerOne-Research": credential_username}
        )
        if req.auth_mode in {
            "cookie_only_xhr_login_redirect", "doppler_hydration_cookie",
        }:
            identity_headers.update({
                "X-Requested-With": "XMLHttpRequest",
                "Accept": "application/json",
            })
        try:
            anonymous_status, anonymous_body = await executor.send_action(
                identity_action,
                headers=identity_headers,
                omit_credentials=True,
            )
        except Exception as exc:
            raise HTTPException(status_code=409, detail="h1_account_identity_unavailable") from exc
        if is_airtable:
            anonymous_denied = (
                airtable_control is not None and airtable_control.is_expected()
                and anonymous_status == airtable_control.status
                and anonymous_body == airtable_control.normalized()
            )
        elif req.auth_mode in {
            "cookie_only_xhr_login_redirect", "doppler_hydration_cookie",
        }:
            anonymous_denied = (
                anonymous_status == 200
                and not response_truncated
                and response_content_type == "application/json"
                and _anonymous_xhr_login_redirect(anonymous_body)
            )
        else:
            anonymous_denied = anonymous_status in {401, 403}
        if not anonymous_denied:
            raise HTTPException(
                status_code=409, detail="h1_account_identity_public_or_unproven",
            )
        try:
            status, body = await executor.send_action(
                identity_action,
                headers=identity_headers,
            )
        except Exception as exc:
            raise HTTPException(status_code=409, detail="h1_account_identity_unavailable") from exc
        if (
            status in {DENIED_STATUS, 301, 302, 303, 307, 308}
            or status != 200
            or response_truncated
            or not isinstance(body, str)
            or len(body) > (MAX_AIRTABLE_IDENTITY_BYTES if is_airtable else 32768)
            or is_airtable and len(body.encode("utf-8")) > MAX_AIRTABLE_IDENTITY_BYTES
        ):
            raise HTTPException(status_code=409, detail="h1_account_identity_unavailable")
        if is_airtable:
            identity = airtable_hydration_identity(body) if response_content_type == "text/html" else None
            selected = identity.email if identity is not None and identity.is_email_verified else None
        elif req.auth_mode == "doppler_hydration_cookie":
            selected = (
                doppler_hydration_email(body)
                if response_content_type == "text/html" else None
            )
        else:
            selected = _json_email(body, req.email_pointer)
        if selected is None or not hmac.compare_digest(
            selected.strip().casefold().encode("utf-8"),
            persona.email.strip().casefold().encode("utf-8"),
        ):
            raise HTTPException(status_code=409, detail="h1_account_identity_mismatch")
        if is_airtable:
            try:
                await check_airtable_binding()
            except Exception as exc:
                raise HTTPException(status_code=409, detail="h1_account_identity_unavailable") from exc
        provenance_root = provenance.root()
        identity_body_hash = body_hash(body)
        vault = get_orchestrator()._vault or PersonaVault()
        try:
            capsule_id, capsule_sha256 = vault.persist_h1_identity_capsule(
                provenance=provenance, policy_digest=current.review_digest,
                auth_mode=req.auth_mode, profile_ref=profile_ref,
            )
        except (OSError, ValueError) as exc:
            raise HTTPException(status_code=409, detail="h1_account_identity_capsule_unavailable") from exc
        evidence_ref = body_hash({
            "profile_ref": profile_ref,
            "verification_envelope_id": req.envelope_id,
            "verification_envelope_signature": verification.attestation_signature,
            "pending_window_id": job.pending_window_id,
            "native_session_id": job.native_session_id,
            "identity_body_hash": identity_body_hash,
            "anonymous_control_status": anonymous_status,
            **({"anonymous_control": airtable_control.normalized()}
               if is_airtable and airtable_control is not None else {}),
            "provenance_root": provenance_root,
            "capsule_id": capsule_id,
            "capsule_sha256": capsule_sha256,
        })
        if evidence_ref is None or provenance_root is None:
            raise HTTPException(status_code=409, detail="h1_account_identity_evidence_unavailable")
        if job.h1_recovery:
            # The old audit did not record its original envelope. A current
            # alias/session proof cannot establish which signup created it.
            try:
                proof = vault.record_h1_recovery_session(
                    attempt_id=job.h1_attempt_id or "",
                    service_handle=job.service_handle,
                    persona_id=job.persona_id,
                    recipe_id=job.recipe_id,
                    evidence_ref=evidence_ref,
                )
            except (OSError, ValueError) as exc:
                raise HTTPException(status_code=409, detail="h1_account_audit_unavailable") from exc
            job.recovery_session_record_id = proof.record_id
            job.recovery_session_evidence_ref = evidence_ref
        else:
            try:
                success = vault.record_verified_h1_account(
                    attempt_id=job.h1_attempt_id or "",
                    service_handle=job.service_handle,
                    persona_id=job.persona_id,
                    recipe_id=job.recipe_id,
                    evidence_ref=evidence_ref,
                )
            except (OSError, ValueError) as exc:
                raise HTTPException(status_code=409, detail="h1_account_audit_unavailable") from exc
            job.verified_account_record_id = success.record_id
        job.identity_provenance_root = provenance_root
        job.identity_capsule_id = capsule_id
        job.identity_capsule_sha256 = capsule_sha256
        job.verification_profile_ref = profile_ref
        job.verification_envelope_id = req.envelope_id
        job.verification_identity_url = req.identity_url
        job.verification_email_pointer = req.email_pointer
        job.verification_auth_mode = req.auth_mode
        job.state = SignupJobState.VERIFIED_PENDING_WINDOW
        await _rekey_verified(job)
        _persist_verified_resume_receipt(job)
        return job.to_dict()


@router.post("/signup/{job_id}/retry-window-rekey")
async def retry_h1_signup_window_rekey_endpoint(
    job_id: str, _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Retry the local handoff or durable receipt from audited identity proof."""

    job = get_orchestrator().get_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="h1_signup_job_unavailable")
    async with get_orchestrator().verification_lock(job_id):
        if (
            job.state is SignupJobState.VERIFIED
            and not job.h1_recovery
            and job.verified_account_record_id
            and job.identity_capsule_id
            and job.identity_capsule_sha256
            and job.identity_provenance_root
            and job.verification_profile_ref
            and job.verification_envelope_id
            and canonical_origin(job.verification_identity_url or "") is not None
            and canonical_origin(job.verification_identity_url or "").as_url()
            == job.h1_target_origin
        ):
            _persist_verified_resume_receipt(job)
            return job.to_dict()
        if (
            job.state is not SignupJobState.VERIFIED_PENDING_WINDOW
            or not (job.verified_account_record_id or job.recovery_session_record_id)
            or not job.identity_provenance_root
            or not job.verification_profile_ref
            or not job.verification_envelope_id
        ):
            raise HTTPException(status_code=409, detail="h1_account_rekey_proof_unavailable")
        await _rekey_verified(job)
        _persist_verified_resume_receipt(job)
        return job.to_dict()
