"""
core/foundry/signup.py — Phase 7-PF9: signup orchestration.

Ties the whole Foundry together. POST /v1/foundry/signup kicks off a
SignupJob: load the recipe + persona, launch a browser Driver, run the
RecipeReplayer with the singleton ChallengeBus as the challenge handler
— all in a background async task. The replay drives every boring step
and, at each anti-bot wall, hands off to the human via the bus. The
human resolves over HTTP (/challenges + /resolve); the replay resumes.

Why a background task: a signup can take minutes (a human solving a
CAPTCHA). The /signup POST returns immediately with a job id; the
caller polls /signup/{job_id} for progress. The challenge bus's future-
based handoff works because the background task and the /resolve
request share the one event loop + the one singleton bus.

Driver factory is injectable: production uses PlaywrightDriver.launch
(a real headful browser); tests inject a mock driver factory so the
orchestration is testable without a browser.

Secret hygiene: a completed job's `extracted` may contain API tokens
(the recipe's EXTRACT steps). The public job dict REDACTS extracted
values to length-only — the operator reads the actual token from the
job's secure detail path, not the status listing.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import time
import uuid
from copy import deepcopy
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Dict, Optional

if TYPE_CHECKING:
    from core.foundry.authorization import AuthorizationEnvelope
    from core.foundry.recipe import SignupRecipe
    from core.foundry.vault import ResearchPersona

logger = logging.getLogger(__name__)


class SignupJobState(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    UNVERIFIED = "unverified"
    VERIFIED_PENDING_WINDOW = "verified_pending_window"
    VERIFIED_WINDOW_LOST = "verified_window_lost"
    VERIFIED = "verified"
    FAILED = "failed"
    ABORTED = "aborted"


@dataclass
class SignupJob:
    job_id: str
    recipe_id: str
    persona_id: str
    service_handle: str
    state: SignupJobState = SignupJobState.PENDING
    error: Optional[str] = None
    # The authorization envelope this job ran under (PF11). Every job is
    # tied to the researcher's up-front judgment; the audit trail shows
    # which envelope authorized the execution.
    envelope_id: Optional[str] = None
    # Opaque SND identity for the retained native window. This is not a
    # target credential; it lets an authenticated local caller bind a later
    # session-scoped replay contract to the exact window the Swift node owns.
    native_session_id: Optional[str] = None
    h1_attempt_id: Optional[str] = None
    pending_window_id: Optional[str] = None
    h1_review_marker: Optional[str] = field(default=None, repr=False)
    h1_recipe_token: Optional[str] = field(default=None, repr=False)
    h1_envelope_signature: Optional[str] = field(default=None, repr=False)
    h1_persona_email_hash: Optional[str] = field(default=None, repr=False)
    h1_target_origin: Optional[str] = field(default=None, repr=False)
    h1_target_handle: Optional[str] = field(default=None, repr=False)
    h1_submit_at: Optional[float] = field(default=None, repr=False)
    h1_signup_wire_observation: Optional[dict[str, Any]] = field(
        default=None, repr=False,
    )
    h1_recovery: bool = False
    h1_resumed_from_receipt: bool = False
    h1_verified_resumed_from_receipt: bool = False
    h1_recovery_review_ref: Optional[str] = field(default=None, repr=False)
    recovery_session_record_id: Optional[str] = None
    recovery_session_evidence_ref: Optional[str] = None
    verified_account_record_id: Optional[str] = None
    identity_provenance_root: Optional[str] = None
    identity_capsule_id: Optional[str] = None
    identity_capsule_sha256: Optional[str] = None
    verification_profile_ref: Optional[str] = field(default=None, repr=False)
    verification_envelope_id: Optional[str] = field(default=None, repr=False)
    verification_identity_url: Optional[str] = field(default=None, repr=False)
    verification_email_pointer: Optional[str] = field(default=None, repr=False)
    verification_auth_mode: Optional[str] = field(default=None, repr=False)
    verification_envelope_ids_used: set[str] = field(default_factory=set, repr=False)
    # Filled when the replay finishes. The raw extracted dict (may hold
    # secrets) lives here; the public to_dict() redacts it.
    _outcome: Optional[Any] = None  # ReplayOutcome
    created_at: float = field(default_factory=time.time)
    finished_at: Optional[float] = None

    def to_dict(self, *, include_secrets: bool = False) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "job_id": self.job_id,
            "recipe_id": self.recipe_id,
            "persona_id": self.persona_id,
            "service_handle": self.service_handle,
            "state": self.state.value,
            "error": self.error,
            "envelope_id": self.envelope_id,
            "native_session_id": self.native_session_id,
            "h1_attempt_id": self.h1_attempt_id,
            "h1_signup_wire_observation": self.h1_signup_wire_observation,
            "h1_recovery": self.h1_recovery,
            "recovery_session_record_id": self.recovery_session_record_id,
            "recovery_session_evidence_ref": self.recovery_session_evidence_ref,
            "pending_window_id": self.pending_window_id,
            "verified_account_record_id": self.verified_account_record_id,
            "identity_provenance_root": self.identity_provenance_root,
            "identity_capsule_id": self.identity_capsule_id,
            "identity_capsule_sha256": self.identity_capsule_sha256,
            "account_verification_auth_mode": self.verification_auth_mode,
            "created_at": self.created_at,
            "finished_at": self.finished_at,
        }
        if self.h1_recovery:
            d["historical_signup_envelope_attribution"] = "unproven"
            d["submitted_attempt_transitioned_by_recovery"] = False
        if self.h1_resumed_from_receipt:
            d["h1_resumed_from_receipt"] = True
        if self.h1_verified_resumed_from_receipt:
            d["h1_verified_resumed_from_receipt"] = True
        if self._outcome is not None:
            extracted = dict(getattr(self._outcome, "extracted", {}) or {})
            if include_secrets:
                d["extracted"] = extracted
            else:
                # Redact to length-only so the listing never leaks a token.
                d["extracted_keys"] = {
                    k: f"<{len(str(v))} chars>" for k, v in extracted.items()
                }
            d["steps_executed"] = getattr(self._outcome, "steps_executed", 0)
            d["challenges_encountered"] = getattr(
                self._outcome, "challenges_encountered", 0
            )
            d["replay_state"] = getattr(
                getattr(self._outcome, "state", None), "value", None
            )
        return d


# DriverFactory: async callable () -> Driver. The orchestrator calls it
# to get a fresh driver per job, and closes the driver when done.
DriverFactory = Callable[[], Awaitable[Any]]


async def _default_driver_factory():
    """Launch the native GhostBrowser inside the Swift UI (SND)."""
    from core.foundry.driver_native import GhostNativeDriver
    return await GhostNativeDriver.launch(headless=False)


class SignupOrchestrator:
    """Runs signup jobs in the background, bridging the replayer to the
    challenge bus. Process-singleton (see get_orchestrator) so the
    router and the background tasks share job state + the bus."""

    def __init__(
        self,
        *,
        driver_factory: Optional[DriverFactory] = None,
        bus=None,
        vault=None,
    ):
        self._driver_factory = driver_factory or _default_driver_factory
        self._bus = bus
        self._vault = vault
        self._jobs: Dict[str, SignupJob] = {}
        self._tasks: Dict[str, asyncio.Task] = {}
        self._verification_locks: Dict[str, asyncio.Lock] = {}

    def verification_lock(self, job_id: str) -> asyncio.Lock:
        if job_id not in self._jobs:
            raise ValueError("signup job is unavailable")
        return self._verification_locks.setdefault(job_id, asyncio.Lock())

    def register_h1_recovery_job(self, job: SignupJob) -> None:
        """Track a fresh native login window without reserving a signup attempt."""

        if (
            not isinstance(job, SignupJob)
            or not job.h1_recovery
            or job.state is not SignupJobState.RUNNING
            or not job.h1_attempt_id
            or not job.pending_window_id
            or not job.native_session_id
            or job.job_id in self._jobs
            or any(
                existing.h1_attempt_id == job.h1_attempt_id
                and existing.state in {
                    SignupJobState.PENDING, SignupJobState.RUNNING,
                    SignupJobState.UNVERIFIED,
                    SignupJobState.VERIFIED_PENDING_WINDOW,
                    SignupJobState.VERIFIED,
                }
                for existing in self._jobs.values()
            )
        ):
            raise ValueError("H1 recovery job binding is unavailable")
        self._jobs[job.job_id] = job

    def abandon_h1_recovery_job(self, job: SignupJob) -> None:
        if self._jobs.get(job.job_id) is job and job.state is SignupJobState.RUNNING:
            self._jobs.pop(job.job_id)

    def register_h1_resumed_job(self, job: SignupJob) -> None:
        """Restore one still-unverified attempt after native window rebind."""

        if (
            not isinstance(job, SignupJob)
            or job.state is not SignupJobState.UNVERIFIED
            or job.h1_recovery
            or not job.h1_resumed_from_receipt
            or not job.h1_attempt_id
            or not job.pending_window_id
            or not job.native_session_id
            or not job.h1_review_marker
            or not job.h1_recipe_token
            or not job.h1_envelope_signature
            or not job.h1_persona_email_hash
            or not job.h1_target_origin
            or not job.h1_target_handle
            or job.h1_submit_at is None
            or job.job_id in self._jobs
            or any(
                existing.h1_attempt_id == job.h1_attempt_id
                or existing.pending_window_id == job.pending_window_id
                for existing in self._jobs.values()
            )
        ):
            raise ValueError("H1 pending job rebind is unavailable")
        self._jobs[job.job_id] = job

    def register_h1_verified_resumed_job(self, job: SignupJob) -> None:
        """Restore a durable verified job after its exact native window rebind."""

        if (
            not isinstance(job, SignupJob)
            or job.state is not SignupJobState.VERIFIED
            or job.h1_recovery
            or not job.h1_verified_resumed_from_receipt
            or job.pending_window_id is not None
            or not job.h1_attempt_id
            or not job.native_session_id
            or not job.h1_review_marker
            or not job.h1_recipe_token
            or not job.h1_envelope_signature
            or not job.h1_persona_email_hash
            or not job.h1_target_origin
            or not job.h1_target_handle
            or not job.envelope_id
            or not job.verified_account_record_id
            or not job.identity_provenance_root
            or not job.identity_capsule_id
            or not job.identity_capsule_sha256
            or job.job_id in self._jobs
            or any(
                existing.h1_attempt_id == job.h1_attempt_id
                or existing.persona_id == job.persona_id
                and existing.native_session_id == job.native_session_id
                for existing in self._jobs.values()
            )
        ):
            raise ValueError("H1 verified job rebind is unavailable")
        self._jobs[job.job_id] = job

    def _get_bus(self):
        if self._bus is not None:
            return self._bus
        from core.foundry.challenges import get_challenge_bus
        return get_challenge_bus()

    async def start(
        self, recipe_id: str, persona_id: str, *, envelope_id: Optional[str] = None,
        native_egress_origin: Optional[str] = None,
        h1_credential_username: Optional[str] = None,
        reviewed_objects: Optional[
            tuple[SignupRecipe, ResearchPersona, AuthorizationEnvelope, str]
        ] = None,
    ) -> SignupJob:
        """Load recipe + persona, ENFORCE the authorization envelope,
        create a job, launch the background replay. Returns the job
        immediately (state PENDING/RUNNING).

        The envelope is the precondition that makes "automates execution,
        not judgment" real: the researcher's up-front authorization
        (PF11) is checked BEFORE any browser launch. An action against a
        target the envelope doesn't authorize, or a workflow it doesn't
        permit, is refused here — execution never reaches the wire.

        An autonomous scan supplies native_egress_origin to confine its
        browser to the exact scope-checked recipe origin before replay.

        Raises:
          ValueError  — recipe/persona missing, or persona lacks a field
                        the recipe needs (fail fast).
          AuthorizationDenied — the envelope doesn't authorize this
                        action (no envelope, expired, off-scope, or
                        workflow not permitted).
        """
        from core.foundry.authorization import (
            AuthorizationDenied, get_envelope,
        )
        from core.foundry.krisp_stage_recipe import (
            AUTHORIZED_ORIGINS as KRISP_STAGE_AUTHORIZED_ORIGINS,
            CHALLENGE_RESOURCE_PROFILE,
            ORIGIN as KRISP_STAGE_ORIGIN,
            SERVICE_HANDLE as KRISP_STAGE_WORKFLOW,
            is_reviewed_krisp_stage_signup_recipe,
            touches_krisp_stage_signup,
        )
        from core.foundry.h1_staged_signup import (
            is_reviewed_h1_signup_recipe,
            requires_h1_signup_review,
        )
        from core.foundry.h1_recaptcha_profile import (
            RECAPTCHA_V3_SIGNUP_PROFILE,
            recaptcha_v3_signup_page_url,
        )
        from core.foundry.recipe_store import load_recipe
        from core.foundry.vault import PersonaVault

        if reviewed_objects is not None:
            recipe, reviewed_persona, envelope, review_marker = deepcopy(reviewed_objects)
            common_binding_invalid = (
                recipe.recipe_id != recipe_id
                or reviewed_persona.persona_id != persona_id
                or envelope.envelope_id != envelope_id
                or native_egress_origin != recipe.origin
            )
            if touches_krisp_stage_signup(recipe):
                if (
                    common_binding_invalid
                    or h1_credential_username is None
                    or native_egress_origin != KRISP_STAGE_ORIGIN
                    or envelope.target_handle != "krisp"
                    or envelope.researcher_identity != h1_credential_username
                    or envelope.authorized_origins != list(KRISP_STAGE_AUTHORIZED_ORIGINS)
                    or envelope.allowed_workflows != [KRISP_STAGE_WORKFLOW]
                    or envelope.signup_recipe_ids_by_origin.get(KRISP_STAGE_ORIGIN)
                    != recipe_id
                    or envelope.signup_recipe_ids_by_origin_and_persona
                    or envelope.h1_capture_urls_by_origin_and_persona
                    or persona_id not in envelope.signup_persona_ids_by_origin.get(
                        KRISP_STAGE_ORIGIN, []
                    )
                    or not reviewed_persona.email.strip().lower().endswith(
                        "@wearehackerone.com"
                    )
                    or review_marker not in envelope.authorization_basis.split()
                    or not is_reviewed_krisp_stage_signup_recipe(
                        recipe, review_marker,
                        api_review_marker=recipe.provenance.get("h1_api_review_marker"),
                        credential_username=h1_credential_username,
                    )
                    or not is_reviewed_h1_signup_recipe(
                        recipe, reviewed_persona, envelope, review_marker,
                        credential_username=h1_credential_username,
                    )
                ):
                    raise AuthorizationDenied("reviewed Krisp signup binding changed")
            elif (
                common_binding_invalid
                or not requires_h1_signup_review(recipe, envelope)
                or not is_reviewed_h1_signup_recipe(
                    recipe, reviewed_persona, envelope, review_marker,
                    credential_username=h1_credential_username,
                )
            ):
                raise AuthorizationDenied("reviewed H1 signup binding changed")
        else:
            recipe = load_recipe(recipe_id)
            if h1_credential_username is not None:
                raise AuthorizationDenied("H1 credential identity requires current review")
        if recipe is None:
            raise ValueError(f"recipe {recipe_id!r} not found")
        if reviewed_objects is None and requires_h1_signup_review(recipe, None):
            raise AuthorizationDenied("H1 staging signup requires current H1 review")

        # ── Authorization gate (PF11) — judgment is a precondition. ──
        if envelope_id is None:
            raise AuthorizationDenied(
                "an authorization envelope is required before signup execution"
            )
        if reviewed_objects is None:
            envelope = get_envelope(envelope_id)
        if envelope is None:
            raise AuthorizationDenied(
                f"no authorization envelope {envelope_id!r} — the Foundry "
                f"refuses to create accounts without the researcher's "
                f"up-front authorization. Create one with create_envelope()."
            )
        if envelope.envelope_id != envelope_id:
            raise AuthorizationDenied("authorization envelope ID changed")
        if (
            reviewed_objects is None
            and requires_h1_signup_review(recipe, envelope)
        ):
            raise AuthorizationDenied("H1 staging signup requires current H1 review")
        # The workflow is the recipe's service handle; the target is the
        # recipe's origin. Both must be inside the envelope.
        envelope.authorize_action(
            target_origin=recipe.origin,
            workflow=recipe.service_handle,
        )
        if native_egress_origin is not None:
            from core.base.scope import canonical_origin

            recipe_origin = canonical_origin(recipe.origin)
            if (
                recipe_origin is None
                or native_egress_origin != recipe_origin.as_url()
            ):
                raise AuthorizationDenied(
                    "native egress origin must equal the authorized recipe origin"
                )
        auth_proof = envelope.authorization_proof(
            audit_reference=f"job:signup:{recipe_id}"
        )
        if not auth_proof:
            raise AuthorizationDenied("envelope is UNAPPROVED. Cannot launch.")

        vault = self._vault or PersonaVault(
            max_accounts_per_service=envelope.max_accounts_per_service,
            window_seconds=envelope.rate_limit_window_days * 24 * 3600,
        )
        persona = (
            reviewed_persona if reviewed_objects is not None
            else vault.get_persona(persona_id)
        )
        if persona is None:
            raise ValueError(f"persona {persona_id!r} not found")

        recipe.derive_required_persona_fields()
        missing = persona.missing_fields_for(recipe.required_persona_fields)
        if missing:
            raise ValueError(
                f"persona {persona_id!r} is missing fields the recipe "
                f"needs: {missing}"
            )

        job = SignupJob(
            job_id=uuid.uuid4().hex,
            recipe_id=recipe_id,
            persona_id=persona_id,
            service_handle=recipe.service_handle,
            state=SignupJobState.PENDING,
            envelope_id=envelope_id,
        )
        if h1_credential_username is not None:
            from core.foundry.h1_staged_signup import h1_signup_recipe_review_token

            job.h1_review_marker = review_marker
            job.h1_recipe_token = h1_signup_recipe_review_token(recipe)
            job.h1_envelope_signature = envelope.attestation_signature
            job.h1_persona_email_hash = hashlib.sha256(
                reviewed_persona.email.strip().casefold().encode("utf-8")
            ).hexdigest()
            job.h1_target_origin = recipe.origin
            job.h1_target_handle = envelope.target_handle
        challenge_profile = None
        if reviewed_objects is not None and touches_krisp_stage_signup(recipe):
            challenge_profile = CHALLENGE_RESOURCE_PROFILE
        elif (
            h1_credential_username is not None
            and recipe.provenance.get("challenge_resource_profile")
            == RECAPTCHA_V3_SIGNUP_PROFILE
        ):
            if recaptcha_v3_signup_page_url(recipe) != recipe.steps[0].url:
                raise AuthorizationDenied("reviewed reCAPTCHA signup page changed")
            challenge_profile = RECAPTCHA_V3_SIGNUP_PROFILE

        self._jobs[job.job_id] = job

        task = asyncio.create_task(
            self._run_job(
                job, recipe, persona, vault, envelope,
                native_egress_origin=native_egress_origin,
                challenge_resource_profile=challenge_profile,
                h1_research_username=(
                    h1_credential_username
                    if h1_credential_username is not None else (
                        recipe.provenance.get("h1_researcher_username")
                        if reviewed_objects is not None else None
                    )
                ),
                h1_account_truth_required=h1_credential_username is not None,
            ),
            name=f"signup-{job.job_id[:8]}",
        )
        self._tasks[job.job_id] = task
        return job

    async def _run_job(
        self, job: SignupJob, recipe, persona, vault, envelope, *,
        native_egress_origin: Optional[str] = None,
        challenge_resource_profile: Optional[str] = None,
        h1_research_username: Optional[str] = None,
        h1_account_truth_required: bool = False,
    ) -> None:
        from core.foundry.replay import RecipeReplayer, ReplayState
        from core.foundry.h1_recaptcha_profile import (
            RECAPTCHA_V3_SIGNUP_PROFILE,
            recaptcha_v3_signup_page_url,
        )
        from core.foundry.krisp_stage_recipe import (
            CHALLENGE_RESOURCE_PROFILE,
        )

        job.state = SignupJobState.RUNNING
        driver = None
        retained_for_persona = False
        pending_receipt_written = False
        h1_attempt = None
        h1_submitted = False
        resource_manifest = None
        try:
            from core.foundry.authorization import get_envelope

            persisted_envelope = get_envelope(job.envelope_id or "")
            if (
                persisted_envelope is None
                or persisted_envelope.envelope_id != envelope.envelope_id
                or persisted_envelope.attestation_signature
                != envelope.attestation_signature
                or not persisted_envelope.signature_is_valid()
            ):
                raise RuntimeError("authorization envelope changed before replay")
            envelope.authorize_action(
                target_origin=recipe.origin,
                workflow=recipe.service_handle,
            )
            if h1_account_truth_required:
                from core.bounty.h1_active_admission import fetch_h1_active_snapshot
                from core.bounty.h1_attribution import required_per_request_header
                from core.bounty.h1_client import HackerOneClient

                client = HackerOneClient()
                if client.credential_username() != h1_research_username:
                    raise RuntimeError("H1 credential identity changed before replay")
                current = await asyncio.to_thread(
                    fetch_h1_active_snapshot, client,
                    handle=envelope.target_handle,
                    target_url=recipe.steps[0].url,
                )
                if (
                    current.required_basis_marker != job.h1_review_marker
                    or current.target_origin != recipe.origin
                    or current.target_url != recipe.steps[0].url
                ):
                    raise RuntimeError("H1 active review changed before replay")
                current.admit(persisted_envelope)
                from core.bounty.h1_native_resources import (
                    authorize_native_resource_manifest, native_resource_scope_url,
                )
                from core.foundry.h1_staged_signup import h1_signup_resource_manifest

                resource_manifest = h1_signup_resource_manifest(
                    recipe, current.required_basis_marker,
                    envelope=persisted_envelope,
                )
                if resource_manifest is not None:
                    if native_egress_origin != recipe.origin:
                        raise RuntimeError("H1 resource manifest requires native lockdown")
                    resource_manifest = authorize_native_resource_manifest(
                        resource_manifest, current, persisted_envelope,
                    )
                if required_per_request_header(
                    current.program.policy, target_url=recipe.steps[0].url,
                ) is not None:
                    raise RuntimeError(
                        "h1_native_per_request_attribution_unavailable"
                    )
                h1_attempt = vault.reserve_h1_signup_attempt(
                    persona_id=persona.persona_id,
                    service_handle=recipe.service_handle,
                    recipe_id=recipe.recipe_id,
                    max_attempts=envelope.max_accounts_per_service,
                    window_seconds=envelope.rate_limit_window_days * 86400,
                )
                job.h1_attempt_id = h1_attempt.record_id
            driver = await self._driver_factory()
            native_session_id = getattr(driver, "session_id", None)
            if isinstance(native_session_id, str) and native_session_id:
                job.native_session_id = native_session_id
            restrict_to_origins = getattr(driver, "restrict_to_origins", None)
            if native_egress_origin is not None and not callable(restrict_to_origins):
                raise RuntimeError("native egress fence unavailable")
            if callable(restrict_to_origins):
                if challenge_resource_profile is not None:
                    from core.foundry.krisp_stage_recipe import (
                        AUTHORIZED_ORIGINS as KRISP_STAGE_AUTHORIZED_ORIGINS,
                    )
                    if challenge_resource_profile == CHALLENGE_RESOURCE_PROFILE:
                        allowed_origins = list(KRISP_STAGE_AUTHORIZED_ORIGINS)
                    elif (
                        challenge_resource_profile == RECAPTCHA_V3_SIGNUP_PROFILE
                        and h1_account_truth_required
                        and native_egress_origin is not None
                        and recaptcha_v3_signup_page_url(recipe) == recipe.steps[0].url
                    ):
                        allowed_origins = [native_egress_origin]
                    else:
                        raise RuntimeError("unsupported native challenge profile")
                else:
                    allowed_origins = (
                        [native_egress_origin]
                        if native_egress_origin is not None
                        else envelope.authorized_origins
                    )
                if native_egress_origin is not None:
                    kwargs = {"lockdown_mode": True}
                    if challenge_resource_profile is not None:
                        kwargs["challenge_resource_profile"] = challenge_resource_profile
                    if challenge_resource_profile == RECAPTCHA_V3_SIGNUP_PROFILE:
                        kwargs["challenge_page_url"] = recipe.steps[0].url
                    if resource_manifest is not None:
                        kwargs["native_resource_manifest"] = resource_manifest
                        kwargs["native_resource_manifest_digest"] = recipe.provenance[
                            "native_resource_manifest_digest"
                        ]
                    await restrict_to_origins(allowed_origins, **kwargs)
                else:
                    await restrict_to_origins(allowed_origins)
            if h1_research_username is not None:
                set_research_username = getattr(driver, "set_h1_research_username", None)
                if not callable(set_research_username):
                    raise RuntimeError("native H1 research header is unavailable")
                set_research_username(h1_research_username)
            if challenge_resource_profile == CHALLENGE_RESOURCE_PROFILE:
                start_wire = getattr(
                    driver, "start_krisp_signup_wire_diagnostic", None,
                )
                if not callable(start_wire):
                    raise RuntimeError("Krisp signup wire diagnostic is unavailable")
                await start_wire()
            replayer = RecipeReplayer(driver, vault=vault)

            async def mark_h1_submit(step_index: int) -> None:
                nonlocal h1_submitted, retained_for_persona
                nonlocal pending_receipt_written
                if h1_attempt is None:
                    raise RuntimeError("H1 signup attempt is unavailable")
                from core.bounty.h1_active_admission import fetch_h1_active_snapshot
                from core.bounty.h1_client import HackerOneClient
                from core.foundry.h1_staged_signup import (
                    h1_signup_recipe_review_token,
                    is_reviewed_h1_signup_recipe,
                )
                from core.foundry.recipe import StepKind

                persisted_envelope = get_envelope(job.envelope_id or "")
                if (
                    persisted_envelope is None
                    or persisted_envelope.to_dict() != envelope.to_dict()
                    or not persisted_envelope.signature_is_valid()
                ):
                    raise RuntimeError("H1 signup envelope changed before submit")
                if (
                    h1_research_username is None
                    or job.h1_review_marker is None
                    or job.h1_recipe_token != h1_signup_recipe_review_token(recipe)
                    or not is_reviewed_h1_signup_recipe(
                        recipe, persona, persisted_envelope,
                        job.h1_review_marker,
                        credential_username=h1_research_username,
                    )
                ):
                    raise RuntimeError("H1 signup recipe binding changed before submit")
                client = HackerOneClient()
                if client.credential_username() != h1_research_username:
                    raise RuntimeError("H1 credential identity changed before submit")
                current = await asyncio.to_thread(
                    fetch_h1_active_snapshot, client,
                    handle=persisted_envelope.target_handle,
                    target_url=recipe.steps[0].url,
                )
                if (
                    current.required_basis_marker != job.h1_review_marker
                    or current.target_origin != recipe.origin
                    or current.target_url != recipe.steps[0].url
                ):
                    raise RuntimeError("H1 active review changed before submit")
                admission = current.admit(persisted_envelope)
                if resource_manifest is not None:
                    authorize_native_resource_manifest(
                        resource_manifest, current, persisted_envelope,
                    )
                if any(
                    not isinstance(step.url, str)
                    or not admission.allows(native_resource_scope_url(step.url, resource_manifest))
                    for step in recipe.steps if step.kind is StepKind.NAVIGATE
                ):
                    raise RuntimeError("H1 signup navigation left scope before submit")
                if challenge_resource_profile == CHALLENGE_RESOURCE_PROFILE:
                    from core.foundry.krisp_stage_recipe import (
                        API_ORIGIN as KRISP_STAGE_API_ORIGIN,
                        API_SIGNUP_URLS as KRISP_STAGE_API_SIGNUP_URLS,
                    )
                    api_current = await asyncio.to_thread(
                        fetch_h1_active_snapshot, client,
                        handle=persisted_envelope.target_handle,
                        target_url=KRISP_STAGE_API_SIGNUP_URLS[0],
                    )
                    if (
                        api_current.target_origin != KRISP_STAGE_API_ORIGIN
                        or api_current.target_url != KRISP_STAGE_API_SIGNUP_URLS[0]
                        or api_current.required_basis_marker
                        != recipe.provenance.get("h1_api_review_marker")
                    ):
                        raise RuntimeError("H1 signup API review changed before submit")
                    api_admission = api_current.admit(persisted_envelope)
                    if any(
                        not api_admission.allows(url)
                        for url in KRISP_STAGE_API_SIGNUP_URLS
                    ):
                        raise RuntimeError("H1 signup API endpoint left scope before submit")
                at = time.time()
                persisted_envelope.authorize_action(
                    target_origin=recipe.origin,
                    workflow=recipe.service_handle,
                    now=at,
                )
                vault.transition_h1_signup_attempt(
                    attempt_id=h1_attempt.record_id,
                    service_handle=recipe.service_handle,
                    persona_id=persona.persona_id,
                    recipe_id=recipe.recipe_id,
                    outcome="submitted_unverified",
                    evidence_ref=vault._h1_attempt_evidence(
                        h1_attempt.record_id, f"submit_step_{step_index}", at,
                    ),
                    now=at,
                )
                h1_submitted = True
                job.h1_submit_at = at
                if any(
                    step.metadata.get("email_code_confirmation_submit") is True
                    for step in recipe.steps[step_index + 1:]
                ):
                    # Keep the exact native window recoverable while the
                    # operator waits for its email code. The first submit is
                    # already counted, but the click has not yet dispatched.
                    retain = getattr(driver, "retain_for_persona", None)
                    if not callable(retain):
                        raise RuntimeError("H1 staged signup native retention unavailable")
                    pending_window_id = uuid.uuid4().hex
                    await retain(pending_window_id, pending_verification=True)
                    job.pending_window_id = pending_window_id
                    retained_for_persona = True
                    from core.foundry.h1_pending_signup_receipt import (
                        save_pending_h1_receipt,
                    )

                    save_pending_h1_receipt(job)
                    pending_receipt_written = True

            outcome = await replayer.run(
                recipe, persona, challenge_handler=self._get_bus().as_handler(),
                audit_account_creation=not h1_account_truth_required,
                on_account_creation_submit=(
                    mark_h1_submit if h1_account_truth_required else None
                ),
            )
            job._outcome = outcome
            job.state = {
                ReplayState.COMPLETED: SignupJobState.COMPLETED,
                ReplayState.ABORTED: SignupJobState.ABORTED,
            }.get(outcome.state, SignupJobState.FAILED)
            job.error = outcome.error
            if h1_account_truth_required:
                if h1_submitted:
                    # A later recipe observation can fail after the submit
                    # reached the target. Keep that exact window available
                    # for diagnosis and independent account verification.
                    job.state = SignupJobState.UNVERIFIED
                elif job.state is SignupJobState.COMPLETED:
                    job.state = SignupJobState.FAILED
                    job.error = "reviewed H1 signup submitted no account creation"
            retain = getattr(driver, "retain_for_persona", None)
            if job.state is SignupJobState.COMPLETED and callable(retain):
                try:
                    await retain(persona.persona_id)
                    retained_for_persona = True
                except Exception as e:
                    logger.warning(
                        "[signup] completed job %s could not retain its native "
                        "persona window: %s",
                        job.job_id,
                        e,
                    )
        except asyncio.CancelledError:
            # A dispatched submit may already have created an account. Preserve
            # that uncertainty and its exact pending window for identity proof;
            # the existing finally releases only unsubmitted reservations.
            job.state = (
                SignupJobState.UNVERIFIED if h1_submitted else SignupJobState.ABORTED
            )
            job.error = "signup_cancelled"
            raise
        except Exception as e:
            job.state = (
                SignupJobState.UNVERIFIED if h1_submitted else SignupJobState.FAILED
            )
            job.error = f"{type(e).__name__}: {e}"
            logger.warning("[signup] job %s failed: %s", job.job_id, e)
        finally:
            if (
                challenge_resource_profile == CHALLENGE_RESOURCE_PROFILE
                and driver is not None
            ):
                from core.foundry.krisp_stage_recipe import (
                    normalize_krisp_stage_wire_snapshot,
                )

                if h1_submitted:
                    # Let an in-flight fetch/XHR terminal event arrive after
                    # the recipe's bounded post-click observation expires.
                    await asyncio.sleep(2.0)
                snapshot_wire = getattr(driver, "krisp_signup_wire_snapshot", None)
                try:
                    if not callable(snapshot_wire):
                        raise RuntimeError("Krisp signup wire snapshot is unavailable")
                    job.h1_signup_wire_observation = (
                        normalize_krisp_stage_wire_snapshot(await snapshot_wire())
                    )
                except (RuntimeError, ValueError, TimeoutError) as exc:
                    job.h1_signup_wire_observation = {
                        "hook_ready": False,
                        "observation_state": "unavailable",
                        "events": [],
                    }
                    logger.warning(
                        "[signup] job %s wire snapshot unavailable: %s",
                        job.job_id, type(exc).__name__,
                    )
            if (
                h1_submitted and job.state is SignupJobState.UNVERIFIED
                and driver is not None and not retained_for_persona
            ):
                retain = getattr(driver, "retain_for_persona", None)
                if callable(retain):
                    pending_window_id = uuid.uuid4().hex
                    try:
                        await retain(pending_window_id, pending_verification=True)
                        job.pending_window_id = pending_window_id
                        retained_for_persona = True
                    except Exception as e:
                        logger.warning(
                            "[signup] unverified H1 job %s could not retain its "
                            "pending window: %s", job.job_id, e,
                        )
            if (
                h1_submitted and job.state is SignupJobState.UNVERIFIED
                and retained_for_persona and job.pending_window_id
                and not pending_receipt_written
            ):
                try:
                    from core.foundry.h1_pending_signup_receipt import (
                        save_pending_h1_receipt,
                    )

                    save_pending_h1_receipt(job)
                except (OSError, ValueError) as e:
                    logger.warning(
                        "[signup] unverified H1 job %s restart receipt "
                        "unavailable: %s", job.job_id, type(e).__name__,
                    )
            if h1_attempt is not None and not h1_submitted:
                try:
                    at = time.time()
                    vault.transition_h1_signup_attempt(
                        attempt_id=h1_attempt.record_id,
                        service_handle=recipe.service_handle,
                        persona_id=persona.persona_id,
                        recipe_id=recipe.recipe_id,
                        outcome="released",
                        evidence_ref=vault._h1_attempt_evidence(
                            h1_attempt.record_id,
                            f"no_submit_{job.state.value}", at,
                        ),
                        now=at,
                    )
                except (OSError, ValueError) as e:
                    logger.warning(
                        "[signup] unsubmitted H1 attempt %s release failed: %s",
                        h1_attempt.record_id, e,
                    )
            job.finished_at = time.time()
            if driver is not None and not retained_for_persona:
                close = getattr(driver, "close", None)
                if callable(close):
                    try:
                        await close()
                    except Exception:
                        pass
            self._tasks.pop(job.job_id, None)

    def get_job(self, job_id: str) -> Optional[SignupJob]:
        return self._jobs.get(job_id)

    async def cancel_job(self, job_id: str) -> Optional[SignupJob]:
        """Stop one replay and wait for its exact task's retention/cleanup.

        A second caller must not cancel the first cancellation's finalization.
        If this waiter is itself cancelled, finish waiting before propagating
        that cancellation so callers never mistake a live replay for a stop.
        """
        job = self._jobs.get(job_id)
        task = self._tasks.get(job_id)
        if job is None or task is None:
            return job
        if (not task.done() and not task.cancelling()
                and job.state in {SignupJobState.PENDING, SignupJobState.RUNNING}):
            task.cancel()
        waiter_cancelled = False
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                if not task.done():
                    waiter_cancelled = True
        if not task.cancelled():
            task.result()
        # A task cancelled before its first coroutine step has no finally yet.
        if task.cancelled() and job.state is SignupJobState.PENDING:
            job.state = SignupJobState.ABORTED
            job.error = "signup_cancelled"
            job.finished_at = time.time()
        if self._tasks.get(job_id) is task:
            self._tasks.pop(job_id)
        if waiter_cancelled:
            raise asyncio.CancelledError
        return job

    async def wait_for_job(
        self, job_id: str, *, timeout_seconds: float = 60.0
    ) -> Optional[SignupJob]:
        """Wait boundedly without cancelling a challenge handoff in progress."""
        task = self._tasks.get(job_id)
        if task is not None:
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout_seconds)
            except TimeoutError:
                pass
        return self._jobs.get(job_id)

    def list_jobs(self) -> list:
        return list(self._jobs.values())


# ─────────────────────────── singleton ───────────────────────────


_ORCH_SINGLETON: Optional[SignupOrchestrator] = None


def get_orchestrator(
    *, driver_factory: Optional[DriverFactory] = None,
) -> SignupOrchestrator:
    """Process-wide SignupOrchestrator. driver_factory only applies on
    first call (singleton creation)."""
    global _ORCH_SINGLETON
    if _ORCH_SINGLETON is None:
        _ORCH_SINGLETON = SignupOrchestrator(driver_factory=driver_factory)
    return _ORCH_SINGLETON


def _reset_orchestrator_for_tests(
    *, driver_factory: Optional[DriverFactory] = None,
    bus=None, vault=None,
) -> SignupOrchestrator:
    """Test-only: replace the singleton with a fresh, fully-injected
    orchestrator."""
    global _ORCH_SINGLETON
    _ORCH_SINGLETON = SignupOrchestrator(
        driver_factory=driver_factory, bus=bus, vault=vault,
    )
    return _ORCH_SINGLETON
