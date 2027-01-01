"""Compose recorded Foundry account acquisition with the existing scan path.

Profiles are operator configuration, not target authority. Every execution
revalidates their signed parent, current HackerOne review, and recipe bindings.
Login recovery never creates another signup receipt or retries registration.
"""

from __future__ import annotations

import asyncio
import secrets
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable

from core.base.scope import canonical_origin
from core.bounty.h1_client import HackerOneClient
from core.foundry.authorization import AuthorizationEnvelope, save_envelope
from core.foundry.recipe import StepKind
from core.foundry.recipe_store import load_recipe
from core.foundry.signup import SignupJobState, get_orchestrator
from core.foundry.target_accounts import (
    TargetAccountProfile, list_target_account_profiles, load_target_account_profile,
    validate_target_account_authorization,
)
from core.foundry.vault import PersonaVault


WORKFLOW = "h1_account_acquisition"
ELECTION_WORKFLOW = "behavioral_object_authorization"
_LOCK = asyncio.Lock()


class AccountFlowError(ValueError):
    """A stable, credential-free reason the account phase cannot continue."""


@dataclass(frozen=True)
class AccountFlowPlan:
    profile: TargetAccountProfile
    parent_signature: str
    review_marker: str
    persona_ids: tuple[str, ...]
    known_persona_ids: tuple[str, ...]
    election_envelope_id: str


async def resolve_account_program(target_url: str) -> str:
    """Prefer an explicitly configured exact-origin program, otherwise discover."""
    from core.bounty.h1_target_resolution import resolve_h1_program_handle

    origin = canonical_origin(target_url)
    if origin is None or origin.scheme != "https":
        raise AccountFlowError("h1_account_flow_https_target_required")
    handles = {
        profile.program_handle
        for profile in list_target_account_profiles(origin=origin.as_url())
    }
    if len(handles) > 1:
        raise AccountFlowError("h1_account_flow_program_ambiguous")
    if handles:
        return next(iter(handles))
    return await asyncio.to_thread(
        resolve_h1_program_handle, HackerOneClient(), target_url=target_url,
    )


def _parent(profile: TargetAccountProfile, marker: str) -> AuthorizationEnvelope:
    try:
        parent = validate_target_account_authorization(profile)
    except ValueError as exc:
        raise AccountFlowError("h1_account_flow_authority_changed") from exc
    if (
        parent is None or not parent.is_approved()
        or parent.target_handle != profile.program_handle
        or parent.authorized_origins != [profile.origin]
        or not parent.permits_workflow(WORKFLOW)
        or not parent.permits_workflow(ELECTION_WORKFLOW)
        or marker not in parent.authorization_basis.split()
        or parent.max_accounts_per_service < profile.max_accounts
    ):
        raise AccountFlowError("h1_account_flow_authority_changed")
    return parent


def _child(
    parent: AuthorizationEnvelope, *, workflow: str, markers: list[str],
    accounts: int = 0, provisioned: list[str] | None = None,
    signup: list[str] | None = None, recipe_id: str | None = None,
) -> AuthorizationEnvelope:
    """Derive exact-action authority with no larger lifetime or account budget."""
    if not parent.is_approved() or accounts > parent.max_accounts_per_service:
        raise AccountFlowError("h1_account_flow_parent_unavailable")
    origin = parent.authorized_origins[0]
    if parent.provisioned_persona_ids_by_origin or parent.signup_persona_ids_by_origin:
        bound = set(parent.provisioned_persona_ids_by_origin.get(origin, [])) | set(
            parent.signup_persona_ids_by_origin.get(origin, []),
        )
        if set(provisioned or []) - bound or set(signup or []) - set(
            parent.signup_persona_ids_by_origin.get(origin, []),
        ):
            raise AccountFlowError("h1_account_flow_personas_outside_parent")
    if recipe_id and parent.signup_recipe_ids_by_origin and (
        parent.signup_recipe_ids_by_origin.get(origin) != recipe_id
    ):
        raise AccountFlowError("h1_account_flow_recipe_outside_parent")
    envelope = AuthorizationEnvelope(
        envelope_id=uuid.uuid4().hex,
        researcher_identity=parent.researcher_identity,
        target_handle=parent.target_handle,
        authorized_origins=[origin],
        authorization_basis=" ".join([
            *(token for token in parent.authorization_basis.split()
              if not token.startswith("parent_envelope:")),
            f"parent_envelope:{parent.envelope_id}:{parent.attestation_signature}",
            *markers,
        ]),
        disclosure_attestation=parent.disclosure_attestation,
        allowed_workflows=[workflow],
        provisioned_persona_ids_by_origin={origin: provisioned} if provisioned else {},
        signup_persona_ids_by_origin={origin: signup} if signup else {},
        signup_recipe_ids_by_origin={origin: recipe_id} if recipe_id else {},
        max_accounts_per_service=accounts,
        rate_limit_window_days=parent.rate_limit_window_days,
        legal_posture=parent.legal_posture,
        expires_at=parent.expires_at,
    )
    save_envelope(envelope)
    return envelope


def _binding(profile: TargetAccountProfile) -> dict[str, str | None]:
    return {
        "program_handle": profile.program_handle, "origin": profile.origin,
        "signup_recipe_id": profile.signup_recipe_id,
    }


async def prepare_account_flow(
    *, target_url: str, current: Any, scope_filter: Callable[[str], bool],
) -> AccountFlowPlan:
    """Resolve durable sources before scan admission; send no target requests."""
    async with _LOCK:
        profile = load_target_account_profile(current.handle, current.target_origin)
        if profile is None:
            raise AccountFlowError("h1_account_flow_profile_required")
        parent = _parent(profile, current.required_basis_marker)
        if parent.researcher_identity != HackerOneClient().credential_username():
            raise AccountFlowError("h1_account_flow_researcher_changed")
        admission = current.admit(parent)
        login = load_recipe(profile.login_recipe_id)
        signup = load_recipe(profile.signup_recipe_id) if profile.signup_recipe_id else None
        if login is None or profile.allow_signup and signup is None:
            raise AccountFlowError("h1_account_flow_recipe_unavailable")
        urls = [target_url, profile.identity_url]
        for recipe in (login, signup):
            if recipe is not None:
                urls.extend(step.url for step in recipe.steps if step.kind is StepKind.NAVIGATE)
        if not all(admission.allows(url) and scope_filter(url) for url in urls):
            raise AccountFlowError("h1_account_flow_path_outside_scope")
        if profile.max_accounts < 2:
            raise AccountFlowError("h1_account_flow_paired_budget_required")

        vault = PersonaVault()
        candidates = []
        explicitly_bound = bool(
            parent.provisioned_persona_ids_by_origin or parent.signup_persona_ids_by_origin
        )
        provided_ids = parent.provisioned_persona_ids_by_origin.get(profile.origin, [])
        signup_ids = parent.signup_persona_ids_by_origin.get(profile.origin, [])
        bound_ids = set(provided_ids) | set(signup_ids)
        known: set[str] = set(profile.provided_persona_ids) | set(provided_ids)
        for persona_id in dict.fromkeys([*profile.provided_persona_ids, *provided_ids]):
            persona = vault.get_persona(persona_id)
            if persona is None:
                raise AccountFlowError("h1_account_flow_provided_account_unavailable")
            candidates.append(persona)
        existing_ids = set()
        for record in vault.active_account_successes():
            previous_recipe = load_recipe(record.recipe_id) if record.recipe_id else None
            if previous_recipe is not None and previous_recipe.origin == profile.origin:
                existing_ids.add(record.persona_id)
        known.update(existing_ids)
        allocated = []
        for persona in sorted(vault.list_personas(), key=lambda item: (item.created_at, item.persona_id)):
            if explicitly_bound and persona.persona_id not in bound_ids:
                continue
            if persona.persona_id in existing_ids:
                candidates.append(persona)
                continue
            binding = persona.extra.get("h1_account_flow")
            if isinstance(binding, dict) and (
                binding.get("program_handle") == profile.program_handle
                and binding.get("origin") == profile.origin
            ):
                allocated.append(persona)
                if binding.get("signup_recipe_id") != profile.signup_recipe_id:
                    old_id = binding.get("signup_recipe_id")
                    previous_recipe = load_recipe(old_id) if old_id else None
                    if previous_recipe is None or vault.open_h1_signup_attempts(
                        persona_id=persona.persona_id,
                        service_handle=previous_recipe.service_handle, recipe_id=old_id,
                    ) or any(
                        job.persona_id == persona.persona_id and job.recipe_id == old_id
                        and job.state not in {SignupJobState.FAILED, SignupJobState.ABORTED}
                        for job in get_orchestrator().list_jobs()
                    ):
                        # Old submitted/uncertain work is login-only; an identity
                        # merely allocated before a profile edit can still sign up.
                        known.add(persona.persona_id)
        for persona_id in signup_ids:
            persona = vault.get_persona(persona_id)
            if persona is None:
                raise AccountFlowError("h1_account_flow_bound_identity_unavailable")
            allocated.append(persona)
        candidates.extend(allocated)
        selected = []
        emails: set[str] = set()
        for persona in candidates:
            email = persona.email.strip().casefold()
            if not email or email in emails:
                continue
            selected.append(persona)
            emails.add(email)
            if len(selected) == 2:
                break
        if len(selected) < 2 and not profile.allow_signup:
            raise AccountFlowError("h1_account_flow_provided_accounts_required")
        if len(selected) < 2 and explicitly_bound:
            raise AccountFlowError("h1_account_flow_bound_identities_insufficient")
        while len(selected) < 2:
            # Persist the allocation before replay. A rerun reuses this identity
            # and its durable signup attempt instead of allocating another one.
            suffix = secrets.token_hex(6)
            persona = vault.add_persona(
                label=f"{profile.program_handle} research {len(selected) + 1}",
                email=f"{parent.researcher_identity}+sentinel-{suffix}@wearehackerone.com",
                password=secrets.token_urlsafe(24), first_name="Sentinel",
                last_name=f"Research{len(selected) + 1}",
                extra={"h1_account_flow": _binding(profile)},
            )
            selected.append(persona)
        ids = tuple(persona.persona_id for persona in selected)
        election_markers = [current.required_basis_marker]
        if profile.native_resource_manifest_digest:
            election_markers.append(profile.native_resource_manifest_digest)
        if signup is not None:
            from core.foundry.h1_staged_signup import h1_signup_resource_manifest
            from core.bounty.h1_native_resources import native_resource_manifest_digest

            manifest = h1_signup_resource_manifest(signup, current.required_basis_marker)
            if manifest is not None:
                election_markers.append(native_resource_manifest_digest(manifest))
        election = _child(
            parent, workflow=ELECTION_WORKFLOW, markers=election_markers,
            accounts=profile.max_accounts, provisioned=list(ids),
        )
        return AccountFlowPlan(
            profile=profile, parent_signature=parent.attestation_signature,
            review_marker=current.required_basis_marker, persona_ids=ids,
            known_persona_ids=tuple(item for item in ids if item in known),
            election_envelope_id=election.envelope_id,
        )


def _retained_parent_current(plan: AccountFlowPlan, parent: AuthorizationEnvelope) -> None:
    """Keep account login and retained-window proof bound to the current profile."""
    if load_target_account_profile(plan.profile.program_handle, plan.profile.origin) != plan.profile:
        raise AccountFlowError("h1_account_flow_profile_changed")
    current = _parent(plan.profile, plan.review_marker)
    if current.attestation_signature != parent.attestation_signature or (
        current.attestation_signature != plan.parent_signature
    ):
        raise AccountFlowError("h1_account_flow_authority_changed")


async def _reuse_retained_resources(
    plan: AccountFlowPlan, persona_id: str, parent: AuthorizationEnvelope,
) -> str | None:
    """Prove an existing window under its own resource context, without replay.

    Signup and login pages can have different recorded resource manifests. An
    existing authenticated window keeps its exact manifest; no navigation or
    rebinding is needed to independently verify the profile's identity endpoint.
    """
    from fastapi import HTTPException

    from core.bounty.h1_native_resources import (
        native_resource_manifest_digest, validate_native_resource_manifest,
    )
    from core.foundry.authorization import get_envelope
    from core.server.routers import h1_provisioned_login as login
    from core.server.routers.driver import (
        PersonaWindowUnavailable, close_retained_persona_window, persona_session_binding,
    )

    _retained_parent_current(plan, parent)
    try:
        binding = await persona_session_binding(persona_id)
    except PersonaWindowUnavailable:
        return None
    _retained_parent_current(plan, parent)
    manifest = getattr(binding, "native_resource_manifest", None)
    digest = getattr(binding, "native_resource_manifest_digest", None)
    if digest == plan.profile.native_resource_manifest_digest:
        return None  # The ordinary recorded-login recovery already owns this case.
    if canonical_origin(binding.current_url) != canonical_origin(plan.profile.origin):
        raise AccountFlowError("h1_account_flow_retained_origin_changed")
    if manifest is None:
        if digest is not None:
            raise AccountFlowError("h1_account_flow_retained_resources_invalid")
        source_url = binding.current_url
    else:
        manifest = validate_native_resource_manifest(
            manifest, target_origin=plan.profile.origin, review_marker=plan.review_marker,
        )
        if native_resource_manifest_digest(manifest) != digest:
            raise AccountFlowError("h1_account_flow_retained_resources_invalid")
        source_url = manifest["source_url"]
    request = login.ProvisionedLoginReviewRequest(
        h1_program_handle=plan.profile.program_handle, persona_id=persona_id,
        login_url=source_url, identity_url=plan.profile.identity_url,
        email_pointer=plan.profile.email_pointer, auth_mode=plan.profile.auth_mode,
        native_resource_manifest=manifest, native_resource_manifest_digest=digest,
    )
    reviewed = await login.review_provisioned_login(request, _=None)
    _retained_parent_current(plan, parent)
    if reviewed["review_marker"] != plan.review_marker:
        raise AccountFlowError("h1_account_flow_review_changed")
    envelope = _child(
        parent, workflow=reviewed["workflow"], provisioned=[persona_id],
        markers=[reviewed["review_ref"], plan.review_marker, *([digest] if digest else [])],
    )
    start = login.ProvisionedLoginStartRequest(
        **request.model_dump(), review_ref=reviewed["review_ref"], envelope_id=envelope.envelope_id,
    )
    retained = await login.review_retained_provisioned_login(
        start, expected_native_session_id=binding.session_id,
    )
    _retained_parent_current(plan, parent)
    try:
        result = await login.verify_provisioned_login(
            login.ProvisionedLoginSessionRequest(session_ref=retained["session_ref"]), _=None,
        )
        _retained_parent_current(plan, parent)
        current_grant = get_envelope(envelope.envelope_id)
        if current_grant is None or current_grant.to_dict() != envelope.to_dict():
            raise AccountFlowError("h1_account_flow_authority_changed")
        if result.get("state") != "verified":
            raise AccountFlowError("h1_account_flow_login_not_verified")
        return binding.session_id
    except HTTPException as exc:
        if exc.detail != "h1_provisioned_login_session_expired":
            raise
    # Only the verifier's explicit authenticated 401/403 permits retirement.
    # Recheck the unchanged parent, current H1 scope, exact child grant, and
    # native session immediately before closing that one expired window.
    _retained_parent_current(plan, parent)
    context = await asyncio.to_thread(
        login._admission, request, envelope_id=envelope.envelope_id,
        expected_review_ref=reviewed["review_ref"],
    )
    current = await persona_session_binding(persona_id)
    _retained_parent_current(plan, parent)
    session = login._session(retained["session_ref"])
    if (
        context[6].attestation_signature != session.envelope_signature
        or current.session_id != binding.session_id
        or not context[-1].allows(current.current_url)
        or getattr(current, "native_resource_manifest_digest", None) != digest
    ):
        raise AccountFlowError("h1_account_flow_retained_binding_changed")
    await close_retained_persona_window(persona_id, binding.session_id)
    login._SESSIONS.pop(retained["session_ref"], None)
    _retained_parent_current(plan, parent)
    return None


async def _login(plan: AccountFlowPlan, persona_id: str, parent: AuthorizationEnvelope) -> dict:
    from core.server.h1_account_recovery import review_recorded_login, run_recorded_login
    from core.server.routers.h1_provisioned_login import (
        ProvisionedLoginReviewRequest, ProvisionedLoginStartRequest,
    )

    profile = plan.profile
    recipe = load_recipe(profile.login_recipe_id)
    if recipe is None:
        raise AccountFlowError("h1_account_flow_login_recipe_unavailable")
    retained_session = await _reuse_retained_resources(plan, persona_id, parent)
    if retained_session is not None:
        return {"persona_id": persona_id, "source": "reused", "state": "verified",
                "_native_session_id": retained_session}
    request = ProvisionedLoginReviewRequest(
        h1_program_handle=profile.program_handle, persona_id=persona_id,
        login_url=recipe.steps[0].url, identity_url=profile.identity_url,
        email_pointer=profile.email_pointer, auth_mode=profile.auth_mode,
        native_resource_manifest=profile.native_resource_manifest,
        native_resource_manifest_digest=profile.native_resource_manifest_digest,
    )
    review = await review_recorded_login(request, login_recipe_id=profile.login_recipe_id)
    _retained_parent_current(plan, parent)
    if review["review_marker"] != plan.review_marker:
        raise AccountFlowError("h1_account_flow_review_changed")
    markers = [review["review_ref"], review["login_recipe_digest"], plan.review_marker]
    if profile.native_resource_manifest_digest:
        markers.append(profile.native_resource_manifest_digest)
    envelope = _child(
        parent, workflow=review["workflow"], markers=markers, provisioned=[persona_id],
    )
    result = await run_recorded_login(
        ProvisionedLoginStartRequest(
            **request.model_dump(), review_ref=review["review_ref"],
            envelope_id=envelope.envelope_id,
        ),
        login_recipe_id=profile.login_recipe_id,
        login_recipe_digest=review["login_recipe_digest"],
    )
    _retained_parent_current(plan, parent)
    if result.get("state") != "verified":
        raise AccountFlowError("h1_account_flow_login_not_verified")
    from core.server.routers.h1_provisioned_login import _session

    return {"persona_id": persona_id, "source": "reused", "state": "verified",
            "_native_session_id": _session(result["session_ref"]).native_session_id}


async def _signup(plan: AccountFlowPlan, persona_id: str, parent: AuthorizationEnvelope) -> dict:
    from core.server.routers.foundry import StartSignupRequest, start_signup_endpoint
    from core.server.routers.h1_signup_verification import (
        AccountVerificationRequest, H1SignupRecipeReviewRequest, VerifyAccountRequest,
        review_h1_signup_recipe_endpoint, review_h1_signup_account_endpoint,
        verify_h1_signup_account_endpoint,
    )

    profile = plan.profile
    recipe = load_recipe(profile.signup_recipe_id) if profile.signup_recipe_id else None
    if not profile.allow_signup or recipe is None:
        raise AccountFlowError("h1_account_flow_signup_not_configured")
    vault = PersonaVault()
    orchestrator = get_orchestrator()
    jobs = [
        job for job in orchestrator.list_jobs()
        if job.persona_id == persona_id and job.recipe_id == recipe.recipe_id
        and job.h1_target_handle == profile.program_handle
        and job.h1_target_origin == profile.origin
    ]
    job = max(jobs, key=lambda item: item.created_at) if jobs else None
    if job is not None and job.state in {SignupJobState.ABORTED, SignupJobState.FAILED} and (
        job.h1_submit_at is None
    ):
        # A proven pre-submit stop can retry the same allocated identity. The
        # durable attempt check below still prevents an uncertain second submit.
        job = None
    if job is not None and job.state in {
        SignupJobState.VERIFIED, SignupJobState.VERIFIED_WINDOW_LOST,
    }:
        return await _login(plan, persona_id, parent)
    if job is None:
        if vault.open_h1_signup_attempts(
            persona_id=persona_id, service_handle=recipe.service_handle,
            recipe_id=recipe.recipe_id,
        ):
            # A submitted account may already exist. Independently verify a
            # login with the saved credentials; never resubmit registration.
            return await _login(plan, persona_id, parent)
        recent = vault.active_account_successes(
            service_handle=recipe.service_handle,
            since=time.time() - parent.rate_limit_window_days * 86400,
        )
        if len(recent) >= profile.max_accounts:
            raise AccountFlowError("h1_account_flow_account_budget_exhausted")
        review = await review_h1_signup_recipe_endpoint(
            recipe.recipe_id, H1SignupRecipeReviewRequest(target_handle=profile.program_handle),
            _=True,
        )
        if review["review_marker"] != plan.review_marker:
            raise AccountFlowError("h1_account_flow_review_changed")
        markers = [plan.review_marker, review["recipe_token"]]
        from core.bounty.h1_native_resources import native_resource_manifest_digest
        from core.foundry.h1_staged_signup import h1_signup_resource_manifest

        manifest = h1_signup_resource_manifest(recipe, plan.review_marker)
        if manifest is not None:
            markers.append(native_resource_manifest_digest(manifest))
        envelope = _child(
            parent, workflow=recipe.service_handle, markers=markers,
            accounts=profile.max_accounts, signup=[persona_id], recipe_id=recipe.recipe_id,
        )
        started = await start_signup_endpoint(StartSignupRequest(
            recipe_id=recipe.recipe_id, persona_id=persona_id,
            envelope_id=envelope.envelope_id,
        ), _=True)
        job = orchestrator.get_job(started["job_id"])
    if job is None:
        raise AccountFlowError("h1_account_flow_signup_job_unavailable")
    if job.state in {SignupJobState.PENDING, SignupJobState.RUNNING}:
        job_id = job.job_id
        try:
            job = await orchestrator.wait_for_job(job_id, timeout_seconds=300)
        except asyncio.CancelledError:
            await asyncio.shield(orchestrator.cancel_job(job_id))
            raise
        if job is not None and job.state in {SignupJobState.PENDING, SignupJobState.RUNNING}:
            await orchestrator.cancel_job(job_id)
            raise AccountFlowError("h1_account_flow_signup_wait_expired")
    if job is None or job.state not in {
        SignupJobState.UNVERIFIED, SignupJobState.VERIFIED_PENDING_WINDOW,
    }:
        raise AccountFlowError("h1_account_flow_signup_pending_or_failed")
    from core.server.routers.driver import PersonaWindowUnavailable, persona_session_binding

    try:
        binding = await persona_session_binding(job.pending_window_id or "")
    except PersonaWindowUnavailable:
        return await _login(plan, persona_id, parent)
    if binding.session_id != job.native_session_id:
        raise AccountFlowError("h1_account_flow_pending_window_changed")
    verification = AccountVerificationRequest(
        identity_url=profile.identity_url, email_pointer=profile.email_pointer,
        auth_mode=profile.auth_mode,
    )
    if job.state is SignupJobState.VERIFIED_PENDING_WINDOW:
        envelope_id, profile_ref = job.verification_envelope_id, job.verification_profile_ref
    else:
        review = await review_h1_signup_account_endpoint(job.job_id, verification, _=True)
        if review["review_marker"] != plan.review_marker:
            raise AccountFlowError("h1_account_flow_review_changed")
        envelope = _child(
            parent, workflow=review["workflow"],
            markers=[plan.review_marker, review["profile_ref"]],
        )
        envelope_id, profile_ref = envelope.envelope_id, review["profile_ref"]
    result = await verify_h1_signup_account_endpoint(
        job.job_id, VerifyAccountRequest(
            **verification.model_dump(), profile_ref=profile_ref, envelope_id=envelope_id,
        ), _=True,
    )
    if result.get("state") != "verified":
        raise AccountFlowError("h1_account_flow_signup_not_verified")
    return {"persona_id": persona_id, "source": "created", "state": "verified",
            "_native_session_id": job.native_session_id}


async def execute_account_flow(
    plan: AccountFlowPlan, *, session_bindings: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Prepare both owned worlds before any scan/election work can execute."""
    async with _LOCK:
        current_profile = load_target_account_profile(
            plan.profile.program_handle, plan.profile.origin,
        )
        if current_profile != plan.profile:
            raise AccountFlowError("h1_account_flow_profile_changed")
        accounts = []
        for persona_id in plan.persona_ids:
            if load_target_account_profile(
                plan.profile.program_handle, plan.profile.origin,
            ) != plan.profile:
                raise AccountFlowError("h1_account_flow_profile_changed")
            parent = _parent(plan.profile, plan.review_marker)
            if parent.attestation_signature != plan.parent_signature:
                raise AccountFlowError("h1_account_flow_authority_changed")
            pending_rekey = [
                job for job in get_orchestrator().list_jobs()
                if job.persona_id == persona_id
                and job.h1_target_handle == plan.profile.program_handle
                and job.h1_target_origin == plan.profile.origin
                and job.state is SignupJobState.VERIFIED_PENDING_WINDOW
            ]
            if pending_rekey:
                from core.server.routers.h1_signup_verification import (
                    VerifyAccountRequest, verify_h1_signup_account_endpoint,
                )

                if len(pending_rekey) != 1:
                    raise AccountFlowError("h1_account_flow_pending_rekey_ambiguous")
                job = pending_rekey[0]
                # Finish only the already-proved local window handoff under
                # its original receipt. Then recheck live identity under this
                # run's current authority; no signup or second window is needed.
                resumed = await verify_h1_signup_account_endpoint(
                    job.job_id, VerifyAccountRequest(
                        identity_url=job.verification_identity_url,
                        email_pointer=job.verification_email_pointer,
                        auth_mode=job.verification_auth_mode,
                        profile_ref=job.verification_profile_ref,
                        envelope_id=job.verification_envelope_id,
                    ), _=True,
                )
                if resumed.get("state") == SignupJobState.VERIFIED_PENDING_WINDOW.value:
                    raise AccountFlowError("h1_account_flow_pending_rekey_unavailable")
                result = await _login(plan, persona_id, parent)
            elif persona_id in plan.known_persona_ids:
                result = await _login(plan, persona_id, parent)
            else:
                result = await _signup(plan, persona_id, parent)
            current_parent = _parent(plan.profile, plan.review_marker)
            if current_parent.attestation_signature != plan.parent_signature or (
                load_target_account_profile(plan.profile.program_handle, plan.profile.origin)
                != plan.profile
            ):
                raise AccountFlowError("h1_account_flow_authority_or_profile_changed")
            native_session_id = result.pop("_native_session_id", None)
            if session_bindings is not None:
                if not isinstance(native_session_id, str) or not native_session_id:
                    raise AccountFlowError("h1_account_flow_verified_session_unavailable")
                session_bindings[persona_id] = native_session_id
            accounts.append(result)
        if session_bindings is not None and (
            set(session_bindings) != set(plan.persona_ids)
            or len(set(session_bindings.values())) != len(plan.persona_ids)
        ):
            raise AccountFlowError("h1_account_flow_verified_sessions_not_distinct")
        return {
            "status": "ready", "program_handle": plan.profile.program_handle,
            "origin": plan.profile.origin, "accounts": accounts,
        }
