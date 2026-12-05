"""Scan-time, bounded account draw and passive cross-principal election."""

from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any, Dict, Optional, TYPE_CHECKING
from urllib.parse import urlsplit

from fastapi import HTTPException

from core.base.scope import canonical_origin
from core.bounty.h1_active_admission import H1ActiveAdmission
from core.behavior.cross_principal_election import (
    ElectionDenied,
    SignupAttemptRecoveryRequired,
    SignupVerificationPending,
    elect_from_records,
    observed_ownership_records,
    resolve_account_sources,
)
from core.foundry.authorization import (
    AuthorizationDenied,
    AuthorizationEnvelope,
    get_envelope,
)
from core.foundry.h1_staged_signup import requires_h1_signup_review
from core.foundry.recipe_store import load_recipe
from core.foundry.signup import SignupJobState, get_orchestrator
from core.foundry.vault import PersonaVault, ResearchPersona
from core.net.egress import scope_context_authorizer
from core.server.routers.driver import (
    DriverUnavailable, PersonaWindowUnavailable, capture_persona_once,
    persona_session_binding, validate_persona_windows,
)

if TYPE_CHECKING:
    from core.server.routers.scans import ScanRequest


_AUTONOMOUS_SIGNUP_LOCK = asyncio.Lock()
_NO_AUTHORITY = {
    "finding_confirmed": False,
    "finding_authority": False,
    "promotion_authority": False,
    "owned_target_origin_bound": False,
    "live_observed": False,
    "real_concurrency_effect_observed": False,
}


def _summary(status: str, reason: str, **values: Any) -> Dict[str, Any]:
    return {"status": status, "reason": reason, **_NO_AUTHORITY, **values}


async def verify_h1_signup_native_window(
    persona: ResearchPersona, *, recipe_id: str, vault: PersonaVault,
    target_handle: str,
) -> str:
    """Bind an audited H1 account to the exact verified native session."""

    recipe = load_recipe(recipe_id)
    recipe_origin = canonical_origin(recipe.origin) if recipe is not None else None
    if recipe is None or recipe_origin is None:
        raise ElectionDenied("h1_signup_recipe_unavailable")
    try:
        successes = vault.verified_h1_account_successes(
            persona_id=persona.persona_id,
            service_handle=recipe.service_handle,
            recipe_id=recipe_id,
        )
        recovered = vault.verified_h1_recovery_sessions(
            persona_id=persona.persona_id,
            service_handle=recipe.service_handle,
            recipe_id=recipe_id,
        )
    except (OSError, ValueError) as exc:
        raise ElectionDenied("h1_signup_audit_unavailable") from exc
    success_records = {record.record_id for record in successes}
    recovery_records = {record.record_id for record in recovered}
    jobs = [
        item for item in get_orchestrator().list_jobs()
        if item.persona_id == persona.persona_id
        and item.recipe_id == recipe_id
        and item.service_handle == recipe.service_handle
        and item.h1_target_handle == target_handle
        and item.h1_target_origin == recipe_origin.as_url()
        and item.state is SignupJobState.VERIFIED
        and (
            item.verified_account_record_id in success_records
            or item.recovery_session_record_id in recovery_records
        )
        and isinstance(item.native_session_id, str)
        and item.native_session_id
    ]
    if not jobs:
        raise ElectionDenied("h1_signup_native_session_unavailable")
    try:
        binding = await persona_session_binding(persona.persona_id)
    except Exception as exc:
        raise ElectionDenied("h1_signup_native_session_unavailable") from exc
    binding_origin = canonical_origin(binding.current_url)
    if (
        binding_origin is None
        or binding_origin != recipe_origin
        or not any(item.native_session_id == binding.session_id for item in jobs)
    ):
        raise ElectionDenied("h1_signup_native_session_unavailable")
    return binding.session_id


async def _ensure_signup_window(
    persona: ResearchPersona,
    *,
    envelope: AuthorizationEnvelope,
    target_origin: str,
    recipe_id: str,
    vault: PersonaVault,
    signup_execution_envelope_id: Optional[str] = None,
    h1_admission: Optional[H1ActiveAdmission] = None,
) -> Optional[str]:
    recipe = load_recipe(recipe_id)
    recipe_origin = canonical_origin(recipe.origin) if recipe is not None else None
    if recipe is None or recipe_origin is None or recipe_origin.as_url() != target_origin:
        raise ElectionDenied("signup_recipe_origin_mismatch")
    if not envelope.permits_workflow(recipe.service_handle):
        raise ElectionDenied("signup_workflow_not_authorized")
    if h1_admission is not None and (
        not isinstance(h1_admission, H1ActiveAdmission)
        or h1_admission.handle != envelope.target_handle
        or h1_admission.target_origin != target_origin
        or not h1_admission.allows(recipe.origin)
    ):
        raise ElectionDenied("h1_signup_scan_review_mismatch")
    if h1_admission is None and requires_h1_signup_review(recipe, envelope):
        raise ElectionDenied("h1_signup_scan_review_unavailable")
    async with _AUTONOMOUS_SIGNUP_LOCK:
        now = time.time()
        orchestrator = get_orchestrator()
        successes = vault.active_account_successes(
            persona_id=persona.persona_id,
            service_handle=recipe.service_handle,
            now=now,
        )
        if h1_admission is not None:
            try:
                verified = vault.verified_h1_account_successes(
                    persona_id=persona.persona_id,
                    service_handle=recipe.service_handle,
                    recipe_id=recipe_id, now=now,
                )
                recovered = vault.verified_h1_recovery_sessions(
                    persona_id=persona.persona_id,
                    service_handle=recipe.service_handle,
                    recipe_id=recipe_id, now=now,
                )
            except (OSError, ValueError) as exc:
                raise ElectionDenied("h1_signup_audit_unavailable") from exc
            if (
                any(record.recipe_id == recipe_id for record in successes)
                and not verified and not recovered
            ):
                raise ElectionDenied("h1_signup_account_truth_unverified")
        else:
            verified = [record for record in successes if record.recipe_id == recipe_id]
            recovered = []
        if verified or recovered:
            try:
                await validate_persona_windows((persona.persona_id,))
            except Exception as exc:
                raise ElectionDenied("existing_signup_window_unavailable") from exc
            if h1_admission is not None:
                return await verify_h1_signup_native_window(
                    persona, recipe_id=recipe_id, vault=vault,
                    target_handle=h1_admission.handle,
                )
            return None
        if h1_admission is not None:
            existing_job = next((
                job for job in orchestrator.list_jobs()
                if job.persona_id == persona.persona_id
                and job.recipe_id == recipe_id
                and job.service_handle == recipe.service_handle
                and job.h1_target_handle == h1_admission.handle
                and job.h1_target_origin == target_origin
                and job.state in {
                    SignupJobState.PENDING, SignupJobState.RUNNING,
                    SignupJobState.UNVERIFIED,
                    SignupJobState.VERIFIED_PENDING_WINDOW,
                    SignupJobState.VERIFIED_WINDOW_LOST,
                }
            ), None)
            if existing_job is not None:
                raise SignupVerificationPending(existing_job.job_id)
            try:
                open_attempts = vault.open_h1_signup_attempts(
                    persona_id=persona.persona_id,
                    service_handle=recipe.service_handle,
                    recipe_id=recipe_id,
                )
            except (OSError, ValueError) as exc:
                raise ElectionDenied("h1_signup_audit_unavailable") from exc
            if open_attempts:
                raise SignupAttemptRecoveryRequired(open_attempts[0].record_id)
        recent_successes = vault.active_account_successes(
            service_handle=recipe.service_handle,
            since=now - envelope.rate_limit_window_days * 86400,
            now=now,
        )
        if len(recent_successes) >= envelope.max_accounts_per_service:
            raise ElectionDenied("signup_account_budget_exhausted")
        execution = (
            get_envelope(signup_execution_envelope_id)
            if signup_execution_envelope_id is not None else envelope
        )
        if (
            execution is None
            or not execution.is_approved()
            or execution.target_handle != envelope.target_handle
            or execution.researcher_identity != envelope.researcher_identity
            or not execution.authorizes_origin(target_origin)
            or not execution.permits_workflow(recipe.service_handle)
            or execution.signup_recipe_ids_by_origin.get(target_origin) != recipe_id
            or persona.persona_id not in execution.signup_persona_ids_by_origin.get(
                target_origin, []
            )
            or execution.max_accounts_per_service > envelope.max_accounts_per_service
            or execution.rate_limit_window_days < envelope.rate_limit_window_days
        ):
            raise ElectionDenied("signup_execution_authorization_mismatch")
        if h1_admission is not None and (
            signup_execution_envelope_id is None
            or f"h1_active_review_sha256:{h1_admission.review_digest}"
            not in execution.authorization_basis.split()
            or not requires_h1_signup_review(recipe, execution)
        ):
            raise ElectionDenied("h1_signup_execution_authorization_unavailable")
        try:
            if h1_admission is not None:
                from core.server.routers.foundry import (
                    StartSignupRequest, start_signup_endpoint,
                )

                started = await start_signup_endpoint(
                    StartSignupRequest(
                        recipe_id=recipe_id,
                        persona_id=persona.persona_id,
                        envelope_id=execution.envelope_id,
                    ),
                    _=True,
                )
                job = await orchestrator.wait_for_job(started["job_id"])
            else:
                job = await orchestrator.start(
                    recipe_id,
                    persona.persona_id,
                    envelope_id=execution.envelope_id,
                    native_egress_origin=target_origin,
                )
                job = await orchestrator.wait_for_job(job.job_id)
        except (AuthorizationDenied, HTTPException, ValueError, RuntimeError) as exc:
            raise ElectionDenied("signup_admission_failed") from exc
        if h1_admission is not None and job is not None and job.state in {
            SignupJobState.PENDING, SignupJobState.RUNNING,
            SignupJobState.UNVERIFIED, SignupJobState.VERIFIED_PENDING_WINDOW,
            SignupJobState.VERIFIED_WINDOW_LOST,
        }:
            raise SignupVerificationPending(job.job_id)
        if job is None or job.state is not SignupJobState.COMPLETED:
            if h1_admission is None or job is None or job.state is not SignupJobState.VERIFIED:
                raise ElectionDenied("signup_not_completed")
        try:
            await validate_persona_windows((persona.persona_id,))
        except Exception as exc:
            raise ElectionDenied("signup_window_unavailable") from exc
        if h1_admission is not None:
            return await verify_h1_signup_native_window(
                persona, recipe_id=recipe_id, vault=vault,
                target_handle=h1_admission.handle,
            )
        return None


async def _available_provisioned_sources(
    personas: tuple[ResearchPersona, ...], *, target_origin: str,
    scope_filter: Any, h1_admission: Optional[H1ActiveAdmission],
) -> tuple[ResearchPersona, ...]:
    """Prefer signed provisioned windows that are actually on this target."""

    available = []
    for persona in personas:
        try:
            binding = await persona_session_binding(persona.persona_id)
        except (DriverUnavailable, PersonaWindowUnavailable, OSError,
                RuntimeError, ValueError):
            continue
        current_origin = canonical_origin(binding.current_url)
        if (
            current_origin is None
            or current_origin.as_url() != target_origin
            or not scope_filter(binding.current_url)
            or h1_admission is not None
            and not h1_admission.allows(binding.current_url)
        ):
            continue
        available.append(persona)
    return tuple(available)


async def run_cross_principal_election(
    req: "ScanRequest", *, session: Any
) -> Optional[Dict[str, Any]]:
    """Run before Strategos; never add a finding or call active proof routes."""

    envelope_id = req.authorization_envelope_id
    if envelope_id is None:
        return None
    trace: list[str] = []
    lab_correlation_id: Optional[str] = None

    def finish(status: str, reason: str, **values: Any) -> Dict[str, Any]:
        correlation = (
            {"lab_correlation_id": lab_correlation_id}
            if lab_correlation_id is not None
            and "source_capture_complete" in trace else {}
        )
        return _summary(status, reason, trace=list(trace), **correlation, **values)

    target = canonical_origin(req.target)
    if target is None:
        return finish("declined", "invalid_target_origin")
    origin = target.as_url()
    scope_context = getattr(session, "scope_context", None)
    if scope_context is None:
        return finish("declined", "scan_scope_unavailable")
    h1_admission = getattr(scope_context, "h1_active_admission", None)
    if h1_admission is not None and (
        not isinstance(h1_admission, H1ActiveAdmission)
        or req.bounty_handle != h1_admission.handle
        or h1_admission.target_origin != origin
    ):
        return finish("declined", "h1_scan_review_mismatch")
    if h1_admission is not None and getattr(
        scope_context, "h1_required_per_request_header", None,
    ) is not None:
        return finish("declined", "h1_native_request_header_unavailable")
    try:
        scan_attempt_id = uuid.UUID(str(session.id)).hex
    except (AttributeError, TypeError, ValueError):
        return finish("declined", "scan_identity_unavailable")
    try:
        origin_wide = scope_context.registry.permits_unrestricted_origin(origin)
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return finish("declined", "scan_scope_unavailable")
    scope_filter = scope_context_authorizer(scope_context)
    if not origin_wide or not scope_filter(req.target):
        return finish("declined", "scan_scope_not_origin_wide")
    origin_parts = urlsplit(origin)
    val_origin = (
        origin_parts.scheme == "https"
        and origin_parts.hostname == "app.sentinel-lab.test"
    )
    lab_correlation_id = (
        f"lab:{uuid.uuid4().hex}" if val_origin else None
    )
    envelope = get_envelope(envelope_id)
    if envelope is None:
        return finish("declined", "authorization_unavailable")
    if envelope.h1_capture_urls_by_origin_and_persona:
        return finish("declined", "paired_capture_urls_require_h1_leads_mode")
    vault = PersonaVault()
    try:
        sources = resolve_account_sources(
            envelope, target_origin=origin, vault=vault
        )
        trace.append("account_sources_authorized")
        if (
            sources.signup
            and (req.bounty_handle or req.bounty_json)
            and h1_admission is None
        ):
            raise ElectionDenied("h1_signup_scan_review_unavailable")
        # In a mixed signed envelope, an old provisioned persona without a
        # usable native window must not hide an available signup source.
        # Read window bindings only; do not navigate or consume an account.
        provisioned = (
            await _available_provisioned_sources(
                sources.provisioned, target_origin=origin,
                scope_filter=scope_filter, h1_admission=h1_admission,
            ) if sources.provisioned and sources.signup else sources.provisioned
        )
        if len(provisioned) + len(sources.signup) < sources.required_worlds:
            raise ElectionDenied("insufficient_available_owned_worlds")
        first = (
            provisioned[0] if provisioned else sources.signup[0]
        )
        first_signup_session_id = None
        if first in sources.signup:
            first_signup_session_id = await _ensure_signup_window(
                first,
                envelope=envelope,
                target_origin=origin,
                recipe_id=sources.signup_recipe_id or "",
                vault=vault,
                signup_execution_envelope_id=req.signup_execution_envelope_id,
                h1_admission=h1_admission,
            )
        trace.append("source_world_ready")

        capture_kwargs = (
            {"lab_correlation_id": lab_correlation_id}
            if lab_correlation_id is not None else {}
        )
        if h1_admission is not None:
            capture_kwargs.update(
                bind_native_sessions=True, allow_websockets=False,
            )
        capture = await capture_persona_once(
            target_url=req.target,
            persona_id=first.persona_id,
            **capture_kwargs,
        )
        if (
            first_signup_session_id is not None
            and capture.session_id != first_signup_session_id
        ):
            raise ElectionDenied("h1_signup_native_session_changed")
        if h1_admission is not None and not h1_admission.allows(capture.page_url):
            raise ElectionDenied("h1_native_capture_final_url_outside_scope")
        trace.append("source_capture_complete")
        indicated = observed_ownership_records(
            [
                record for record in capture.records
                if scope_filter(str(record.get("url") or ""))
            ],
            target_origin=origin,
            world_id=first.persona_id,
        )
        if not indicated:
            return finish("declined", "ownership_indication_unavailable")
        trace.append("ownership_indication_observed")

        # The requirement is the planner's own paired topology contract. Draw
        # only its minimum, preferring signed provisioned accounts.
        pair = [first]
        for persona in (*provisioned, *sources.signup):
            if len(pair) >= sources.required_worlds:
                break
            if persona.persona_id == first.persona_id:
                continue
            if persona in sources.signup:
                await _ensure_signup_window(
                    persona,
                    envelope=envelope,
                    target_origin=origin,
                    recipe_id=sources.signup_recipe_id or "",
                    vault=vault,
                    signup_execution_envelope_id=req.signup_execution_envelope_id,
                    h1_admission=h1_admission,
                )
            pair.append(persona)
        if len(pair) < sources.required_worlds:
            raise ElectionDenied("insufficient_owned_worlds")
        if len(pair) != 2:
            raise ElectionDenied("native_witness_requires_two_worlds")
        trace.append("paired_worlds_ready")

        plan = elect_from_records(
            indicated,
            target_origin=origin,
            envelope=envelope,
            owned_persona_ids=[item.persona_id for item in pair],
        )
        trace.append("planner_elected")
        from core.server.routers.foundry import (
            RunBehavioralAuthorizationFromURLRequest,
            run_behavioral_authorization_from_url_endpoint,
        )

        witness_request = RunBehavioralAuthorizationFromURLRequest(
            target_url=req.target,
            envelope_id=envelope.envelope_id,
            source_persona_id=pair[0].persona_id,
            peer_persona_id=pair[1].persona_id,
            witness_only=True,
            h1_program_handle=(
                h1_admission.handle if h1_admission is not None else None
            ),
        )
        witness_request._use_retained_peer_url = val_origin and all(
            item in sources.provisioned for item in pair
        )
        witness_request._lab_correlation_id = lab_correlation_id
        witness_request._scan_attempt_id = scan_attempt_id
        witness_request._scan_scope_filter = scope_filter
        witness = await run_behavioral_authorization_from_url_endpoint(
            witness_request, _=True
        )
        if (
            witness.get("kind") != "cross_principal_witness_only"
            or any(witness.get(name) is not False for name in _NO_AUTHORITY)
            or witness.get("finding") is not None
        ):
            raise RuntimeError("witness route returned authority")
        receipt = witness.get("orchestration_receipt")
        if lab_correlation_id is not None and (
            not isinstance(receipt, dict) or receipt.get("reused") is not False
        ):
            return finish("blocked", "witness_receipt_reused")
        if witness.get("status") != "constructed" or not witness.get("proposal_count"):
            trace.append("paired_capture_no_proposal")
            return finish(
                "declined", "paired_capture_no_proposal",
                plan_id=plan.plan_id,
                witness_run_id=witness.get("witness_run_id"),
                receipt_id=witness["orchestration_receipt"]["receipt_id"],
            )
        trace.append("witness_constructed")
        session.knowledge["cross_principal_election"] = {
            "envelope_id": envelope.envelope_id,
            "persona_ids": [item.persona_id for item in pair],
            "plan_id": plan.plan_id,
            "receipt_id": witness["orchestration_receipt"]["receipt_id"],
            "witness_run_id": witness["witness_run_id"],
        }
        receipt = witness["orchestration_receipt"]
        return finish(
            "witness_constructed",
            "paired_object_authorization_elected",
            plan_id=plan.plan_id,
            selected_goal_id=plan.selected_goal_id,
            account_source=(
                "provisioned" if all(item in sources.provisioned for item in pair)
                else "signup" if all(item in sources.signup for item in pair)
                else "mixed"
            ),
            witness_run_id=witness["witness_run_id"],
            proposal_count=witness["proposal_count"],
            proposal_refs=witness["proposal_refs"],
            receipt_id=receipt["receipt_id"],
            receipt_state=receipt["state"],
        )
    except SignupVerificationPending as exc:
        return finish("blocked", str(exc), signup_job_id=exc.job_id)
    except SignupAttemptRecoveryRequired as exc:
        return finish("blocked", str(exc), signup_attempt_id=exc.attempt_id)
    except ElectionDenied as exc:
        return finish("declined", str(exc))
    except HTTPException as exc:
        return finish("blocked", f"witness_preflight_{exc.status_code}")
    except (OSError, RuntimeError, ValueError) as exc:
        return finish("blocked", type(exc).__name__)
