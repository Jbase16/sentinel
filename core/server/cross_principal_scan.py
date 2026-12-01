"""Scan-time, bounded account draw and passive cross-principal election."""

from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any, Dict, Optional, TYPE_CHECKING
from urllib.parse import urlsplit

from fastapi import HTTPException

from core.base.scope import canonical_origin
from core.behavior.cross_principal_election import (
    ElectionDenied,
    elect_from_records,
    observed_ownership_records,
    resolve_account_sources,
)
from core.foundry.authorization import (
    AuthorizationDenied,
    AuthorizationEnvelope,
    get_envelope,
)
from core.foundry.recipe_store import load_recipe
from core.foundry.signup import SignupJobState, get_orchestrator
from core.foundry.vault import PersonaVault, ResearchPersona
from core.net.egress import scope_context_authorizer
from core.server.routers.driver import capture_persona_once, validate_persona_windows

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


async def _ensure_signup_window(
    persona: ResearchPersona,
    *,
    envelope: AuthorizationEnvelope,
    target_origin: str,
    recipe_id: str,
    vault: PersonaVault,
) -> None:
    recipe = load_recipe(recipe_id)
    recipe_origin = canonical_origin(recipe.origin) if recipe is not None else None
    if recipe is None or recipe_origin is None or recipe_origin.as_url() != target_origin:
        raise ElectionDenied("signup_recipe_origin_mismatch")
    if not envelope.permits_workflow(recipe.service_handle):
        raise ElectionDenied("signup_workflow_not_authorized")
    async with _AUTONOMOUS_SIGNUP_LOCK:
        if any(
            record.outcome == "success" and record.recipe_id == recipe_id
            for record in vault.audit_records(
                persona_id=persona.persona_id,
                service_handle=recipe.service_handle,
            )
        ):
            try:
                await validate_persona_windows((persona.persona_id,))
            except Exception as exc:
                raise ElectionDenied("existing_signup_window_unavailable") from exc
            return
        recent_successes = [
            record for record in vault.audit_records(service_handle=recipe.service_handle)
            if record.outcome == "success"
            and record.created_at >= time.time() - envelope.rate_limit_window_days * 86400
        ]
        if len(recent_successes) >= envelope.max_accounts_per_service:
            raise ElectionDenied("signup_account_budget_exhausted")
        orchestrator = get_orchestrator()
        try:
            job = await orchestrator.start(
                recipe_id,
                persona.persona_id,
                envelope_id=envelope.envelope_id,
                native_egress_origin=target_origin,
            )
            job = await orchestrator.wait_for_job(job.job_id)
        except (AuthorizationDenied, ValueError, RuntimeError) as exc:
            raise ElectionDenied("signup_admission_failed") from exc
        if job is None or job.state is not SignupJobState.COMPLETED:
            raise ElectionDenied("signup_not_completed")
        try:
            await validate_persona_windows((persona.persona_id,))
        except Exception as exc:
            raise ElectionDenied("signup_window_unavailable") from exc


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
    vault = PersonaVault()
    try:
        sources = resolve_account_sources(
            envelope, target_origin=origin, vault=vault
        )
        trace.append("account_sources_authorized")
        if sources.provisioned:
            first = sources.provisioned[0]
        else:
            first = sources.signup[0]
            await _ensure_signup_window(
                first,
                envelope=envelope,
                target_origin=origin,
                recipe_id=sources.signup_recipe_id or "",
                vault=vault,
            )
        trace.append("source_world_ready")

        capture_kwargs = (
            {"lab_correlation_id": lab_correlation_id}
            if lab_correlation_id is not None else {}
        )
        capture = await capture_persona_once(
            target_url=req.target,
            persona_id=first.persona_id,
            **capture_kwargs,
        )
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
        for persona in (*sources.provisioned, *sources.signup):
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
                else "self_registration" if all(item in sources.signup for item in pair)
                else "mixed"
            ),
            witness_run_id=witness["witness_run_id"],
            proposal_count=witness["proposal_count"],
            proposal_refs=witness["proposal_refs"],
            receipt_id=receipt["receipt_id"],
            receipt_state=receipt["state"],
        )
    except ElectionDenied as exc:
        return finish("declined", str(exc))
    except HTTPException as exc:
        return finish("blocked", f"witness_preflight_{exc.status_code}")
    except (OSError, RuntimeError, ValueError) as exc:
        return finish("blocked", type(exc).__name__)
