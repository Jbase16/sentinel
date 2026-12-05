"""Passive, envelope-bound election of an owned cross-principal witness.

The election functions are passive. The scheduling check reads the durable
witness receipt but grants no finding or promotion authority. An authenticated
owner-bearing read is an indication, not evidence of a boundary crossing.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from core.base.scope import canonical_origin
from core.foundry.authorization import (
    AuthorizationDenied,
    AuthorizationEnvelope,
    get_envelope,
)
from core.foundry.recipe_store import load_recipe
from core.foundry.h1_staged_signup import requires_h1_signup_review
from core.foundry.vault import PersonaVault, ResearchPersona
from core.wraith.bola_scale import _extract_owner, _first_object

from .compiler import operation_contracts_from_records
from .obligations import SecurityObligationGraphBuilder
from .receipts import (
    COMPLETED,
    BehavioralReceiptStore,
    ReceiptStoreError,
    redacted_receipt_context,
)
from .payout_goals import (
    GoalPlanningContext,
    PAIRED_OBJECT_AUTHORIZATION_REQUIREMENT,
    PayoutGoalPlan,
    PayoutGoalTopologyPlanner,
    ProofTopology,
    SecurityProperty,
)


_PERSONA_ID = re.compile(r"^[0-9a-f]{32}$")
_OBJECT_SEGMENT = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


class ElectionDenied(ValueError):
    """The signed envelope or observed operation cannot elect this avenue."""


class SignupVerificationPending(ElectionDenied):
    """A counted H1 signup needs independent account proof before capture."""

    def __init__(self, job_id: str):
        super().__init__("signup_account_verification_pending")
        self.job_id = job_id


class SignupAttemptRecoveryRequired(ElectionDenied):
    """A durable H1 attempt exists but its in-memory job is unavailable."""

    def __init__(self, attempt_id: str):
        super().__init__("h1_signup_attempt_recovery_required")
        self.attempt_id = attempt_id


@dataclass(frozen=True)
class AccountSources:
    provisioned: Tuple[ResearchPersona, ...]
    signup: Tuple[ResearchPersona, ...]
    signup_recipe_id: Optional[str]
    required_worlds: int


def _origin(value: str) -> str:
    parsed = canonical_origin(value)
    if parsed is None:
        raise ElectionDenied("invalid_target_origin")
    return parsed.as_url()


def _personas(ids: object, vault: PersonaVault) -> Tuple[ResearchPersona, ...]:
    if not isinstance(ids, list) or len(ids) > 32:
        raise ElectionDenied("account_source_list_invalid")
    if any(
        not isinstance(item, str) or _PERSONA_ID.fullmatch(item) is None
        for item in ids
    ) or len(ids) != len(set(ids)):
        raise ElectionDenied("account_source_identity_invalid")
    resolved = tuple(vault.get_persona(item) for item in ids)
    if any(item is None or not item.email for item in resolved):
        raise ElectionDenied("account_source_identity_unavailable")
    return resolved  # type: ignore[return-value]


def resolve_account_sources(
    envelope: AuthorizationEnvelope,
    *,
    target_origin: str,
    vault: PersonaVault,
) -> AccountSources:
    """Read only the exact origin's signed identities; never infer ownership."""

    origin = _origin(target_origin)
    try:
        envelope.authorize_action(
            target_origin=origin,
            workflow="behavioral_object_authorization",
        )
    except AuthorizationDenied as exc:
        raise ElectionDenied("object_authorization_not_authorized") from exc
    required = PAIRED_OBJECT_AUTHORIZATION_REQUIREMENT.min_owned_worlds
    limit = envelope.max_accounts_per_service
    if type(limit) is not int or limit < required:
        raise ElectionDenied("account_budget_below_topology_minimum")
    provisioned = _personas(
        envelope.provisioned_persona_ids_by_origin.get(origin, []),
        vault,
    )
    signup = _personas(
        envelope.signup_persona_ids_by_origin.get(origin, []),
        vault,
    )
    if len({item.persona_id for item in (*provisioned, *signup)}) != (
        len(provisioned) + len(signup)
    ) or len({item.email.casefold() for item in (*provisioned, *signup)}) != (
        len(provisioned) + len(signup)
    ):
        raise ElectionDenied("account_source_identities_not_distinct")
    if len(provisioned) + len(signup) < required:
        raise ElectionDenied("insufficient_owned_worlds")
    recipe_id = envelope.signup_recipe_ids_by_origin.get(origin)
    if len(provisioned) < required and signup and (
        not isinstance(recipe_id, str) or _PERSONA_ID.fullmatch(recipe_id) is None
    ):
        raise ElectionDenied("signup_not_explicitly_permitted")
    return AccountSources(provisioned, signup, recipe_id, required)


def observed_ownership_records(
    records: Sequence[Mapping[str, Any]], *, target_origin: str, world_id: str
) -> Tuple[Mapping[str, Any], ...]:
    """Keep exact successful same-origin object reads with an owner field."""

    origin = _origin(target_origin)
    observed = []
    for record in records:
        if record.get("persona_id") != world_id:
            continue
        url = record.get("url")
        status = record.get("response_status")
        try:
            record_origin = _origin(url) if isinstance(url, str) else None
        except ElectionDenied:
            continue
        if (
            record.get("method") != "GET"
            or not isinstance(url, str)
            or record_origin != origin
            or type(status) is not int
            or not 200 <= status < 300
        ):
            continue
        path = urlsplit(url).path.rstrip("/")
        segments = path.split("/")
        if (
            len(segments) < 3
            or segments[-1].lower() in {"me", "whoami", "self"}
            or _OBJECT_SEGMENT.fullmatch(segments[-1]) is None
            or not any(character.isdigit() for character in segments[-1])
        ):
            continue
        body = record.get("response_body")
        if not isinstance(body, str) or len(body) > 64 * 1024:
            continue
        try:
            parsed = json.loads(body)
        except (TypeError, ValueError):
            continue
        if _extract_owner(_first_object(parsed)) is not None:
            observed.append(record)
    return tuple(observed[:16])


def elect_from_records(
    records: Sequence[Mapping[str, Any]],
    *,
    target_origin: str,
    envelope: AuthorizationEnvelope,
    owned_persona_ids: Sequence[str],
) -> PayoutGoalPlan:
    """Let the existing planner decide using only observed owner-bearing reads."""

    origin = _origin(target_origin)
    if not owned_persona_ids or len(set(owned_persona_ids)) != len(owned_persona_ids):
        raise ElectionDenied("owned_worlds_unavailable")
    indicated = observed_ownership_records(
        records, target_origin=origin, world_id=owned_persona_ids[0]
    )
    if not indicated:
        raise ElectionDenied("ownership_indication_unavailable")
    graph = SecurityObligationGraphBuilder().build(target_origin=origin)
    operations = operation_contracts_from_records(indicated)
    indicated_ids = tuple(
        item.operation_id for item in operations if item.observed_success
    )
    context = GoalPlanningContext.build(
        target_ref=graph.target_ref,
        target_origin=origin,
        authorization=envelope,
        selected_world_id=owned_persona_ids[0],
        owned_world_ids=owned_persona_ids,
        available_backends=("object_authorization",),
    )
    plan = PayoutGoalTopologyPlanner().plan_from_records(
        indicated,
        graph=graph,
        context=context,
        indicated_object_authorization_operation_ids=indicated_ids,
    )
    selected = plan.selected
    if (
        selected is None
        or selected.goal.security_property is not SecurityProperty.OBJECT_AUTHORIZATION
        or selected.world_requirement.topology is not ProofTopology.PAIRED_OWNED_ACCOUNTS
        or selected.world_requirement.min_owned_worlds > envelope.max_accounts_per_service
    ):
        raise ElectionDenied("paired_object_authorization_not_elected")
    return plan


def authorized_witness_election(
    knowledge: Mapping[str, Any], *, target_url: str
) -> bool:
    """Check that Strategos sees this scan's completed, authority-free witness.

    This is a scheduling precondition, not finding authority. A forged or stale
    marker cannot turn an unbound vault persona into a runnable diff.
    """
    marker = knowledge.get("cross_principal_election")
    if not isinstance(marker, Mapping):
        return False
    ids = marker.get("persona_ids")
    envelope_id = marker.get("envelope_id")
    receipt_id = marker.get("receipt_id")
    if (
        not isinstance(ids, list)
        or len(ids) != PAIRED_OBJECT_AUTHORIZATION_REQUIREMENT.min_owned_worlds
        or len(ids) != 2  # the current native witness route is paired
        or any(not isinstance(item, str) or _PERSONA_ID.fullmatch(item) is None for item in ids)
        or len(set(ids)) != len(ids)
        or not isinstance(envelope_id, str)
        or _PERSONA_ID.fullmatch(envelope_id) is None
        or not isinstance(receipt_id, str)
        or re.fullmatch(r"behavioral-[0-9a-f]{64}", receipt_id) is None
    ):
        return False
    try:
        origin = _origin(target_url)
        envelope = get_envelope(envelope_id)
        if envelope is None:
            return False
        envelope.authorize_action(
            target_origin=origin,
            workflow="behavioral_object_authorization",
        )
        vault = PersonaVault()
        sources = resolve_account_sources(
            envelope, target_origin=origin, vault=vault,
        )
        bound_ids = {item.persona_id for item in (*sources.provisioned, *sources.signup)}
        if not set(ids) <= bound_ids:
            return False
        receipt = BehavioralReceiptStore().load(receipt_id.removeprefix("behavioral-"))
        if receipt is None:
            return False
        if sources.signup:
            recipe = load_recipe(sources.signup_recipe_id or "")
            if recipe is None or _origin(recipe.origin) != origin:
                return False
            h1_signup = requires_h1_signup_review(recipe, envelope)
            for persona in sources.signup:
                if persona.persona_id not in ids:
                    continue
                successes = (
                    vault.verified_h1_account_successes(
                        persona_id=persona.persona_id,
                        service_handle=recipe.service_handle,
                        recipe_id=recipe.recipe_id,
                    )
                    if h1_signup else vault.active_account_successes(
                        persona_id=persona.persona_id,
                        service_handle=recipe.service_handle,
                    )
                )
                if h1_signup:
                    successes += vault.verified_h1_recovery_sessions(
                        persona_id=persona.persona_id,
                        service_handle=recipe.service_handle,
                        recipe_id=recipe.recipe_id,
                    )
                if not any(
                    record.recipe_id == recipe.recipe_id
                    and record.created_at <= receipt.created_at
                    for record in successes
                ):
                    return False
        expected = redacted_receipt_context(
            target_origin=origin,
            envelope_id=envelope_id,
            source_persona_id=ids[0],
            peer_persona_id=ids[1],
        )
        return bool(
            receipt is not None
            and receipt.state == COMPLETED
            and receipt.context == expected
            and receipt.outcome is not None
            and receipt.outcome.get("kind") == "cross_principal_witness_only"
            and receipt.outcome.get("status") == "constructed"
            and receipt.outcome.get("proposal_count", 0) > 0
            and receipt.outcome.get("witness_run_id") == marker.get("witness_run_id")
            and receipt.outcome.get("finding") is None
            and all(
                receipt.outcome.get(flag) is False
                for flag in (
                    "finding_confirmed", "finding_authority", "promotion_authority",
                    "owned_target_origin_bound", "live_observed",
                    "real_concurrency_effect_observed",
                )
            )
        )
    except (AuthorizationDenied, ElectionDenied, OSError, ReceiptStoreError, ValueError):
        return False
