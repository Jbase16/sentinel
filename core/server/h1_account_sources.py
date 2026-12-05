"""Resolve signed H1 capture accounts without losing signup account truth."""

from __future__ import annotations

import hashlib
import re
from typing import Sequence

from core.base.scope import canonical_origin
from core.foundry.authorization import AuthorizationEnvelope, get_envelope
from core.foundry.h1_staged_signup import (
    h1_alias_matches_researcher,
    h1_signup_recipe_review_token,
)
from core.foundry.recipe_store import load_recipe
from core.foundry.signup import SignupJobState, get_orchestrator
from core.foundry.vault import PersonaVault, ResearchPersona


class H1AccountSourceDenied(ValueError):
    """The signed source lacks verified ownership in its retained window."""


async def checked_h1_account_sessions(
    envelope: AuthorizationEnvelope,
    *,
    target_origin: str,
    target_handle: str,
    personas: Sequence[ResearchPersona],
    vault: PersonaVault,
) -> dict[str, str | None]:
    """Return native session IDs for signed signup sources; provisioned use None.

    A signup submit or legacy replay success is never an account source. The
    exact recipe, independent H1 audit, verified job, and current native
    session must agree before a downstream H1 capture can use it.
    """

    origin = canonical_origin(target_origin)
    if (
        origin is None or origin.as_url() != target_origin
        or not envelope.is_approved()
        or envelope.authorized_origins != [target_origin]
        or envelope.target_handle != target_handle
        or envelope.max_accounts_per_service < len(personas)
        or len(personas) != 2
        or personas[0].persona_id == personas[1].persona_id
        or not all(persona.email.strip() for persona in personas)
        or personas[0].email.strip().casefold()
        == personas[1].email.strip().casefold()
    ):
        raise H1AccountSourceDenied("h1_account_source_binding_invalid")
    provisioned = envelope.provisioned_persona_ids_by_origin.get(target_origin, [])
    signup = envelope.signup_persona_ids_by_origin.get(target_origin, [])
    if (
        not isinstance(provisioned, list)
        or not isinstance(signup, list)
        or any(not isinstance(item, str) for item in (*provisioned, *signup))
        or len(set(provisioned)) != len(provisioned)
        or len(set(signup)) != len(signup)
        or set(provisioned) & set(signup)
    ):
        raise H1AccountSourceDenied("h1_account_source_binding_invalid")
    persona_recipes = envelope.signup_recipe_ids_by_origin_and_persona
    exact_recipes: dict[str, str] | None = None
    if persona_recipes:
        exact_recipes = persona_recipes.get(target_origin)
        if (
            envelope.signup_recipe_ids_by_origin
            or set(persona_recipes) != {target_origin}
            or not signup
            or not isinstance(exact_recipes, dict)
            or set(exact_recipes) != set(signup)
            or set((*provisioned, *signup))
            != {persona.persona_id for persona in personas}
            or any(
                not isinstance(recipe_id, str)
                or re.fullmatch(r"[0-9a-f]{32}", recipe_id) is None
                for recipe_id in exact_recipes.values()
            )
        ):
            raise H1AccountSourceDenied("h1_signup_recipe_binding_invalid")

    sessions: dict[str, str | None] = {}
    for persona in personas:
        persona_id = persona.persona_id
        if persona_id in provisioned:
            sessions[persona_id] = None
            continue
        if persona_id not in signup:
            raise H1AccountSourceDenied("h1_account_source_not_signed")
        recipe_id = (
            exact_recipes[persona_id] if exact_recipes is not None
            else envelope.signup_recipe_ids_by_origin.get(target_origin)
        )
        recipe = load_recipe(recipe_id) if recipe_id else None
        if (
            recipe is None
            or recipe.origin != target_origin
            or recipe.provenance.get("h1_researcher_username")
            != envelope.researcher_identity
            or not h1_alias_matches_researcher(
                persona.email, envelope.researcher_identity,
            )
        ):
            raise H1AccountSourceDenied("h1_signup_recipe_binding_invalid")

        from core.behavior.cross_principal_election import ElectionDenied
        from core.server.cross_principal_scan import verify_h1_signup_native_window

        try:
            session_id = await verify_h1_signup_native_window(
                persona, recipe_id=recipe.recipe_id, vault=vault,
                target_handle=target_handle,
            )
        except (ElectionDenied, OSError, ValueError) as exc:
            raise H1AccountSourceDenied("h1_signup_account_truth_unverified") from exc
        recipe_token = h1_signup_recipe_review_token(recipe)
        email_hash = hashlib.sha256(
            persona.email.strip().casefold().encode("utf-8")
        ).hexdigest()
        verified_jobs = [
            job for job in get_orchestrator().list_jobs()
            if job.persona_id == persona_id
            and job.recipe_id == recipe.recipe_id
            and job.service_handle == recipe.service_handle
            and job.h1_target_handle == target_handle
            and job.h1_target_origin == target_origin
            and job.state is SignupJobState.VERIFIED
            and job.native_session_id == session_id
            and job.h1_recipe_token == recipe_token
            and job.h1_review_marker == recipe.provenance.get("h1_review_marker")
            and job.h1_persona_email_hash == email_hash
            and isinstance(job.envelope_id, str)
            and isinstance(job.h1_envelope_signature, str)
        ]
        if not any(
            (source := get_envelope(job.envelope_id)) is not None
            and source.signature_is_valid()
            and source.disclosure_attestation
            and source.attestation_signature == job.h1_envelope_signature
            and source.researcher_identity == envelope.researcher_identity
            and source.target_handle == target_handle
            and target_origin in source.authorized_origins
            and (
                (
                    job.h1_recovery
                    and target_handle == "krisp"
                    and isinstance(job.h1_recovery_review_ref, str)
                    and job.h1_recovery_review_ref
                    in source.authorization_basis.split()
                    and source.allowed_workflows == [
                        "h1_krisp_account_recovery_v1:"
                        + job.h1_recovery_review_ref
                    ]
                )
                or (
                    job.h1_review_marker
                    in source.authorization_basis.split()
                    and recipe_token in source.authorization_basis.split()
                    and source.signup_recipe_ids_by_origin.get(target_origin)
                    == recipe.recipe_id
                    and not source.signup_recipe_ids_by_origin_and_persona
                    and persona_id in source.signup_persona_ids_by_origin.get(
                        target_origin, [],
                    )
                )
            )
            for job in verified_jobs
        ):
            raise H1AccountSourceDenied("h1_signup_review_provenance_unavailable")
        sessions[persona_id] = session_id
    return sessions
