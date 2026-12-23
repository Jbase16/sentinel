"""Bind a staged HackerOne signup recipe to current review and native egress."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from core.base.scope import canonical_origin

from .authorization import AuthorizationEnvelope
from .h1_signup_acquisition import ORIGIN as SMTP2GO_ACQUISITION_ORIGIN
from .h1_staged_email_code import reviewed_h1_email_code_suffix
from .h1_recaptcha_profile import (
    RECAPTCHA_V3_SIGNUP_PROFILE,
    recaptcha_v3_signup_page_url,
)
from .krisp_stage_recipe import (
    API_ORIGIN as KRISP_STAGE_API_ORIGIN,
    AUTHORIZED_ORIGINS as KRISP_STAGE_AUTHORIZED_ORIGINS,
    ORIGIN as KRISP_STAGE_ORIGIN,
    SERVICE_HANDLE as KRISP_STAGE_SERVICE_HANDLE,
    is_reviewed_krisp_stage_signup_recipe,
)
from .recipe import SignupRecipe, StepKind
from .vault import ResearchPersona


_REVIEW_MARKER = re.compile(r"h1_active_review_sha256:[0-9a-f]{64}\Z")
_RESEARCH_USERNAME = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
_H1_ALIAS_EMAIL = re.compile(r"[A-Za-z0-9._+-]{1,128}@wearehackerone\.com\Z", re.I)
_PROTECTED_H1_HANDLES = {
    KRISP_STAGE_ORIGIN: "krisp",
    KRISP_STAGE_API_ORIGIN: "krisp",
    "https://staging.hosted.mender.io": "northerntechhq",
    SMTP2GO_ACQUISITION_ORIGIN: "smtp2go",
}
MENDER_STAGE_OWN_USER_URL = (
    "https://staging.hosted.mender.io/api/management/v1/useradm/users/me"
)


def h1_alias_matches_researcher(email: str, username: str) -> bool:
    """Require the authenticated researcher's base or plus-addressed H1 alias."""

    if (
        not isinstance(email, str)
        or not isinstance(username, str)
        or _RESEARCH_USERNAME.fullmatch(username) is None
        or _H1_ALIAS_EMAIL.fullmatch(email.strip()) is None
    ):
        return False
    local_part = email.strip().split("@", 1)[0].casefold()
    researcher = username.casefold()
    if local_part == researcher:
        return True
    prefix = researcher + "+"
    return (
        local_part.startswith(prefix)
        and bool(local_part[len(prefix):])
        and "+" not in local_part[len(prefix):]
    )


def h1_signup_recipe_review_token(recipe: SignupRecipe) -> str:
    """Token the signed envelope must carry for the complete stored recipe."""

    material = json.dumps(recipe.to_dict(), sort_keys=True, separators=(",", ":"))
    return f"signup_recipe_sha256:{hashlib.sha256(material.encode('utf-8')).hexdigest()}"


def h1_signup_resource_manifest(
    recipe: SignupRecipe, review_marker: str,
    *, envelope: AuthorizationEnvelope | None = None,
) -> dict[str, Any] | None:
    """Validate the exact optional resource binding covered by recipe review."""

    from core.bounty.h1_native_resources import (
        native_resource_manifest_digest, validate_native_resource_manifest,
    )

    provenance = recipe.provenance
    keys = {"native_resource_manifest", "native_resource_manifest_digest"}
    if not keys.intersection(provenance):
        return None
    if not keys.issubset(provenance):
        raise ValueError("h1_signup_resource_manifest_binding_incomplete")
    manifest = validate_native_resource_manifest(
        provenance["native_resource_manifest"], target_origin=recipe.origin,
        review_marker=review_marker,
    )
    digest = native_resource_manifest_digest(manifest)
    if (
        provenance["native_resource_manifest_digest"] != digest
        or not recipe.steps
        or manifest["source_url"] != recipe.steps[0].url
        or recipe.service_handle == KRISP_STAGE_SERVICE_HANDLE
        or envelope is not None and (
            digest not in envelope.authorization_basis.split()
            or envelope.authorized_origins != [recipe.origin]
            or manifest["h1_program_handle"] != envelope.target_handle
        )
    ):
        raise ValueError("h1_signup_resource_manifest_binding_invalid")
    return manifest


def requires_h1_signup_review(
    recipe: SignupRecipe | None, envelope: AuthorizationEnvelope | None,
) -> bool:
    """Catch marker-bearing and known H1 work even when mislabelled."""

    if envelope is not None:
        if envelope.target_handle in _PROTECTED_H1_HANDLES.values():
            return True
        if any(origin in _PROTECTED_H1_HANDLES for origin in envelope.authorized_origins):
            return True
        if any(
            token.startswith((
                "h1_active_review_sha256:",
                "h1_signup_acquisition_sha256:",
                "h1_native_resource_sha256:",
            ))
            for token in envelope.authorization_basis.split()
        ):
            return True
    if recipe is None:
        return False
    if any(key in recipe.provenance for key in (
        "h1_review_marker", "native_resource_manifest",
        "native_resource_manifest_digest",
    )):
        return True
    if recipe.service_handle == "krisp_staging_signup":
        return True
    urls = [recipe.origin] + [
        step.url for step in recipe.steps
        if step.kind is StepKind.NAVIGATE and step.url is not None
    ]
    return any(
        (origin := canonical_origin(url)) is not None
        and origin.as_url() in _PROTECTED_H1_HANDLES
        for url in urls
    )


def is_reviewed_h1_signup_recipe(
    recipe: SignupRecipe, persona: ResearchPersona,
    envelope: AuthorizationEnvelope, review_marker: str,
    *, credential_username: str,
) -> bool:
    """Require the operator's signed H1 and exact recipe review before replay."""

    if (
        not isinstance(recipe, SignupRecipe)
        or not isinstance(persona, ResearchPersona)
        or not isinstance(envelope, AuthorizationEnvelope)
        or not isinstance(review_marker, str)
        or _REVIEW_MARKER.fullmatch(review_marker) is None
        or not isinstance(credential_username, str)
        or _RESEARCH_USERNAME.fullmatch(credential_username) is None
        or envelope.researcher_identity != credential_username
        or not isinstance(recipe.origin, str)
        or (origin := canonical_origin(recipe.origin)) is None
        or origin.as_url() != recipe.origin
        or not recipe.steps
        or recipe.steps[0].kind is not StepKind.NAVIGATE
        or not isinstance(recipe.steps[0].url, str)
        or envelope.allowed_workflows != [recipe.service_handle]
        or envelope.signup_recipe_ids_by_origin.get(recipe.origin) != recipe.recipe_id
        or envelope.signup_recipe_ids_by_origin_and_persona
        or envelope.h1_capture_urls_by_origin_and_persona
        or persona.persona_id not in envelope.signup_persona_ids_by_origin.get(
            recipe.origin, []
        )
        or not h1_alias_matches_researcher(persona.email, credential_username)
        or recipe.provenance.get("h1_review_marker") != review_marker
        or recipe.provenance.get("reviewed_url") != recipe.steps[0].url
        or review_marker not in envelope.authorization_basis.split()
        or h1_signup_recipe_review_token(recipe)
        not in envelope.authorization_basis.split()
    ):
        return False
    try:
        h1_signup_resource_manifest(recipe, review_marker, envelope=envelope)
    except ValueError:
        return False
    challenge_profile = recipe.provenance.get("challenge_resource_profile")
    if challenge_profile is not None and (
        challenge_profile != RECAPTCHA_V3_SIGNUP_PROFILE
        or recipe.service_handle == KRISP_STAGE_SERVICE_HANDLE
        or recaptcha_v3_signup_page_url(recipe) != recipe.steps[0].url
    ):
        return False
    if recipe.service_handle == KRISP_STAGE_SERVICE_HANDLE:
        api_review_marker = recipe.provenance.get("h1_api_review_marker")
        if (
            envelope.authorized_origins != list(KRISP_STAGE_AUTHORIZED_ORIGINS)
            or not isinstance(api_review_marker, str)
            or api_review_marker not in envelope.authorization_basis.split()
            or not is_reviewed_krisp_stage_signup_recipe(
                recipe, review_marker,
                api_review_marker=api_review_marker,
                credential_username=credential_username,
            )
        ):
            return False
    elif envelope.authorized_origins != [recipe.origin]:
        return False
    expected_handle = _PROTECTED_H1_HANDLES.get(recipe.origin)
    if expected_handle is not None and envelope.target_handle != expected_handle:
        return False
    username = recipe.provenance.get("h1_researcher_username")
    if username is None or (
        not isinstance(username, str)
        or _RESEARCH_USERNAME.fullmatch(username) is None
        or username != credential_username
    ):
        return False
    try:
        recipe.validate()
    except ValueError:
        return False
    if any(not isinstance(step.metadata, dict) for step in recipe.steps):
        return False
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
        return False
    return all(
        step.kind is not StepKind.NAVIGATE
        or (
            isinstance(step.url, str)
            and (step_origin := canonical_origin(step.url)) is not None
            and step_origin.as_url() == recipe.origin
        )
        for step in recipe.steps
    )


__all__ = [
    "MENDER_STAGE_OWN_USER_URL",
    "h1_alias_matches_researcher",
    "h1_signup_recipe_review_token",
    "h1_signup_resource_manifest",
    "is_reviewed_h1_signup_recipe",
    "requires_h1_signup_review",
]
