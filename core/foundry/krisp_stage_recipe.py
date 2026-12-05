"""Reviewed email signup submission for Krisp's in-scope staging app.

Completion of these browser steps establishes a submitted form, not a
verified account. The caller must check the target's post-submit state and
email verification before treating the retained window as authenticated.
"""

from __future__ import annotations

import re

from core.base.scope import canonical_origin

from .recipe import RecipeStep, SignupRecipe, StepKind


ORIGIN = "https://stage.app.krisp.ai"
API_ORIGIN = "https://stage.api.krisp.ai"
SIGNUP_URL = f"{ORIGIN}/sign-up"
VERIFY_URL = f"{ORIGIN}/verify"
API_SIGNUP_URLS = (
    f"{API_ORIGIN}/v2/auth/email/web-sign-up",
    f"{API_ORIGIN}/v2/auth/web-sign-up/enterprise/",
)
AUTHORIZED_ORIGINS = (ORIGIN, API_ORIGIN)
SERVICE_HANDLE = "krisp_staging_signup"
VISUAL_VARIANT = "krisp_stage_email_v6"
CHALLENGE_RESOURCE_PROFILE = "krisp_stage_recaptcha"
_REVIEW_MARKER = re.compile(r"h1_active_review_sha256:[0-9a-f]{64}\Z")
_RESEARCH_USERNAME = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
_EMAIL_SELECTOR = {"by": "css", "value": 'input[placeholder="name@company.com"]'}
_EXPAND_EMAIL_SELECTOR = {"by": "css", "value": 'button[data-test-id="continueWithEmail"]'}
_SUBMIT_SELECTOR = {"by": "css", "value": 'button[data-test-id="signUpButton"]'}
_VERIFY_FORM_SELECTOR = {"by": "css", "value": '[data-test-id="verifyForm"]'}


def _steps() -> list[RecipeStep]:
    return [
        RecipeStep(kind=StepKind.NAVIGATE, label="Open Krisp staging signup", url=SIGNUP_URL),
        RecipeStep(
            kind=StepKind.CLICK, label="Expand email signup",
            selector=dict(_EXPAND_EMAIL_SELECTOR),
        ),
        RecipeStep(
            kind=StepKind.WAIT_FOR, label="Wait for work email field",
            selector=dict(_EMAIL_SELECTOR), timeout_s=15.0,
        ),
        RecipeStep(
            kind=StepKind.FILL, label="Enter owned H1 alias",
            selector=dict(_EMAIL_SELECTOR), value_binding="persona:email",
            semantic_key="email",
        ),
        RecipeStep(
            kind=StepKind.CLICK, label="Submit free signup",
            selector=dict(_SUBMIT_SELECTOR),
            metadata={"account_creation_submit": True},
        ),
        RecipeStep(
            kind=StepKind.NAVIGATE, label="Observe verification URL after submit",
            url=VERIFY_URL, timeout_s=20.0,
            metadata={"navigation_role": "observe"},
        ),
        RecipeStep(
            kind=StepKind.WAIT_FOR, label="Confirm verification flow opened",
            selector=dict(_VERIFY_FORM_SELECTOR), timeout_s=20.0,
        ),
    ]


def build_krisp_stage_signup_recipe(
    review_marker: str, *, api_review_marker: str,
    researcher_username: str,
) -> SignupRecipe:
    if not isinstance(review_marker, str) or _REVIEW_MARKER.fullmatch(review_marker) is None:
        raise ValueError("current H1 active review marker is required")
    if (
        not isinstance(api_review_marker, str)
        or _REVIEW_MARKER.fullmatch(api_review_marker) is None
        or api_review_marker == review_marker
    ):
        raise ValueError("current H1 staging API review marker is required")
    if (
        not isinstance(researcher_username, str)
        or _RESEARCH_USERNAME.fullmatch(researcher_username) is None
    ):
        raise ValueError("current H1 researcher username is required")
    recipe = SignupRecipe(
        service_handle=SERVICE_HANDLE,
        name="Krisp staging owned-email signup submission",
        origin=ORIGIN,
        steps=_steps(),
        source="hand-written",
        notes="Submit one owned H1 alias; count the attempt until independent account proof.",
        visual_variant=VISUAL_VARIANT,
        provenance={
            "h1_review_marker": review_marker,
            "h1_api_review_marker": api_review_marker,
            "reviewed_url": SIGNUP_URL,
            "reviewed_api_urls": list(API_SIGNUP_URLS),
            "h1_researcher_username": researcher_username,
        },
    )
    recipe.derive_required_persona_fields()
    recipe.validate()
    return recipe


def is_reviewed_krisp_stage_signup_recipe(
    recipe: SignupRecipe, review_marker: str, *, api_review_marker: str,
    credential_username: str,
) -> bool:
    """Fail closed if a stored recipe has changed from the reviewed UI steps."""

    return bool(
        isinstance(recipe, SignupRecipe)
        and isinstance(review_marker, str)
        and _REVIEW_MARKER.fullmatch(review_marker) is not None
        and isinstance(api_review_marker, str)
        and _REVIEW_MARKER.fullmatch(api_review_marker) is not None
        and api_review_marker != review_marker
        and isinstance(credential_username, str)
        and _RESEARCH_USERNAME.fullmatch(credential_username) is not None
        and recipe.service_handle == SERVICE_HANDLE
        and recipe.origin == ORIGIN
        and recipe.visual_variant == VISUAL_VARIANT
        and recipe.provenance == {
            "h1_review_marker": review_marker,
            "h1_api_review_marker": api_review_marker,
            "reviewed_url": SIGNUP_URL,
            "reviewed_api_urls": list(API_SIGNUP_URLS),
            "h1_researcher_username": credential_username,
        }
        and recipe.steps == _steps()
        and recipe.required_persona_fields == ["email"]
    )


def touches_krisp_stage_signup(recipe: SignupRecipe) -> bool:
    """Identify any signup recipe that could send a navigation to Krisp stage."""

    def is_stage(url: str | None) -> bool:
        origin = canonical_origin(url) if url else None
        return origin is not None and origin.as_url() in AUTHORIZED_ORIGINS

    return bool(
        recipe.service_handle == SERVICE_HANDLE
        or is_stage(recipe.origin)
        or any(
            step.kind is StepKind.NAVIGATE and is_stage(step.url)
            for step in recipe.steps
        )
    )


def normalize_krisp_stage_wire_snapshot(raw: object) -> dict[str, object]:
    """Keep only bounded exact signup POST metadata from the native window."""

    if not isinstance(raw, dict) or raw.get("hook_ready") is not True:
        raise ValueError("Krisp signup wire hook is unavailable")
    events = raw.get("events")
    if not isinstance(events, list) or len(events) > 8:
        raise ValueError("Krisp signup wire event count is invalid")
    clean: list[dict[str, object]] = []
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("Krisp signup wire event is invalid")
        method = event.get("method")
        url = event.get("url")
        source = event.get("source")
        state = event.get("transport_state")
        status = event.get("status")
        if (
            method != "POST"
            or url not in API_SIGNUP_URLS
            or source not in {"fetch", "xhr"}
            or state not in {
                "started", "response", "opaque_response",
                "transport_error", "aborted",
            }
            or type(status) is not int
            or not 0 <= status <= 599
            or (state == "response" and status < 100)
            or (state != "response" and status != 0)
        ):
            raise ValueError("Krisp signup wire event is outside reviewed paths")
        clean.append({
            "method": "POST", "url": url, "source": source,
            "transport_state": state, "status": status,
        })
    if raw.get("observation_state") != (
        "page_api_observed" if clean else "not_observed"
    ):
        raise ValueError("Krisp signup wire observation state is invalid")
    return {
        "hook_ready": True,
        "observation_state": raw["observation_state"],
        "events": clean,
    }


__all__ = [
    "ORIGIN", "API_ORIGIN", "AUTHORIZED_ORIGINS", "API_SIGNUP_URLS",
    "SIGNUP_URL", "VERIFY_URL", "SERVICE_HANDLE", "VISUAL_VARIANT",
    "CHALLENGE_RESOURCE_PROFILE",
    "build_krisp_stage_signup_recipe", "is_reviewed_krisp_stage_signup_recipe",
    "touches_krisp_stage_signup", "normalize_krisp_stage_wire_snapshot",
]
