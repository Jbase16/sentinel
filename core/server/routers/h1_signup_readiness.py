"""No-submit native readiness for an exact reviewed H1 signup page."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from core.bounty.h1_active_admission import (
    H1ActiveAdmissionError,
    fetch_h1_active_snapshot,
)
from core.bounty.h1_attribution import required_per_request_header
from core.bounty.h1_client import HackerOneClient
from core.foundry.authorization import AuthorizationDenied, get_envelope
from core.foundry.driver_native import GhostNativeDriver
from core.foundry.h1_recaptcha_profile import (
    RECAPTCHA_V3_SIGNUP_PROFILE,
    recaptcha_v3_signup_page_url,
)
from core.foundry.h1_staged_signup import h1_signup_resource_manifest
from core.foundry.recipe import StepKind
from core.foundry.recipe_store import load_recipe
from core.server.routers.auth import verify_sensitive_token
from core.server.routers.h1_signup_verification import (
    H1SignupRecipeReviewRequest,
    review_h1_signup_recipe_endpoint,
)


router = APIRouter(tags=["foundry"])
WORKFLOW = "h1_signup_recaptcha_readiness_v1"
_LOCK = asyncio.Lock()
class H1SignupReadinessRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipe_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    target_handle: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    target_url: str = Field(min_length=8, max_length=2048)
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


def _bounded_page_state(raw: Any) -> dict[str, int | bool]:
    if (
        not isinstance(raw, dict)
        or set(raw) != {
            "form_count", "input_count", "recaptcha_script_present",
            "recaptcha_execute_present",
        }
        or type(raw["form_count"]) is not int
        or type(raw["input_count"]) is not int
        or not 0 <= raw["form_count"] <= 10
        or not 0 <= raw["input_count"] <= 30
        or type(raw["recaptcha_script_present"]) is not bool
        or type(raw["recaptcha_execute_present"]) is not bool
    ):
        raise ValueError("h1_signup_readiness_page_state_invalid")
    return raw


async def _run_readiness_prefix(driver: GhostNativeDriver, recipe: Any) -> int:
    """Reach a credential-free signup form using signed, bounded UI steps."""

    executed = 0
    clicks = 0
    for step in recipe.steps[1:]:
        if step.kind is StepKind.FILL:
            break
        if executed >= 4:
            raise ValueError("h1_signup_readiness_prefix_too_long")
        if step.kind is StepKind.WAIT_FOR:
            if step.selector is None:
                raise ValueError("h1_signup_readiness_selector_invalid")
            await driver.wait_for(step.selector, min(step.timeout_s, 20.0))
        elif step.kind is StepKind.CLICK:
            if (
                clicks != 0
                or step.metadata.get("readiness_click") is not True
                or step.metadata.get("account_creation_submit") is True
                or step.selector is None
                or step.selector.get("by") != "css"
                or "button[type=button]" not in step.selector.get("value", "")
            ):
                raise ValueError("h1_signup_readiness_click_unreviewed")
            await driver.click(step.selector)
            clicks += 1
        else:
            raise ValueError("h1_signup_readiness_prefix_unreviewed")
        executed += 1
    return executed


@router.post("/h1-signup-readiness/observe")
async def observe_h1_signup_readiness_endpoint(
    req: H1SignupReadinessRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Load one admitted page, inspect only form and challenge readiness, close."""

    async with _LOCK:
        recipe = load_recipe(req.recipe_id)
        challenge_profile = (
            recipe.provenance.get("challenge_resource_profile") if recipe else None
        )
        if (
            recipe is None
            or not recipe.steps
            or recipe.steps[0].kind is not StepKind.NAVIGATE
            or recipe.steps[0].url != req.target_url
            or challenge_profile is not None and (
                challenge_profile != RECAPTCHA_V3_SIGNUP_PROFILE
                or recaptcha_v3_signup_page_url(recipe) != req.target_url
            )
            or challenge_profile is None
            and "native_resource_manifest" not in recipe.provenance
        ):
            raise HTTPException(
                status_code=409, detail="h1_signup_readiness_recipe_unreviewed",
            )
        try:
            review = await review_h1_signup_recipe_endpoint(
                req.recipe_id,
                H1SignupRecipeReviewRequest(target_handle=req.target_handle),
                _=True,
            )
            client = HackerOneClient()
            username = client.credential_username()
            current = await asyncio.to_thread(
                fetch_h1_active_snapshot, client,
                handle=req.target_handle, target_url=req.target_url,
            )
            envelope = get_envelope(req.envelope_id)
            if (
                current.target_url != req.target_url
                or current.target_origin != recipe.origin
                or current.required_basis_marker != review["review_marker"]
                or review["recipe_token"] not in (
                    envelope.authorization_basis.split() if envelope else []
                )
                or current.required_basis_marker not in (
                    envelope.authorization_basis.split() if envelope else []
                )
                or envelope is None
                or envelope.researcher_identity != username
                or envelope.target_handle != req.target_handle
                or envelope.authorized_origins != [recipe.origin]
                or envelope.allowed_workflows != [WORKFLOW]
                or envelope.max_accounts_per_service != 0
                or envelope.provisioned_persona_ids_by_origin
                or envelope.signup_persona_ids_by_origin
                or envelope.signup_recipe_ids_by_origin
                or envelope.signup_recipe_ids_by_origin_and_persona
                or envelope.h1_capture_urls_by_origin_and_persona
                or required_per_request_header(
                    current.program.policy, target_url=req.target_url,
                ) is not None
            ):
                raise ValueError("h1_signup_readiness_envelope_invalid")
            envelope.authorize_action(
                target_origin=recipe.origin, workflow=WORKFLOW,
            )
            if not current.admit(envelope).allows(req.target_url):
                raise ValueError("h1_signup_readiness_path_outside_scope")
            resource_manifest = h1_signup_resource_manifest(
                recipe, current.required_basis_marker, envelope=envelope,
            )
            if resource_manifest is not None:
                from core.bounty.h1_native_resources import (
                    authorize_native_resource_manifest,
                )

                resource_manifest = authorize_native_resource_manifest(
                    resource_manifest, current, envelope,
                )
        except (H1ActiveAdmissionError, AuthorizationDenied, ValueError) as exc:
            raise HTTPException(
                status_code=409, detail="h1_signup_readiness_admission_unavailable",
            ) from exc

        try:
            driver = await GhostNativeDriver.launch(headless=False)
        except Exception as exc:
            raise HTTPException(
                status_code=409, detail="h1_signup_readiness_native_unavailable",
            ) from exc
        stage = "origin_rules"
        try:
            resource_kwargs: dict[str, Any] = {"lockdown_mode": True}
            if challenge_profile is not None:
                resource_kwargs.update({
                    "challenge_resource_profile": challenge_profile,
                    "challenge_page_url": req.target_url,
                })
            if resource_manifest is not None:
                resource_kwargs.update({
                    "native_resource_manifest": resource_manifest,
                    "native_resource_manifest_digest": recipe.provenance[
                        "native_resource_manifest_digest"
                    ],
                })
            await driver.restrict_to_origins([recipe.origin], **resource_kwargs)
            stage = "navigation"
            driver.set_h1_research_username(username)
            await driver.navigate(req.target_url)
            stage = "readiness_prefix"
            prefix_steps = await _run_readiness_prefix(driver, recipe)
            stage = "page_inspection"
            for attempt in range(10):
                if await driver.current_url() != req.target_url:
                    raise ValueError("h1_signup_readiness_page_changed")
                state = _bounded_page_state(
                    await driver.h1_signup_readiness_snapshot(req.target_url)
                )
                if state["recaptcha_execute_present"] or (
                    challenge_profile is None and state["input_count"] > 0
                ):
                    break
                if attempt < 9:
                    await asyncio.sleep(1.0)
            return {
                "status": (
                    ("form_available" if state["input_count"] > 0 else "form_unavailable")
                    if challenge_profile is None else (
                        "script_available" if state["recaptcha_execute_present"]
                        else "script_unavailable"
                    )
                ),
                "form_present": state["form_count"] > 0,
                "input_count": state["input_count"],
                "readiness_prefix_steps_executed": prefix_steps,
                "recaptcha_script_present": state["recaptcha_script_present"],
                "recaptcha_execute_present": state["recaptcha_execute_present"],
                "signup_submit_clicked": False,
                "account_attempt_reserved": False,
            }
        except (RuntimeError, ValueError, TimeoutError) as exc:
            raise HTTPException(
                status_code=409,
                detail=f"h1_signup_readiness_native_unavailable:{stage}",
            ) from exc
        finally:
            await driver.close()


__all__ = ["WORKFLOW", "router"]
