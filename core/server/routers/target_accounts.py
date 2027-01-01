"""Authenticated, data-only configuration of recorded Foundry account flows."""
from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from core.foundry.target_accounts import (
    TargetAccountProfile,
    list_target_account_profiles,
    load_target_account_profile,
    save_target_account_profile,
)
from core.server.routers.auth import verify_sensitive_token

router = APIRouter(tags=["foundry"])


class TargetAccountProfileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    program_handle: str = Field(..., min_length=1, max_length=128)
    origin: str = Field(..., min_length=1, max_length=2048)
    login_recipe_id: str = Field(..., min_length=1, max_length=128)
    identity_url: str = Field(..., min_length=1, max_length=2048)
    email_pointer: str = Field(..., min_length=2, max_length=256)
    authorization_envelope_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    signup_recipe_id: str | None = Field(None, max_length=128)
    auth_mode: Literal["cookie_only", "airtable_hydration_cookie"] = "cookie_only"
    native_resource_manifest: dict[str, Any] | None = None
    native_resource_manifest_digest: str | None = None
    provided_persona_ids: list[str] = Field(default_factory=list, max_length=3)
    allow_signup: bool = False
    max_accounts: int = Field(2, ge=1, le=3)
    research_mode: Literal["h1_derived_artifact_capture"] | None = None
    recorded_research: dict[str, Any] | None = None


class RecordedResearchReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    program_handle: str = Field(..., min_length=1, max_length=128)
    origin: str = Field(..., min_length=1, max_length=2048)
    recorded_research: dict[str, Any]


@router.post("/recorded-research-review")
async def review_recorded_research_endpoint(
    req: RecordedResearchReviewRequest, _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Return the exact content marker to bind in separately signed authority."""
    from core.foundry.recorded_research import (
        RECORDED_RESEARCH_WORKFLOW, recorded_research_digest, validate_recorded_research,
    )
    try:
        value = validate_recorded_research(
            req.recorded_research, program_handle=req.program_handle, origin=req.origin,
        )
        marker = recorded_research_digest(value, program_handle=req.program_handle, origin=req.origin)
        return {"recorded_research": value, "authorization_marker": marker,
                "workflow": RECORDED_RESEARCH_WORKFLOW}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/target-account-profiles")
async def save_target_account_profile_endpoint(
    req: TargetAccountProfileRequest, _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    try:
        return save_target_account_profile(TargetAccountProfile(**req.model_dump())).to_dict()
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/target-account-profiles")
async def list_target_account_profiles_endpoint(
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    try:
        return {"profiles": [profile.to_dict() for profile in list_target_account_profiles()]}
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/target-account-profiles/{program_handle}")
async def get_target_account_profile_endpoint(
    program_handle: str, origin: str = Query(..., min_length=1, max_length=2048),
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    try:
        profile = load_target_account_profile(program_handle, origin)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if profile is None:
        raise HTTPException(status_code=404, detail="target_account_profile_unavailable")
    return profile.to_dict()
