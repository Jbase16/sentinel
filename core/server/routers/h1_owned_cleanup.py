"""Local recovery view for durable H1 owned-object cleanup obligations."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field

from core.data.h1_owned_cleanup_obligations import (
    H1OwnedCleanupObligationDenied,
    H1_OWNED_CLEANUP_OBLIGATIONS,
)
from core.server.routers.val_derived_exemplar import _operator_token


router = APIRouter(tags=["foundry"])


class ReconcileH1OwnedCleanupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    capture_ref: str = Field(pattern=r"^native_ordered_capture:[0-9a-f]{64}$")
    candidate_id: str = Field(pattern=r"^artifact_lineage_candidate:[0-9a-f]{64}$")
    receipt_id: str = Field(pattern=r"^behavioral-[0-9a-f]{64}$")


@router.get("/h1-owned-cleanup-obligations")
async def list_h1_owned_cleanup_obligations(
    response: Response,
    limit: int = Query(default=50, ge=1, le=100),
    before_id: int | None = Query(default=None, ge=1),
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    try:
        rows = await H1_OWNED_CLEANUP_OBLIGATIONS.list_pending(
            limit=limit, before_id=before_id,
        )
    except H1OwnedCleanupObligationDenied as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "status": "pending_cleanup_obligations",
        "count": len(rows),
        "obligations": rows,
        "next_before_id": rows[-1]["id"] if len(rows) == limit else None,
        "target_traffic_sent": False,
    }


@router.post("/h1-owned-cleanup-obligations/reconcile")
async def reconcile_h1_owned_cleanup_obligation(
    req: ReconcileH1OwnedCleanupRequest,
    response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    """Recheck an already persisted exact receipt; never replay target traffic."""

    response.headers["Cache-Control"] = "no-store"
    try:
        verified = await H1_OWNED_CLEANUP_OBLIGATIONS.close_verified(
            capture_ref=req.capture_ref,
            candidate_id=req.candidate_id,
            receipt_id=req.receipt_id,
        )
    except H1OwnedCleanupObligationDenied as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "status": "verified" if verified else "untracked_capture",
        "cleanup_verified": verified,
        "verified_cleanup_receipt_id": req.receipt_id if verified else None,
        "target_traffic_sent": False,
    }
