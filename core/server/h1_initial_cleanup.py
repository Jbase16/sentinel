"""Receipt-verified initial retirement admission for existing proof callers."""

from core.behavior.native_scan_lead_store import H1NativeScanLead
from core.data.h1_owned_cleanup_obligations import (
    H1OwnedCleanupObligationDenied,
    H1_OWNED_CLEANUP_OBLIGATIONS,
)


async def require_initial_cleanup(lead: H1NativeScanLead | None) -> None:
    """Keep legacy leads unchanged; a guided initial lead needs durable proof."""
    if lead is None or getattr(lead, "schema_version", 1) != 2:
        return
    proof = await H1_OWNED_CLEANUP_OBLIGATIONS.verified_initial_cleanup_proof(
        source_scan_id=lead.scan_id,
        manifest_digest=lead.lead_manifest_digest,
    )
    expected = {
        "source_scan_id": lead.scan_id,
        "capture_ref": lead.capture_ref,
        "candidate_id": lead.candidate_id,
        "obligation_ref": lead.cleanup_obligation_ref,
        "state": "verified",
        "cleanup_verified": True,
    }
    if proof is None or any(proof.get(key) != value for key, value in expected.items()):
        raise H1OwnedCleanupObligationDenied("h1_initial_cleanup_verification_required")
