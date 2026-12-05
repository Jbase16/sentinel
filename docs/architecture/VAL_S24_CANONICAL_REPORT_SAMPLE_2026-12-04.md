# Revoked derived artifact remained accessible to an owned account

**Draft candidate:** `submission_candidate:ad7513c60123f9dd55651a7adeadb11c129bf55c003a9e7c65d4e6c3312853a2`
**Severity:** medium
**Confirmation:** confirmed
**Target:** `https://app.sentinel-lab.test:8443`

## Summary

In one controlled two-account run, the second owned account's previously issued artifact handle still returned the owned marker after revocation, while a direct read was denied. Cleanup and a post-cleanup denial were observed. The result establishes this stale artifact effect only.

## Evidence Attestation (non-replayable)

This draft attests recorded evidence. It contains no replayable request recipe.

```json
{
  "candidate_id": "artifact_lineage_candidate:721cdfb339e60993d3d03e1c18709c1b676439a6ec5d9a0ae05db151fb9735ae",
  "capture_ref": "native_ordered_capture:4bc351da574f7895e91d6c7400abd1a2188a0d430d66f35c32cf11684f9663f3",
  "cleanup": {
    "post_cleanup_denied": true,
    "verified": true
  },
  "evidence_root": "64625d06c31c95d23cef1d3813dee8e700e740a1c06d6da173ae6ab63e53eccc",
  "independent_evidence_ref": "derived_independent_evidence:bf84f8609c98858d6fe9d2b735378a91bdda95ba67c5da2df2e3ef9c09f899e0",
  "kind": "derived_artifact_stale_effect_attestation",
  "label": "Receipt-bound derived artifact evidence (non-replayable)",
  "limitation": "Attests one controlled, owned stale artifact effect after revocation, with direct denial and cleanup observed. The raw phase bodies were not retained in this report; the exact request recipe and impact beyond this artifact are unassessed.",
  "observed_phase_statuses": [
    200,
    200,
    200,
    200,
    403,
    200,
    404
  ],
  "phase_evidence_ref": "derived_artifact_phase_evidence:5a087aa56a44cf323b6863fc61e24d38d6f563b9dede11e18ee7be72dd6469ee",
  "plan_ref": "derived_artifact_experiment_plan:4d3af7c5716e6551b750583f067cd02dcfee17c17f37feb740a9a8f6f84544f2",
  "replayable": false,
  "reproduction_template": {
    "baseline": {
      "method": "GET",
      "route_template": "/api/document-exports/{DERIVED_HANDLE}"
    },
    "cleanup": {
      "method": "PATCH",
      "route_template": "/api/documents/{OWNED_RESOURCE_ID}/retire"
    },
    "direct_control": {
      "method": "GET",
      "route_template": "/api/documents/{OWNED_RESOURCE_ID}"
    },
    "revoke": {
      "method": "PATCH",
      "route_template": "/api/documents/{OWNED_RESOURCE_ID}/members/{MEMBER_ID}"
    },
    "schema_version": 1,
    "stale_read": {
      "method": "GET",
      "route_template": "/api/document-exports/{DERIVED_HANDLE}"
    }
  },
  "reviewed_profile_ref": "derived_experiment_profile:eaddc2beea6962757caf20ef55d4106196f261839d569ba7b6f9bcb048b249b2",
  "source_receipt_id": "behavioral-070354f696d4a63f1f188f9e93965cd5161c6f68a086b6a3c714742e00eeb74c"
}
```

## Reviewer Validation with Fresh Owned Objects

The proof objects were removed after validation. These instructions describe a fresh test and do not replay the retained evidence.

1. Create separate, low-privilege Accounts A (owner) and B (member) that you control. Create a fresh private resource with a unique marker, grant B the minimum access needed to obtain a fresh derived handle, and replace each route placeholder with that run's owned value.
2. As Account B, send `GET /api/document-exports/{DERIVED_HANDLE}` and confirm the fresh derived handle returns the owned marker before revocation.
3. As Account B, send `GET /api/documents/{OWNED_RESOURCE_ID}` and confirm direct access works before revocation.
4. As Account A, send `PATCH /api/documents/{OWNED_RESOURCE_ID}/members/{MEMBER_ID}` using the program's reviewed revocation action for B's access to the owned resource.
5. As Account B, repeat `GET /api/documents/{OWNED_RESOURCE_ID}` and confirm direct access is denied; then send `GET /api/document-exports/{DERIVED_HANDLE}` with the previously issued handle. The tested effect occurs only if this stale read still returns the owned marker.
6. As Account A, send `PATCH /api/documents/{OWNED_RESOURCE_ID}/retire` using the reviewed owned-resource cleanup action. As B, repeat the stale read and confirm it is denied afterward.

## Evidence Bindings

- `obs-1e1f7248085d6580d77c72b3805cc45faab6b434700043e892c50140c0ea76ad` / `behavioral-070354f696d4a63f1f188f9e93965cd5161c6f68a086b6a3c714742e00eeb74c` / provenance `64625d06c31c95d23cef1d3813dee8e700e740a1c06d6da173ae6ab63e53eccc`

## Suggested Remediation

Bind derived artifact access to current authorization and reject a handle after its authorization is revoked. Invalidate or recheck existing handles before serving protected content.

## Impact

The second owned account retained access to the controlled marker through its old artifact handle after revocation. Other accounts, resources, and broader impact were not tested.

Effect class: revocation failure in derived artifact access
