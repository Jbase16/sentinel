# Revoked derived artifact remained accessible to an owned account

**Draft candidate:** `submission_candidate:7fda96d5567df40deca25013b3aaa465b463a712347ded1385deb255d2fc352b`
**Severity:** medium
**Confirmation:** confirmed
**Target:** `https://app.sentinel-lab.test:8443`

## Summary

In one controlled two-account run, the second owned account's previously issued artifact handle still returned the owned marker after revocation, while a direct read was denied. Cleanup and a post-cleanup denial were observed. The result establishes this stale artifact effect only.

## Evidence Attestation (non-replayable)

This draft attests recorded evidence. It contains no replayable request recipe.

```json
{
  "candidate_id": "artifact_lineage_candidate:b6f71ea6906d3733b2360ae32a1bed03e207b8b53b55216b665560908a36a4bb",
  "capture_ref": "native_ordered_capture:c15d8b0da8b8ff9f8a8e2a6a2cd7ee27b4ea13484f78df2c6c8bdb552403bccb",
  "cleanup": {
    "post_cleanup_denied": true,
    "verified": true
  },
  "evidence_root": "36800cd82f6f4c08ca461bcfb73aa51ba873593d81bfd24254582f8d6293936d",
  "independent_evidence_ref": "derived_independent_evidence:4cd8e89ad4d5d7176ce39825405062f5f9c3413f33df9daa548f5b4aa0cd34ad",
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
  "phase_evidence_ref": "derived_artifact_phase_evidence:ab31671b058178dc40685158af3bacc15c7ff55d28df7a188708f8079925360d",
  "plan_ref": "derived_artifact_experiment_plan:8d7ef086a078e51b20ad5d9df7e63857fbb458b5363b734d962e81d64014c788",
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
  "reviewed_profile_ref": "derived_experiment_profile:06ab407492b6aac1950fe272f254091a344d320ba843dae70128210749944604",
  "source_receipt_id": "behavioral-5eebe1106693549cd0cc89b38ff593d35e67d8222496c22e50c86d0c494c3f27"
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

- `obs-fdf1590ca656f74a7c9ac3c9000f98262f632d5fbed5aee51615153f53bd2d87` / `behavioral-5eebe1106693549cd0cc89b38ff593d35e67d8222496c22e50c86d0c494c3f27` / provenance `36800cd82f6f4c08ca461bcfb73aa51ba873593d81bfd24254582f8d6293936d`

## Suggested Remediation

Bind derived artifact access to current authorization and reject a handle after its authorization is revoked. Invalidate or recheck existing handles before serving protected content.

## Impact

The second owned account retained access to the controlled marker through its old artifact handle after revocation. Other accounts, resources, and broader impact were not tested.

Effect class: revocation failure in derived artifact access
