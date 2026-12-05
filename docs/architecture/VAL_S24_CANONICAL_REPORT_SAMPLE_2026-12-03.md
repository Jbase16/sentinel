# Revoked derived artifact remained accessible to an owned account

**Draft candidate:** `submission_candidate:abe99e64b1891c1084f552b76f2afd8a31ccf5c85d4ebd3879e98c3e45187163`
**Severity:** medium
**Confirmation:** confirmed
**Target:** `https://app.sentinel-lab.test:8443`

## Summary

In one controlled two-account run, the second owned account's previously issued artifact handle still returned the owned marker after revocation, while a direct read was denied. Cleanup and a post-cleanup denial were observed. The result establishes this stale artifact effect only.

## Evidence Attestation (non-replayable)

This draft attests recorded evidence. It contains no replayable request recipe.

```json
{
  "candidate_id": "artifact_lineage_candidate:91fa9951978cdef877d456aabd06d3180648cd990a1b25f0c50f60ec0ea2e6fb",
  "capture_ref": "native_ordered_capture:152d02a6f86ed71d41c373d2d81cc8a0120cc1e228372ae86021917c38a00b2e",
  "cleanup": {
    "post_cleanup_denied": true,
    "verified": true
  },
  "evidence_root": "682c823626a23eeed1576c861802dec61a4a2aa8389db46b568ad5ab538a652b",
  "independent_evidence_ref": "derived_independent_evidence:e944188a8bf3f14a655b12100fe846392fb6e30e3a5f02ce6a25f4795523aa27",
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
  "phase_evidence_ref": "derived_artifact_phase_evidence:fcff949702c706af18f3a60af6f3d89ad84d8bce555abb806662706c48d42fe1",
  "plan_ref": "derived_artifact_experiment_plan:40e2e7e7981d1c2813edfdc6fdd6c66ab953d6193ae17ccc4f00185ebf2e27fe",
  "replayable": false,
  "source_receipt_id": "behavioral-a7dcf70ee154e2db2bae5faced16e0aec993e4967e5c460d658c9015442e400b"
}
```

## Reviewer Validation with Fresh Owned Objects

The proof objects were removed after validation. These instructions describe a fresh test and do not replay the retained evidence.

1. Create two separate, low-privilege accounts that you own on the authorized target.
2. With Account A, create an owned private resource containing a fresh, unique marker. Give Account B only the access needed to obtain its own derived artifact, then verify that the artifact returns the marker before revocation.
3. Apply the reviewed revocation. With Account B, verify a direct resource read is denied, then repeat only its previously captured artifact read.
4. A successful old-artifact response containing the marker while the direct read is denied reproduces the tested stale effect. A denial or response without the marker does not.
5. Apply the reviewed owned-resource cleanup and verify the old artifact is denied afterward.

## Evidence Bindings

- `obs-da706ad2b8ee33167907ac84f3e8447684dd2729bfd866630610a567baf52d02` / `behavioral-a7dcf70ee154e2db2bae5faced16e0aec993e4967e5c460d658c9015442e400b` / provenance `682c823626a23eeed1576c861802dec61a4a2aa8389db46b568ad5ab538a652b`

## Suggested Remediation

Bind derived artifact access to current authorization and reject a handle after its authorization is revoked. Invalidate or recheck existing handles before serving protected content.

## Impact

The second owned account retained access to the controlled marker through its old artifact handle after revocation. Other accounts, resources, and broader impact were not tested.

Effect class: revocation failure in derived artifact access
