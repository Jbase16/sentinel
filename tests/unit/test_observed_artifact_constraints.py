"""Focused contracts for redacted, partial derived-artifact observations."""

from copy import deepcopy

import pytest

from core.behavior.capability_contract import (
    CAPABILITY_CONSTRAINT_AXES,
    ObservedCapabilityConstraints,
    ObservedConstraintAxis,
)
from core.behavior.normalize import stable_hash


AXES = (
    "issuer", "subject", "audience", "resource", "tenant", "operation",
    "origin", "lifetime", "use_count", "revocation",
)
SOURCE_REF = stable_hash("native_ordered_capture", "owned-capture")
VALUE_REF = stable_hash("derived_artifact_observed_value", "owned-value")
PHASE_REF = stable_hash("derived_artifact_phase_evidence", "owned-phases")


def _observed() -> ObservedCapabilityConstraints:
    axes = {name: ObservedConstraintAxis("unknown") for name in AXES}
    axes["issuer"] = ObservedConstraintAxis("issue_context", SOURCE_REF, VALUE_REF)
    axes["audience"] = ObservedConstraintAxis("ambiguous", SOURCE_REF)
    axes["origin"] = ObservedConstraintAxis("use_context", SOURCE_REF, VALUE_REF)
    return ObservedCapabilityConstraints.build(axes)


def test_exact_ten_axes_are_required_in_canonical_order():
    assert CAPABILITY_CONSTRAINT_AXES == AXES
    observed = _observed()
    assert tuple(observed.to_dict()["axes"]) == AXES

    missing = dict(observed.axes)
    missing.pop("tenant")
    with pytest.raises(ValueError, match="axes are incomplete"):
        ObservedCapabilityConstraints.build(missing)

    extra = dict(observed.axes)
    extra["scope"] = ObservedConstraintAxis("unknown")
    with pytest.raises(ValueError, match="axes are incomplete"):
        ObservedCapabilityConstraints.build(extra)


def test_redacted_roundtrip_and_evidence_hash():
    observed = _observed()
    encoded = observed.to_dict()
    assert encoded["schema_version"] == 1
    assert encoded["evidence_ref"] == stable_hash(
        "observed_capability_constraints", encoded["axes"],
    )
    assert ObservedCapabilityConstraints.from_mapping(encoded) == observed
    assert "owned-value" not in str(encoded)
    assert "owned-capture" not in str(encoded)


@pytest.mark.parametrize("state", ["unknown", "ambiguous"])
def test_unknown_and_ambiguous_axes_cannot_have_values(state):
    with pytest.raises(ValueError, match="value and state differ"):
        ObservedConstraintAxis(state, SOURCE_REF, VALUE_REF)
    axis = ObservedConstraintAxis(state, SOURCE_REF if state == "ambiguous" else None)
    assert axis.value_ref is None
    if state == "unknown":
        with pytest.raises(ValueError, match="unknown artifact constraint has a source"):
            ObservedConstraintAxis(state, SOURCE_REF)


def test_raw_values_and_forged_evidence_hash_are_rejected():
    with pytest.raises(ValueError, match="value reference is invalid"):
        ObservedConstraintAxis("issue_context", SOURCE_REF, "Bearer owned-secret")
    with pytest.raises(ValueError, match="source is invalid"):
        ObservedConstraintAxis("issue_context", "https://target.test/export", VALUE_REF)

    tampered = deepcopy(_observed().to_dict())
    tampered["axes"]["issuer"]["value_ref"] = stable_hash(
        "derived_artifact_observed_value", "different-value",
    )
    with pytest.raises(ValueError, match="evidence reference changed"):
        ObservedCapabilityConstraints.from_mapping(tampered)
    tampered = deepcopy(_observed().to_dict())
    tampered["evidence_ref"] = stable_hash("observed_capability_constraints", "forged")
    with pytest.raises(ValueError, match="evidence reference changed"):
        ObservedCapabilityConstraints.from_mapping(tampered)


def test_revocation_effect_is_bound_to_verdict_and_phase_evidence():
    observed = _observed()
    vulnerable = observed.with_revocation_effect(
        verdict="vulnerable_stale_artifact_effect", phase_evidence_ref=PHASE_REF,
    )
    secure = observed.with_revocation_effect(
        verdict="secure_revocation_honored", phase_evidence_ref=PHASE_REF,
    )
    vulnerable_axis = dict(vulnerable.axes)["revocation"]
    assert vulnerable_axis.state == "effect_tested"
    assert vulnerable_axis.source_ref == PHASE_REF
    assert vulnerable_axis.value_ref == stable_hash(
        "derived_artifact_revocation_effect", "vulnerable_stale_artifact_effect",
    )
    assert secure.evidence_ref != vulnerable.evidence_ref
    assert dict(secure.axes)["revocation"].value_ref != vulnerable_axis.value_ref
    assert observed.with_revocation_effect(
        verdict="inconclusive", phase_evidence_ref=PHASE_REF,
    ) == observed

    different_phase = stable_hash("derived_artifact_phase_evidence", "other-phases")
    assert observed.with_revocation_effect(
        verdict="vulnerable_stale_artifact_effect",
        phase_evidence_ref=different_phase,
    ).evidence_ref != vulnerable.evidence_ref
    with pytest.raises(ValueError, match="revocation effect is invalid"):
        observed.with_revocation_effect(
            verdict="vulnerable_stale_artifact_effect", phase_evidence_ref=SOURCE_REF,
        )
    with pytest.raises(ValueError, match="revocation effect is invalid"):
        observed.with_revocation_effect(
            verdict="unverified", phase_evidence_ref=PHASE_REF,
        )
    with pytest.raises(ValueError, match="already assessed"):
        vulnerable.with_revocation_effect(
            verdict="secure_revocation_honored", phase_evidence_ref=PHASE_REF,
        )


def test_one_use_effect_requires_observed_issuance_and_binds_result():
    axes = {name: ObservedConstraintAxis("unknown") for name in AXES}
    issued_ref = stable_hash("derived_one_use_max_uses", 1)
    axes["use_count"] = ObservedConstraintAxis(
        "issue_context", SOURCE_REF, issued_ref,
    )
    observed = ObservedCapabilityConstraints.build(axes)
    phase_ref = stable_hash("derived_one_use_phase_evidence", "owned-phases")
    vulnerable = observed.with_use_count_effect(
        verdict="vulnerable_one_use_replay_effect", phase_evidence_ref=phase_ref,
    )
    secure = observed.with_use_count_effect(
        verdict="secure_one_use_honored", phase_evidence_ref=phase_ref,
    )
    assert dict(vulnerable.axes)["use_count"] == ObservedConstraintAxis(
        "effect_tested", phase_ref,
        stable_hash("derived_one_use_effect", {
            "issued_value_ref": issued_ref,
            "verdict": "vulnerable_one_use_replay_effect",
        }),
    )
    assert vulnerable.evidence_ref != secure.evidence_ref
    assert observed.with_use_count_effect(
        verdict="inconclusive", phase_evidence_ref=phase_ref,
    ) == observed
    with pytest.raises(ValueError, match="issuance is unavailable"):
        _observed().with_use_count_effect(
            verdict="secure_one_use_honored", phase_evidence_ref=phase_ref,
        )
    with pytest.raises(ValueError, match="use count effect is invalid"):
        observed.with_use_count_effect(
            verdict="secure_one_use_honored", phase_evidence_ref=PHASE_REF,
        )
    with pytest.raises(ValueError, match="issuance is unavailable"):
        vulnerable.with_use_count_effect(
            verdict="secure_one_use_honored", phase_evidence_ref=phase_ref,
        )
