"""Value-free suggestions from private, selected S24 native records."""

from __future__ import annotations

import copy
import json

import pytest

from core.behavior.derived_artifact_locator_suggestions import (
    DerivedLocatorSuggestionDenied,
    suggest_derived_artifact_exemplar_locators,
)
from core.behavior.lineage import ValueLineageLedger
from tests.unit.test_derived_artifact_exemplar_profile import _fixture, _vulnerable_fixture


def _suggest(kwargs, *, candidate_id=None):
    selection = kwargs["selection"]
    return suggest_derived_artifact_exemplar_locators(
        exemplar_records=kwargs["exemplar_records"],
        exemplar_candidate_id=candidate_id or selection.exemplar_candidate_id,
        exemplar_creation_source_ref=selection.exemplar_creation_source_ref,
        phase_source_refs=selection.phase_source_refs,
        fresh_capture=kwargs["fresh_capture"],
        fresh_candidate_id=kwargs["fresh_candidate_id"],
        fresh_creation_source_ref=selection.fresh_creation_source_ref,
        exemplar_kind=kwargs.get("exemplar_kind", "secure_exemplar"),
    )


@pytest.mark.parametrize("twin", ("secure", "vulnerable"))
def test_selected_secure_exemplar_suggests_all_fields_without_private_values(twin):
    kwargs, old_values, fresh_values = _fixture(twin=twin, navigation=False)
    result = _suggest(kwargs)
    selection = kwargs["selection"]

    assert result["status"] == "review_required"
    assert result["executable"] is False
    assert result["finding_authority"] is False
    assert result["promotion_authority"] is False
    assert len(result["fields"]) == 14
    for name, field in result["fields"].items():
        if name == "revoke_pointer":
            # /revoked is also a captured denial value. Do not expose it as a
            # structural key merely because the compiler could accept it.
            assert field == {"status": "missing", "candidates": [], "candidate_count": 0}
            continue
        assert field["status"] == "unique", name
        assert field["candidate_count"] == 1
        candidate = field["candidates"][0]
        expected = getattr(selection, name)
        if hasattr(expected, "to_dict"):
            assert candidate["kind"] == expected.kind.value
            assert candidate["pointer"] == expected.pointer
        else:
            assert "kind" not in candidate
            assert candidate["pointer"] == expected
        assert candidate["evidence_source_refs"]
        assert all(ref.startswith("source_ref:") for ref in candidate["evidence_source_refs"])

    public = json.dumps(result, sort_keys=True)
    for secret in (*old_values, *fresh_values, "member@example.test", "owned-canary", '"revoked"'):
        assert secret not in public
    assert "request_body" not in public
    assert "response_body" not in public
    assert "https://" not in public


def test_multiple_cleanup_ack_paths_are_ambiguous_and_not_auto_selected():
    kwargs, _, _ = _fixture(navigation=False)
    kwargs = copy.deepcopy(kwargs)
    kwargs["exemplar_records"][7]["response_body"] = '{"deleted":true,"retired":true}'

    result = _suggest(kwargs)
    field = result["fields"]["cleanup_pointer"]
    assert field["status"] == "ambiguous"
    assert {item["pointer"] for item in field["candidates"]} == {"/deleted", "/retired"}


def test_missing_cleanup_ack_stays_missing():
    kwargs, _, _ = _fixture(navigation=False)
    kwargs = copy.deepcopy(kwargs)
    kwargs["exemplar_records"][7]["response_body"] = '{"deleted":false}'

    result = _suggest(kwargs)
    assert result["fields"]["cleanup_pointer"] == {
        "status": "missing", "candidates": [], "candidate_count": 0,
    }


def test_secret_bearing_json_keys_and_path_segments_never_leave_suggestions():
    kwargs, old_values, _ = _fixture(navigation=False)
    kwargs = copy.deepcopy(kwargs)
    handle = old_values[1]
    resource = old_values[0]
    response = json.loads(kwargs["exemplar_records"][0]["response_body"])
    response[handle] = resource
    kwargs["exemplar_records"][0]["response_body"] = json.dumps(response)
    candidate_id = ValueLineageLedger(
        kwargs["exemplar_records"][:3]
    ).artifact_candidates[0].candidate_id

    result = _suggest(kwargs, candidate_id=candidate_id)
    public = json.dumps(result)
    assert handle not in public
    assert resource not in public
    assert "/documentId" in public
    assert "/segments/2" in public


def test_duplicate_json_key_or_wrong_fresh_candidate_refuses_suggestions():
    kwargs, _, _ = _fixture(navigation=False)
    kwargs = copy.deepcopy(kwargs)
    with pytest.raises(DerivedLocatorSuggestionDenied, match="candidate_unavailable"):
        suggest_derived_artifact_exemplar_locators(
            exemplar_records=kwargs["exemplar_records"],
            exemplar_candidate_id=kwargs["selection"].exemplar_candidate_id,
            exemplar_creation_source_ref=kwargs["selection"].exemplar_creation_source_ref,
            phase_source_refs=kwargs["selection"].phase_source_refs,
            fresh_capture=kwargs["fresh_capture"],
            fresh_candidate_id="artifact_lineage_candidate:" + "f" * 64,
            fresh_creation_source_ref=kwargs["selection"].fresh_creation_source_ref,
        )

    kwargs["exemplar_records"][0]["request_body"] = '{"body":"one","body":"two"}'
    candidate_id = ValueLineageLedger(
        kwargs["exemplar_records"][:3]
    ).artifact_candidates[0].candidate_id
    with pytest.raises(DerivedLocatorSuggestionDenied, match="ambiguous_json"):
        _suggest(kwargs, candidate_id=candidate_id)


def test_unparsed_selected_body_refuses_value_free_preview():
    kwargs, _, _ = _fixture(navigation=False)
    kwargs = copy.deepcopy(kwargs)
    kwargs["exemplar_records"][5]["response_body"] = "plain revoked response"

    with pytest.raises(DerivedLocatorSuggestionDenied, match="unparsed_body"):
        _suggest(kwargs)


def test_insecure_exemplar_phase_refuses_suggestions():
    kwargs, _, _ = _fixture(navigation=False)
    kwargs = copy.deepcopy(kwargs)
    kwargs["exemplar_records"][5]["response_status"] = 200

    with pytest.raises(DerivedLocatorSuggestionDenied, match="secure_phase_invalid"):
        _suggest(kwargs)


def test_vulnerable_exemplar_suggests_only_value_free_review_fields():
    kwargs, old_values, fresh_values = _vulnerable_fixture()
    result = _suggest(kwargs)
    selection = kwargs["selection"]

    assert result["schema_version"] == 1
    assert result["status"] == "review_required"
    assert result["executable"] is False
    assert result["finding_authority"] is False
    assert result["promotion_authority"] is False
    assert set(result["fields"]) == {
        "creation_marker_locator", "creation_resource_locator",
        "producer_resource_locator", "baseline_resource_locator",
        "producer_member_locator", "producer_recipient_locator",
        "revoke_resource_locator", "revoke_member_locator",
        "direct_resource_locator", "cleanup_resource_locator",
        "effect_pointer", "revoke_pointer", "cleanup_pointer", "denial_pointer",
    }
    for name, field in result["fields"].items():
        assert field["status"] == "unique", name
        assert field["candidate_count"] == 1
        assert field["candidates"][0]["pointer"] == (
            getattr(selection, name).pointer
            if hasattr(getattr(selection, name), "pointer") else
            getattr(selection, name)
        )
    denial_sources = result["fields"]["denial_pointer"]["candidates"][0]["evidence_source_refs"]
    assert denial_sources == [selection.phase_source_refs[4], selection.phase_source_refs[6]]
    effect_sources = result["fields"]["effect_pointer"]["candidates"][0]["evidence_source_refs"]
    assert selection.phase_source_refs[3] in effect_sources

    public = json.dumps(result, sort_keys=True)
    for secret in (*old_values, *fresh_values, "member@example.test", "owned-canary"):
        assert secret not in public
    assert "request_body" not in public
    assert "response_body" not in public


@pytest.mark.parametrize(("mutation", "reason"), [
    ("stale_denied", "vulnerable_phase_invalid"),
    ("direct_allowed", "vulnerable_phase_invalid"),
    ("owner_absence_allowed", "vulnerable_phase_invalid"),
    ("owner_absence_wrong_actor", "vulnerable_phase_invalid"),
    ("owner_absence_wrong_route", "vulnerable_phase_invalid"),
    ("missing_owner_absence", "input_invalid"),
])
def test_vulnerable_suggestions_refuse_wrong_phase_shape(mutation, reason):
    from dataclasses import replace

    kwargs, _, _ = _vulnerable_fixture()
    kwargs = copy.deepcopy(kwargs)
    selected = {item["id"]: item for item in kwargs["exemplar_records"]}
    if mutation == "stale_denied":
        selected["p3-stale"]["response_status"] = 403
    elif mutation == "direct_allowed":
        selected["p4-denied"]["response_status"] = 200
    elif mutation == "owner_absence_allowed":
        selected["p7-owner-absent"]["response_status"] = 200
    elif mutation == "owner_absence_wrong_actor":
        selected["p7-owner-absent"]["persona_id"] = "member-shared"
    elif mutation == "owner_absence_wrong_route":
        selected["p7-owner-absent"]["url"] = "https://owned.example.test/api/documents/other"
    else:
        kwargs["selection"] = replace(
            kwargs["selection"],
            phase_source_refs=kwargs["selection"].phase_source_refs[:-1],
        )
    with pytest.raises(DerivedLocatorSuggestionDenied, match=reason):
        _suggest(kwargs)


def test_vulnerable_suggestions_do_not_invent_missing_stale_marker_or_accept_wrong_kind():
    kwargs, _, _ = _vulnerable_fixture()
    kwargs = copy.deepcopy(kwargs)
    stale = next(item for item in kwargs["exemplar_records"] if item["id"] == "p3-stale")
    stale["response_body"] = '{"documentId":"doc-other","body":"not-owned"}'
    result = _suggest(kwargs)
    assert result["fields"]["effect_pointer"]["status"] == "missing"

    kwargs["exemplar_kind"] = "secure_exemplar"
    with pytest.raises(DerivedLocatorSuggestionDenied, match="input_invalid"):
        _suggest(kwargs)
    kwargs["exemplar_kind"] = "unknown"
    with pytest.raises(DerivedLocatorSuggestionDenied, match="kind_invalid"):
        _suggest(kwargs)
