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
from tests.unit.test_derived_artifact_exemplar_profile import _fixture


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
