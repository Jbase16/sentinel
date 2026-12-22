"""Transport-free profile compilation from a native secure exemplar."""

from __future__ import annotations

import copy
import json
from dataclasses import replace

import pytest

from core.behavior.derived_artifact_exemplar_profile import (
    ExemplarProfileDenied,
    ExemplarProfileSelection,
    NativePhaseAttestation,
    compile_derived_artifact_exemplar_profile,
)
from core.behavior.lineage import LocatorKind, ValueLineageLedger, ValueLocator
from core.behavior.native_capture_store import LoadedNativeOrderedCapture
from core.behavior.normalize import stable_hash
from core.server.routers.derived_artifact import DerivedArtifactProfileInput


ORIGIN = "https://owned.example.test"
OWNER = "owner-exemplar"
MEMBER = "member-shared"
SESSION_OWNER = "native-owner"
SESSION_MEMBER = "native-member"


def _record(
    name: str, actor: str, method: str, path: str, *,
    body=None, status=200, response=None,
):
    return {
        "id": name,
        "persona_id": actor,
        "method": method,
        "url": ORIGIN + path,
        "request_body": None if body is None else json.dumps(body),
        "response_status": status,
        "response_body": json.dumps(response if response is not None else {}),
        "transport_state": "target_response",
    }


def _discovery(prefix: str, owner: str, member: str, *, include_baseline=True):
    resource = f"doc-{prefix}abcde123456789012345"
    handle = f"exp-{prefix}abcde123456789012345"
    member_id = f"usr-{member}-abcde123456789"
    marker = "owned-canary-" + stable_hash("marker", prefix).split(":", 1)[1][:32]
    records = [
        _record(f"{prefix}-create", owner, "POST", "/api/documents", body={"body": marker}, response={"documentId": resource}),
        _record(f"{prefix}-produce", owner, "POST", f"/api/documents/{resource}/export-links", body={"memberEmail": "member@example.test"}, response={"export_handle": handle, "documentId": resource, "memberId": member_id}),
    ]
    if include_baseline:
        records.append(_record(f"{prefix}-baseline", member, "GET", f"/api/document-exports/{handle}", response={"documentId": resource, "body": marker}))
    return records, resource, handle, member_id, marker


def _fixture(*, same_member=True, twin="secure", navigation=True):
    discovery, resource, handle, member_id, marker = _discovery("ex", OWNER, MEMBER, include_baseline=False)
    phase = [
        _record("p0-baseline", MEMBER, "GET", f"/api/document-exports/{handle}", response={"documentId": resource, "body": marker}),
        _record("p1-direct", MEMBER, "GET", f"/api/documents/{resource}", response={"documentId": resource, "body": marker}),
        _record("p2-revoke", OWNER, "PATCH", f"/api/documents/{resource}/members/{member_id}", body={"active": False}, response={"revoked": member_id}),
        _record("p3-stale", MEMBER, "GET", f"/api/document-exports/{handle}", status=403, response={"error": "revoked"}),
        _record("p4-denied", MEMBER, "GET", f"/api/documents/{resource}", status=403, response={"error": "forbidden"}),
        _record("p5-retire", OWNER, "PATCH", f"/api/documents/{resource}/retire", body={"deleted": True}, response={"deleted": True}),
        _record("p6-post", MEMBER, "GET", f"/api/document-exports/{handle}", status=404, response={"error": "not_found"}),
    ]
    exemplar_records = discovery + phase[:1]
    if navigation:
        exemplar_records.append(_record("page-nav", MEMBER, "GET", "/capture/document-export/exemplar/direct-before", response={"page": True}))
    exemplar_records += phase[1:]
    exemplar_ledger = ValueLineageLedger(exemplar_records)
    ex_candidate = ValueLineageLedger(discovery + phase[:1]).artifact_candidates[0]
    phase_refs = tuple(stable_hash("source_ref", item["id"]) for item in phase)
    observations = {item.source_ref: item.record_index for item in exemplar_ledger.observations}
    attestations = tuple(
        NativePhaseAttestation(
            source_ref=ref, record_index=observations[ref],
            actor_persona_id=phase[index]["persona_id"],
            native_session_id=SESSION_OWNER if phase[index]["persona_id"] == OWNER else SESSION_MEMBER,
        )
        for index, ref in enumerate(phase_refs)
    )
    fresh_member = MEMBER if same_member else "member-fresh"
    fresh_discovery, new_resource, new_handle, new_member_id, new_marker = _discovery(
        "fresh" + twin, "owner-fresh", fresh_member,
    )
    if same_member:
        # A retained VAL account has one stable member ID across owned objects.
        fresh_discovery[1]["response_body"] = json.dumps({
            "export_handle": new_handle,
            "documentId": new_resource,
            "memberId": member_id,
        })
        new_member_id = member_id
    fresh_ledger = ValueLineageLedger(fresh_discovery)
    fresh_candidate = fresh_ledger.artifact_candidates[0]
    fresh_capture = LoadedNativeOrderedCapture(
        capture_ref=stable_hash("native_ordered_capture", fresh_ledger.capture_digest),
        target_origin=ORIGIN,
        source_persona_id="owner-fresh",
        peer_persona_id=fresh_member,
        envelope_id="a" * 32,
        envelope_signature="b" * 64,
        source_session_id="native-owner-fresh",
        peer_session_id=SESSION_MEMBER if same_member else "native-member-fresh",
        candidate_ids=(fresh_candidate.candidate_id,),
        ordered_records=tuple(fresh_discovery),
    )
    selection = ExemplarProfileSelection(
        exemplar_candidate_id=ex_candidate.candidate_id,
        exemplar_creation_source_ref=stable_hash("source_ref", discovery[0]["id"]),
        fresh_creation_source_ref=stable_hash("source_ref", fresh_discovery[0]["id"]),
        phase_source_refs=phase_refs,
        creation_marker_locator=ValueLocator(LocatorKind.REQUEST_JSON, "/body"),
        creation_resource_locator=ValueLocator(LocatorKind.RESPONSE_JSON, "/documentId"),
        producer_resource_locator=ValueLocator(LocatorKind.REQUEST_PATH, "/segments/2"),
        baseline_resource_locator=ValueLocator(LocatorKind.RESPONSE_JSON, "/documentId"),
        producer_member_locator=ValueLocator(LocatorKind.RESPONSE_JSON, "/memberId"),
        producer_recipient_locator=ValueLocator(LocatorKind.REQUEST_JSON, "/memberEmail"),
        producer_handle_locator=ValueLocator(LocatorKind.RESPONSE_JSON, "/export_handle"),
        baseline_handle_locator=ValueLocator(LocatorKind.REQUEST_PATH, "/segments/2"),
        revoke_resource_locator=ValueLocator(LocatorKind.REQUEST_PATH, "/segments/2"),
        revoke_member_locator=ValueLocator(LocatorKind.REQUEST_PATH, "/segments/4"),
        direct_resource_locator=ValueLocator(LocatorKind.REQUEST_PATH, "/segments/2"),
        cleanup_resource_locator=ValueLocator(LocatorKind.REQUEST_PATH, "/segments/2"),
        effect_pointer="/body",
        revoke_pointer="/revoked",
        cleanup_pointer="/deleted",
        denial_pointer="/error",
    )
    kwargs = {
        "exemplar_records": exemplar_records,
        "exemplar_capture_digest": exemplar_ledger.capture_digest,
        "exemplar_owner_persona_id": OWNER,
        "exemplar_member_persona_id": MEMBER,
        "exemplar_owner_session_id": SESSION_OWNER,
        "exemplar_member_session_id": SESSION_MEMBER,
        "exemplar_native_phase_attestations": attestations,
        "fresh_capture": fresh_capture,
        "fresh_candidate_id": fresh_candidate.candidate_id,
        "fresh_owner_persona_id": "owner-fresh",
        "fresh_member_persona_id": fresh_member,
        "selection": selection,
    }
    return kwargs, (resource, handle, member_id, marker), (
        new_resource, new_handle, new_member_id, new_marker,
    )


def _vulnerable_fixture():
    kwargs, old, fresh = _fixture(twin="vulnerable")
    kwargs["exemplar_records"] = copy.deepcopy(kwargs["exemplar_records"])
    records = kwargs["exemplar_records"]
    stale = next(item for item in records if item["id"] == "p3-stale")
    stale["response_status"] = 200
    stale["response_body"] = json.dumps({"documentId": old[0], "body": old[3]})
    records.append(_record(
        "p7-owner-absent", OWNER, "GET", f"/api/documents/{old[0]}",
        status=404, response={"error": "not_found"},
    ))
    ledger = ValueLineageLedger(records)
    source_ref = stable_hash("source_ref", records[-1]["id"])
    kwargs["selection"] = replace(
        kwargs["selection"],
        phase_source_refs=(*kwargs["selection"].phase_source_refs, source_ref),
    )
    kwargs["exemplar_native_phase_attestations"] += (NativePhaseAttestation(
        source_ref=source_ref, record_index=len(records) - 1,
        actor_persona_id=OWNER, native_session_id=SESSION_OWNER,
    ),)
    kwargs["exemplar_capture_digest"] = ledger.capture_digest
    kwargs["exemplar_kind"] = "vulnerable_exemplar"
    return kwargs, old, fresh


@pytest.mark.parametrize("twin", ["secure", "vulnerable"])
def test_secure_exemplar_compiles_exact_private_profile_for_fresh_twin(twin):
    kwargs, old, fresh = _fixture(twin=twin)
    proposal = compile_derived_artifact_exemplar_profile(**kwargs)
    profile = proposal.private_profile()
    validated = DerivedArtifactProfileInput.model_validate(profile)
    assert profile["revoke"] == {
        "method": "PATCH", "url": f"{ORIGIN}/api/documents/{fresh[0]}/members/{fresh[2]}",
        "body": {"active": False}, "headers": {},
    }
    assert profile["direct_control"]["url"] == f"{ORIGIN}/api/documents/{fresh[0]}"
    assert profile["cleanup"]["body"] == {"deleted": True}
    assert profile["independent_assertions"] == {
        "stale_denial": {"status": 403, "pointer": "/error", "expected_value": "revoked"},
        "direct_denial": {"status": 403, "pointer": "/error", "expected_value": "forbidden"},
        "post_cleanup_denial": {"status": 404, "pointer": "/error", "expected_value": "not_found"},
    }
    assert profile["reproduction_template"]["revoke"]["route_template"] == (
        "/api/documents/{OWNED_RESOURCE_ID}/members/{MEMBER_ID}"
    )
    assert validated.reference().startswith("derived_experiment_profile:")
    summary = proposal.summary()
    assert summary["executable"] is False
    assert summary["limitation"] == "secure_revocation_exemplar_only"
    public_text = json.dumps(summary) + repr(proposal)
    for value in (*old, *fresh):
        assert value not in public_text
    for value in (old[0], old[1], old[3]):
        assert value not in json.dumps(profile)
    assert proposal.private_profile() is not profile


def test_vulnerable_exemplar_compiles_without_fabricated_stale_denial():
    kwargs, old, fresh = _vulnerable_fixture()
    proposal = compile_derived_artifact_exemplar_profile(**kwargs)
    profile = proposal.private_profile()
    assert profile["schema_version"] == 2
    assert profile["exemplar_kind"] == "vulnerable_exemplar"
    assert "stale_denial" not in profile["independent_assertions"]
    assert profile["independent_assertions"] == {
        "direct_denial": {"status": 403, "pointer": "/error", "expected_value": "forbidden"},
        "post_cleanup_denial": {"status": 404, "pointer": "/error", "expected_value": "not_found"},
    }
    assert profile["marker"] == fresh[3]
    assert proposal.summary()["schema_version"] == 2
    assert proposal.summary()["executable"] is False
    public_text = json.dumps(proposal.summary()) + repr(proposal)
    for value in old:
        assert value not in public_text
    for value in (old[0], old[1], old[3]):
        assert value not in json.dumps(profile)


def test_exemplar_kind_must_be_explicit_and_supported():
    kwargs, _, _ = _fixture()
    kwargs["exemplar_kind"] = ["vulnerable_exemplar"]
    with pytest.raises(ExemplarProfileDenied, match="exemplar_kind_invalid"):
        compile_derived_artifact_exemplar_profile(**kwargs)


@pytest.mark.parametrize("mutation", [
    "wrong_stale_marker", "wrong_stale_resource", "stale_denied",
    "direct_allowed", "post_cleanup_allowed", "owner_absence_allowed",
    "owner_absence_contains_marker", "owner_absence_wrong_resource",
    "owner_absence_wrong_actor", "owner_absence_missing",
])
def test_vulnerable_exemplar_refuses_unproved_control(mutation):
    kwargs, old, _ = _vulnerable_fixture()
    records = kwargs["exemplar_records"]
    selected = {item["id"]: item for item in records}
    if mutation == "wrong_stale_marker":
        selected["p3-stale"]["response_body"] = json.dumps({
            "documentId": old[0], "body": "owned-canary-" + "0" * 32,
        })
    elif mutation == "wrong_stale_resource":
        selected["p3-stale"]["response_body"] = json.dumps({
            "documentId": "doc-other-abcde123456789012345", "body": old[3],
        })
    elif mutation == "stale_denied":
        selected["p3-stale"]["response_status"] = 403
        selected["p3-stale"]["response_body"] = '{"error":"revoked"}'
    elif mutation == "direct_allowed":
        selected["p4-denied"]["response_status"] = 200
        selected["p4-denied"]["response_body"] = json.dumps({"body": old[3]})
    elif mutation == "post_cleanup_allowed":
        selected["p6-post"]["response_status"] = 200
        selected["p6-post"]["response_body"] = json.dumps({"body": old[3]})
    elif mutation == "owner_absence_allowed":
        selected["p7-owner-absent"]["response_status"] = 200
    elif mutation == "owner_absence_contains_marker":
        selected["p7-owner-absent"]["response_body"] = json.dumps({
            "body": old[3],
        })
    elif mutation == "owner_absence_wrong_resource":
        selected["p7-owner-absent"]["url"] = f"{ORIGIN}/api/documents/doc-other-abcde123456789012345"
    elif mutation == "owner_absence_wrong_actor":
        selected["p7-owner-absent"]["persona_id"] = MEMBER
    else:
        records.pop()
    kwargs["exemplar_capture_digest"] = ValueLineageLedger(records).capture_digest
    with pytest.raises(ExemplarProfileDenied):
        compile_derived_artifact_exemplar_profile(**kwargs)


def test_changed_member_id_requires_same_native_member_account():
    kwargs, _, _ = _fixture(same_member=True)
    capture = kwargs["fresh_capture"]
    kwargs["fresh_capture"] = replace(capture, peer_session_id="other-native-member")
    with pytest.raises(ExemplarProfileDenied, match="fresh_member_binding_changed"):
        compile_derived_artifact_exemplar_profile(**kwargs)


def test_distinct_member_id_compiles_without_exemplar_principal_value():
    kwargs, old, fresh = _fixture(same_member=False)
    profile = compile_derived_artifact_exemplar_profile(**kwargs).private_profile()
    assert profile["member_handle"] == fresh[2]
    assert old[2] not in json.dumps(profile)


def test_fresh_baseline_route_must_match_exemplar_after_substitution():
    kwargs, _, _ = _fixture()
    capture = kwargs["fresh_capture"]
    records = copy.deepcopy(capture.ordered_records)
    records[2]["url"] = records[2]["url"].replace(
        "/api/document-exports/", "/api/other-exports/"
    )
    ledger = ValueLineageLedger(records)
    kwargs["fresh_capture"] = replace(
        capture,
        capture_ref=stable_hash("native_ordered_capture", ledger.capture_digest),
        candidate_ids=tuple(item.candidate_id for item in ledger.artifact_candidates),
        ordered_records=tuple(records),
    )
    kwargs["fresh_candidate_id"] = ledger.artifact_candidates[0].candidate_id
    with pytest.raises(ExemplarProfileDenied, match="fresh_route_shape_changed"):
        compile_derived_artifact_exemplar_profile(**kwargs)


@pytest.mark.parametrize("mutation,reason", [
    ("stale_vulnerable", "exemplar_denial_unobserved"),
    ("ambiguous_member", "exemplar_candidate_unavailable"),
    ("wrong_actor", "exemplar_native_phase_binding_invalid"),
    ("wrong_order", "exemplar_phase_order_invalid"),
    ("missing_cleanup", "exemplar_phase_unavailable"),
    ("truncated", "exemplar_exchange_incomplete"),
    ("off_origin", "exemplar_off_origin_or_unsafe_url"),
    ("changed_digest", "exemplar_capture_changed"),
    ("unknown_dynamic", "exemplar_unknown_dynamic_value"),
    ("conflicting_operation", "exemplar_conflicting_operation"),
])
def test_refuses_unproved_or_ambiguous_exemplar(mutation, reason):
    kwargs, old, _ = _fixture()
    kwargs["exemplar_records"] = copy.deepcopy(kwargs["exemplar_records"])
    records = kwargs["exemplar_records"]
    phase_refs = kwargs["selection"].phase_source_refs
    phase_indices = {item["id"]: index for index, item in enumerate(records)}
    if mutation == "stale_vulnerable":
        records[phase_indices["p3-stale"]]["response_status"] = 200
        records[phase_indices["p3-stale"]]["response_body"] = json.dumps({"body": old[3]})
    elif mutation == "ambiguous_member":
        producer = records[1]
        response = json.loads(producer["response_body"])
        response["memberId"] = "usr-other-abcde123456789"
        producer["response_body"] = json.dumps(response)
    elif mutation == "wrong_actor":
        records[phase_indices["p2-revoke"]]["persona_id"] = MEMBER
    elif mutation == "wrong_order":
        kwargs["selection"] = replace(
            kwargs["selection"],
            phase_source_refs=(phase_refs[1], phase_refs[0], *phase_refs[2:]),
        )
    elif mutation == "missing_cleanup":
        records[phase_indices["p5-retire"]]["id"] = "missing-selected-cleanup"
    elif mutation == "truncated":
        records[phase_indices["p2-revoke"]]["response_truncated"] = True
    elif mutation == "off_origin":
        records[phase_indices["p5-retire"]]["url"] = (
            "https://outside.example.test/api/documents/" + old[0] + "/retire"
        )
    elif mutation == "changed_digest":
        records[phase_indices["p4-denied"]]["response_body"] = '{"error":"different"}'
    elif mutation == "unknown_dynamic":
        records[phase_indices["p2-revoke"]]["request_body"] = json.dumps({
            "active": False, "unexpected": "opaqueabcde123456789012345",
        })
    elif mutation == "conflicting_operation":
        records[3]["url"] = f"{ORIGIN}/api/documents/{old[0]}"
    if mutation != "changed_digest":
        kwargs["exemplar_capture_digest"] = ValueLineageLedger(records).capture_digest
    with pytest.raises(ExemplarProfileDenied, match=reason):
        compile_derived_artifact_exemplar_profile(**kwargs)
