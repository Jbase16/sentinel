"""Transport-free compilation from a native secure one-use exemplar."""

from __future__ import annotations

import copy
import json
from dataclasses import replace

import pytest

from core.behavior.derived_artifact_exemplar_profile import NativePhaseAttestation
from core.behavior.derived_artifact_one_use_exemplar_profile import (
    OneUseExemplarDenied,
    OneUseExemplarSelection,
    compile_one_use_exemplar_profile,
)
from core.behavior.lineage import ValueLineageLedger
from core.behavior.native_capture_store import LoadedNativeOrderedCapture
from core.behavior.normalize import stable_hash
from core.server.routers.derived_artifact_one_use import OneUseArtifactProfileInput


ORIGIN = "https://owned.example.test"
OWNER = "native-owner"
MEMBER = "native-member"
OWNER_SESSION = "session-owner"
MEMBER_SESSION = "session-member"
MEMBER_EMAIL = "bob@owned.test"
MEMBER_ID = "member_1"
CONTROL_BODY = "Other owned document"


def _record(
    record_id: str, persona: str, method: str, path: str, *,
    body=None, status=200, response=None,
) -> dict:
    return {
        "id": record_id,
        "persona_id": persona,
        "method": method,
        "url": ORIGIN + path,
        "action": "network_capture",
        "type": "fetch",
        "request_body": None if body is None else json.dumps(body),
        "response_status": status,
        "response_body": json.dumps(response if response is not None else {}),
        "transport_state": "target_response",
        "request_truncated": False,
        "request_body_truncated": False,
        "response_truncated": False,
        "response_body_truncated": False,
    }


def _discovery(prefix: str) -> tuple[list[dict], tuple[str, str, str, str]]:
    digit = "a" if prefix == "exemplar" else "b"
    resource_a = "doc_" + digit * 16
    resource_b = "doc_" + ("c" if prefix == "exemplar" else "d") * 16
    handle = "one_use_export_" + digit * 32
    marker = "owned-one-use-canary-" + digit * 32
    export_path = f"/api/documents/{resource_a}/one-time-exports/{handle}"
    records = [
        _record(f"{prefix}-create-a", OWNER, "POST", "/api/documents",
                body={"title": "One-use research export", "body": marker},
                status=201, response={"documentId": resource_a}),
        _record(f"{prefix}-create-b", OWNER, "POST", "/api/documents",
                body={"title": f"One-use control for {resource_a}",
                      "body": CONTROL_BODY},
                status=201, response={"documentId": resource_b}),
        _record(f"{prefix}-issue", OWNER, "POST",
                f"/api/documents/{resource_a}/one-time-exports",
                body={"member_email": MEMBER_EMAIL}, status=201,
                response={"export_handle": handle, "documentId": resource_a,
                          "memberId": MEMBER_ID, "maxUses": 1}),
        _record(f"{prefix}-first-use", MEMBER, "GET", export_path,
                response={"documentId": resource_a, "body": marker}),
    ]
    return records, (resource_a, resource_b, handle, marker)


def _fixture() -> tuple[dict, tuple[str, str, str, str], tuple[str, str, str, str]]:
    discovery, old = _discovery("exemplar")
    resource_a, resource_b, handle, marker = old
    export_path = f"/api/documents/{resource_a}/one-time-exports/{handle}"
    phases = [
        _record("phase-wrong-actor", OWNER, "GET", export_path,
                status=403, response={"error": "forbidden"}),
        _record("phase-wrong-artifact", MEMBER, "GET",
                f"/api/documents/{resource_b}/one-time-exports/{handle}",
                status=404, response={"error": "not_found"}),
        _record("phase-replay", MEMBER, "GET", export_path,
                status=403, response={"error": "already_used"}),
        _record("phase-owner-a", OWNER, "GET", f"/api/documents/{resource_a}",
                response={"id": resource_a, "body": marker}),
        _record("phase-owner-b", OWNER, "GET", f"/api/documents/{resource_b}",
                response={"id": resource_b, "body": CONTROL_BODY}),
        _record("phase-retire-a", OWNER, "PATCH",
                f"/api/documents/{resource_a}/one-time-retire",
                body={"deleted": True}, response={"deleted": True}),
        _record("phase-retire-b", OWNER, "PATCH",
                f"/api/documents/{resource_b}/one-time-retire",
                body={"deleted": True}, response={"deleted": True}),
        _record("phase-owner-a-after", OWNER, "GET", f"/api/documents/{resource_a}",
                status=404, response={"error": "not_found"}),
        _record("phase-owner-b-after", OWNER, "GET", f"/api/documents/{resource_b}",
                status=404, response={"error": "not_found"}),
        _record("phase-postcleanup-export", MEMBER, "GET", export_path,
                status=404, response={"error": "not_found"}),
    ]
    records = discovery + phases
    exemplar_ledger = ValueLineageLedger(records)
    exemplar_candidate = next(
        item for item in ValueLineageLedger(discovery).artifact_candidates
        if item.producer_capability.name == "export_handle"
        and item.consumer_source_ref == exemplar_ledger.observations[3].source_ref
    )
    observations = {item.source_ref: item.record_index
                    for item in exemplar_ledger.observations}
    phase_refs = tuple(stable_hash("source_ref", item["id"]) for item in phases)
    attestations = tuple(
        NativePhaseAttestation(
            source_ref=ref,
            record_index=observations[ref],
            actor_persona_id=phase["persona_id"],
            native_session_id=(
                OWNER_SESSION if phase["persona_id"] == OWNER else MEMBER_SESSION
            ),
        )
        for ref, phase in zip(phase_refs, phases)
    )

    fresh_records, fresh_values = _discovery("fresh")
    fresh_ledger = ValueLineageLedger(fresh_records)
    fresh_candidate = next(
        item for item in fresh_ledger.artifact_candidates
        if item.producer_capability.name == "export_handle"
        and item.consumer_source_ref == fresh_ledger.observations[3].source_ref
    )
    fresh_capture = LoadedNativeOrderedCapture(
        capture_ref=stable_hash("native_ordered_capture", fresh_ledger.capture_digest),
        target_origin=ORIGIN,
        source_persona_id=OWNER,
        peer_persona_id=MEMBER,
        envelope_id="a" * 32,
        envelope_signature="b" * 64,
        source_session_id=OWNER_SESSION,
        peer_session_id=MEMBER_SESSION,
        candidate_ids=tuple(item.candidate_id for item in fresh_ledger.artifact_candidates),
        ordered_records=tuple(fresh_records),
    )
    selection = OneUseExemplarSelection(
        exemplar_candidate_id=exemplar_candidate.candidate_id,
        exemplar_creation_a_source_ref=exemplar_ledger.observations[0].source_ref,
        exemplar_creation_b_source_ref=exemplar_ledger.observations[1].source_ref,
        exemplar_first_use_source_ref=exemplar_ledger.observations[3].source_ref,
        fresh_creation_a_source_ref=fresh_ledger.observations[0].source_ref,
        fresh_creation_b_source_ref=fresh_ledger.observations[1].source_ref,
        phase_source_refs=phase_refs,
    )
    kwargs = {
        "exemplar_records": records,
        "exemplar_capture_digest": exemplar_ledger.capture_digest,
        "exemplar_owner_persona_id": OWNER,
        "exemplar_member_persona_id": MEMBER,
        "exemplar_owner_session_id": OWNER_SESSION,
        "exemplar_member_session_id": MEMBER_SESSION,
        "exemplar_member_email": MEMBER_EMAIL,
        "phase_attestations": attestations,
        "fresh_capture": fresh_capture,
        "fresh_candidate_id": fresh_candidate.candidate_id,
        "fresh_owner_persona_id": OWNER,
        "fresh_member_persona_id": MEMBER,
        "fresh_member_email": MEMBER_EMAIL,
        "selection": selection,
    }
    return kwargs, old, fresh_values


def _changed_records(kwargs: dict) -> list[dict]:
    records = copy.deepcopy(kwargs["exemplar_records"])
    kwargs["exemplar_records"] = records
    return records


def _refresh_digest(kwargs: dict) -> None:
    kwargs["exemplar_capture_digest"] = ValueLineageLedger(
        kwargs["exemplar_records"]
    ).capture_digest


def test_secure_exemplar_compiles_exact_private_fresh_profile():
    kwargs, old, fresh = _fixture()
    proposal = compile_one_use_exemplar_profile(**kwargs)
    profile = proposal.private_profile()
    validated = OneUseArtifactProfileInput.model_validate(profile)
    assert validated.reference().startswith("derived_one_use_profile:")
    assert profile["creation_a_source_ref"] == kwargs["selection"].fresh_creation_a_source_ref
    assert profile["creation_b_source_ref"] == kwargs["selection"].fresh_creation_b_source_ref
    assert profile["creation_b_resource_locator"] == {
        "kind": "response_json", "pointer": "/documentId",
    }
    assert profile["issue_max_uses_locator"] == {
        "kind": "response_json", "pointer": "/maxUses",
    }
    assert profile["first_use_effect_locator"] == {
        "kind": "response_json", "pointer": "/body",
    }
    assert profile["cleanup_b_resource_locator"] == {
        "kind": "request_path", "pointer": "/segments/2",
    }
    assert profile["marker"] == fresh[3]
    assert profile["member_handle"] == MEMBER_ID
    assert profile["wrong_artifact"] == {
        "method": "GET",
        "url": f"{ORIGIN}/api/documents/{fresh[1]}/one-time-exports/{fresh[2]}",
        "body": None,
        "headers": {},
    }
    assert profile["owner_control_a"]["url"] == f"{ORIGIN}/api/documents/{fresh[0]}"
    assert profile["owner_control_b"]["url"] == f"{ORIGIN}/api/documents/{fresh[1]}"
    assert profile["cleanup_a"]["body"] == {"deleted": True}
    assert profile["cleanup_b"]["body"] == {"deleted": True}
    assert profile["assertions"] == {
        "wrong_actor_denial": {
            "status": 403, "pointer": "/error", "expected_value": "forbidden",
        },
        "wrong_artifact_denial": {
            "status": 404, "pointer": "/error", "expected_value": "not_found",
        },
        "replay_denial": {
            "status": 403, "pointer": "/error", "expected_value": "already_used",
        },
        "cleanup_ack": {
            "status": 200, "pointer": "/deleted", "expected_value": True,
        },
        "post_cleanup_denial": {
            "status": 404, "pointer": "/error", "expected_value": "not_found",
        },
        "creation_status": 201,
        "issue_status": 201,
        "cleanup_method": "PATCH",
    }
    assert proposal.private_profile() is not profile
    assert proposal.summary()["executable"] is False
    assert proposal.summary()["finding_authority"] is False
    assert proposal.summary()["promotion_authority"] is False
    public = json.dumps(proposal.summary()) + repr(proposal)
    for value in (*old, *fresh, MEMBER_ID):
        assert value not in public
    for value in old:
        assert value not in json.dumps(profile)


@pytest.mark.parametrize("mutation", [
    "replay_200", "missing_b", "same_a_b", "duplicate_b", "phase_actor",
])
def test_refuses_vulnerable_or_ambiguous_exemplar(mutation):
    kwargs, old, _ = _fixture()
    if mutation == "replay_200":
        records = _changed_records(kwargs)
        records[6]["response_status"] = 200
        records[6]["response_body"] = json.dumps({"documentId": old[0], "body": old[3]})
        _refresh_digest(kwargs)
    elif mutation == "missing_b":
        kwargs["selection"] = replace(
            kwargs["selection"],
            exemplar_creation_b_source_ref="source_ref:" + "f" * 64,
        )
    elif mutation == "same_a_b":
        records = _changed_records(kwargs)
        records[1]["response_body"] = json.dumps({"documentId": old[0]})
        _refresh_digest(kwargs)
    elif mutation == "duplicate_b":
        records = _changed_records(kwargs)
        duplicate = copy.deepcopy(records[1])
        duplicate["id"] = "duplicate-owned-control"
        duplicate["response_body"] = json.dumps({"documentId": "doc_" + "e" * 16})
        records.insert(2, duplicate)
        ledger = ValueLineageLedger(records)
        observations = {item.source_ref: item.record_index for item in ledger.observations}
        discovery = ValueLineageLedger(records[:5])
        candidate = next(
            item for item in discovery.artifact_candidates
            if item.producer_capability.name == "export_handle"
            and item.consumer_source_ref == kwargs["selection"].exemplar_first_use_source_ref
        )
        kwargs["selection"] = replace(
            kwargs["selection"], exemplar_candidate_id=candidate.candidate_id,
        )
        kwargs["phase_attestations"] = tuple(
            replace(item, record_index=observations[item.source_ref])
            for item in kwargs["phase_attestations"]
        )
        kwargs["exemplar_capture_digest"] = ledger.capture_digest
    elif mutation == "phase_actor":
        records = _changed_records(kwargs)
        records[6]["persona_id"] = OWNER
        _refresh_digest(kwargs)
    with pytest.raises(OneUseExemplarDenied):
        compile_one_use_exemplar_profile(**kwargs)


def test_fresh_capture_requires_distinct_owned_pair_and_stable_session():
    kwargs, _, fresh = _fixture()
    capture = kwargs["fresh_capture"]
    records = copy.deepcopy(capture.ordered_records)
    records[1]["response_body"] = json.dumps({"documentId": fresh[0]})
    ledger = ValueLineageLedger(records)
    kwargs["fresh_capture"] = replace(
        capture,
        capture_ref=stable_hash("native_ordered_capture", ledger.capture_digest),
        candidate_ids=tuple(item.candidate_id for item in ledger.artifact_candidates),
        ordered_records=tuple(records),
    )
    with pytest.raises(OneUseExemplarDenied):
        compile_one_use_exemplar_profile(**kwargs)

    kwargs, _, _ = _fixture()
    kwargs["fresh_capture"] = replace(
        kwargs["fresh_capture"], peer_session_id="other-native-session",
    )
    with pytest.raises(OneUseExemplarDenied):
        compile_one_use_exemplar_profile(**kwargs)


@pytest.mark.parametrize("private_index", [2, 3])
def test_refuses_exemplar_private_value_embedded_in_denial(private_index):
    kwargs, old, _ = _fixture()
    records = _changed_records(kwargs)
    records[6]["response_body"] = json.dumps({
        "error": "already_used:" + old[private_index],
    })
    _refresh_digest(kwargs)
    with pytest.raises(OneUseExemplarDenied, match="one_use_exemplar_old_value_leaked"):
        compile_one_use_exemplar_profile(**kwargs)
