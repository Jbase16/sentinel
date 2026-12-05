"""Native-only sequential cross-world and same-world artifact leads."""

from __future__ import annotations

import json

import pytest

from core.behavior.compiler import OperationCatalogLimits
from core.behavior.native_artifact_lineage import native_ordered_artifact_leads
from core.behavior.normalize import stable_hash

ORIGIN = "https://owned.example.test"
TOKEN = "invite_76c17b8f270e4a9bb92c"
WORKSPACE = "workspace_5d2f0b95ac4e6c37"
EXPORT = "export_1a20c7513f6e4b19b001"
MARKER = "owned-canary-0123456789abcdef01234567"


def _source_record() -> dict[str, object]:
    return {
        "persona_id": "owner",
        "method": "POST",
        "url": f"{ORIGIN}/api/invites",
        "request_body": '{}',
        "response_status": 200,
        "response_body": json.dumps({"invite_token": TOKEN}),
    }


def _peer_record() -> dict[str, object]:
    return {
        "persona_id": "member",
        "method": "POST",
        "url": f"{ORIGIN}/api/invites/{TOKEN}/accept",
        "request_body": "",
        "response_status": 200,
        "response_body": '{"joined":true}',
    }


def _leads(source, peer, **overrides):
    arguments = {
        "source_persona_id": "owner",
        "peer_persona_id": "member",
        "source_capture_persona_id": "owner",
        "peer_capture_persona_id": "member",
        "source_limit_reached": False,
        "peer_limit_reached": False,
        "scope_filter": lambda url: url.startswith(f"{ORIGIN}/api/"),
    }
    arguments.update(overrides)
    return native_ordered_artifact_leads(source, peer, **arguments)


def test_native_ordered_pair_exposes_redacted_cross_world_lead() -> None:
    result = _leads([_source_record()], [_peer_record()])

    assert result["status"] == "analyzed"
    assert result["candidate_count"] == 1
    assert result["executable"] is False
    assert result["finding_authority"] is False
    assert result["promotion_authority"] is False
    candidate = result["candidates"][0]
    assert candidate["producer_world_ref"] == stable_hash("world", "owner")
    assert candidate["consumer_world_ref"] == stable_hash("world", "member")
    assert candidate["finding_authority"] is False
    assert candidate["dependency_chain_status"] == "bound"
    assert candidate["required_source_refs"] == [
        stable_hash("source_ref", "0"),
        stable_hash("source_ref", "1"),
    ]
    assert TOKEN not in json.dumps(result)
    assert ORIGIN not in json.dumps(result)


def _five_record_pair(*, export_consumer: str = EXPORT):
    source = [
        {
            "persona_id": "owner",
            "method": "POST",
            "url": f"{ORIGIN}/api/workspaces",
            "request_body": json.dumps({"marker": MARKER}),
            "response_status": 200,
            "response_body": json.dumps({"workspace_id": WORKSPACE}),
        },
        {
            **_source_record(),
            "url": f"{ORIGIN}/api/workspaces/{WORKSPACE}/invites",
        },
    ]
    peer = [
        {
            **_peer_record(),
            "response_body": json.dumps({"workspace_id": WORKSPACE, "joined": True}),
        },
        {
            "persona_id": "member",
            "method": "POST",
            "url": f"{ORIGIN}/api/workspaces/{WORKSPACE}/export-links",
            "response_status": 200,
            "response_body": json.dumps({"export_handle": EXPORT}),
        },
        {
            "persona_id": "member",
            "method": "GET",
            "url": f"{ORIGIN}/api/exports/{export_consumer}",
            "response_status": 200,
            "response_body": json.dumps({"marker": MARKER, "workspace_id": WORKSPACE}),
        },
    ]
    return source, peer


def test_native_pair_exposes_same_world_handle_with_full_recorded_prerequisites() -> None:
    source, peer = _five_record_pair()

    result = _leads(source, peer)

    assert result["status"] == "analyzed"
    assert result["candidate_count"] == 2
    candidates = result["candidates"]
    cross_world = next(
        item for item in candidates
        if item["producer_world_ref"] != item["consumer_world_ref"]
    )
    same_world = next(
        item for item in candidates
        if item["producer_world_ref"] == item["consumer_world_ref"]
    )
    assert cross_world["dependency_chain_status"] == "bound"
    assert same_world["producer_world_ref"] == stable_hash("world", "member")
    assert same_world["consumer_world_ref"] == stable_hash("world", "member")
    assert same_world["dependency_chain_status"] == "bound"
    assert same_world["required_source_refs"] == [
        stable_hash("source_ref", str(index)) for index in range(5)
    ]
    assert not any(item["executable"] or item["finding_authority"] for item in candidates)
    public = json.dumps(result)
    assert all(raw not in public for raw in (ORIGIN, TOKEN, WORKSPACE, EXPORT, MARKER))


def test_native_pair_binds_one_use_export_to_its_first_member_read() -> None:
    document = "doc_1234567890abcdef"
    other_document = "doc_abcdef1234567890"
    handle = "otx_0123456789abcdef0123456789abcdef"
    owner = [
        {
            "persona_id": "owner",
            "method": "POST",
            "url": f"{ORIGIN}/api/documents",
            "request_body": json.dumps({"title": "One-use export", "body": MARKER}),
            "response_status": 201,
            "response_body": json.dumps({"documentId": document}),
        },
        {
            "persona_id": "owner",
            "method": "POST",
            "url": f"{ORIGIN}/api/documents",
            "request_body": json.dumps({"title": "Wrong artifact", "body": "control"}),
            "response_status": 201,
            "response_body": json.dumps({"documentId": other_document}),
        },
        {
            "persona_id": "owner",
            "method": "POST",
            "url": f"{ORIGIN}/api/documents/{document}/one-time-exports",
            "request_body": json.dumps({"member_email": "member@example.test"}),
            "response_status": 201,
            "response_body": json.dumps({
                "export_handle": handle,
                "documentId": document,
                "memberId": "member-id",
                "maxUses": 1,
            }),
        },
    ]
    member = [{
        "persona_id": "member",
        "method": "GET",
        "url": f"{ORIGIN}/api/documents/{document}/one-time-exports/{handle}",
        "response_status": 200,
        "response_body": json.dumps({"documentId": document, "body": MARKER}),
    }]

    result = _leads(owner, member)

    assert result["status"] == "analyzed"
    assert result["candidate_count"] == 1
    candidate = result["candidates"][0]
    assert candidate["producer_world_ref"] == stable_hash("world", "owner")
    assert candidate["consumer_world_ref"] == stable_hash("world", "member")
    assert candidate["dependency_chain_status"] == "bound"
    assert candidate["required_source_refs"] == [
        stable_hash("source_ref", str(index)) for index in (0, 2, 3)
    ]
    assert candidate["executable"] is False
    assert candidate["finding_authority"] is False
    public = json.dumps(result)
    assert all(raw not in public for raw in (handle, document, other_document, MARKER))


def test_native_pair_does_not_infer_same_world_handle_from_different_value() -> None:
    source, peer = _five_record_pair(
        export_consumer="export_11111111111111111111"
    )

    result = _leads(source, peer)

    assert result["candidate_count"] == 1
    assert result["candidates"][0]["producer_world_ref"] == stable_hash("world", "owner")
    assert result["candidates"][0]["consumer_world_ref"] == stable_hash("world", "member")


@pytest.mark.parametrize(
    ("change", "reason"),
    (
        ({"source_limit_reached": True}, "capture_limit_reached"),
        ({"peer_capture_persona_id": "owner"}, "capture_persona_mismatch"),
    ),
)
def test_native_pair_refuses_incomplete_or_misattributed_capture(
    change: dict[str, object], reason: str
) -> None:
    result = _leads([_source_record()], [_peer_record()], **change)

    assert result["status"] == "skipped"
    assert result["reason_code"] == reason
    assert result["candidates"] == []


@pytest.mark.parametrize(
    ("record_index", "flag"),
    (
        (0, "response_truncated"),
        (0, "response_body_truncated"),
        (1, "request_truncated"),
        (1, "request_body_truncated"),
    ),
)
def test_native_pair_skips_truncated_artifact_records(
    record_index: int, flag: str
) -> None:
    records = [_source_record(), _peer_record()]
    records[record_index][flag] = True

    result = _leads([records[0]], [records[1]])

    assert result["status"] == "skipped"
    assert result["reason_code"] == "capture_truncated"
    assert result["candidate_count"] == 0


def test_native_pair_does_not_use_out_of_scope_producer() -> None:
    source = _source_record()
    source["url"] = "https://outside.example.test/api/invites"

    result = _leads([source], [_peer_record()])

    assert result["status"] == "skipped"
    assert result["reason_code"] == "complete_in_scope_pair_unavailable"


def test_native_pair_rejects_wrong_record_persona_and_scope_failure() -> None:
    wrong_persona = _source_record()
    wrong_persona["persona_id"] = "member"
    assert _leads([wrong_persona], [_peer_record()])["reason_code"] == (
        "capture_persona_mismatch"
    )

    def broken_scope(_url: str) -> bool:
        raise RuntimeError("scope backend unavailable")

    assert _leads(
        [_source_record()], [_peer_record()], scope_filter=broken_scope
    )["reason_code"] == "capture_scope_unavailable"


def test_native_pair_enforces_combined_catalog_limit_before_lineage() -> None:
    source = [_source_record() for _ in range(OperationCatalogLimits().max_records)]

    result = _leads(source, [_peer_record()])

    assert result["status"] == "skipped"
    assert result["reason_code"] == "capture_catalog_limit_exceeded"


def test_ambiguous_upstream_input_omits_dependency_chain() -> None:
    workspace_id = "workspace_5d2f0b95ac4e6c37"
    source = [
        {
            "persona_id": "owner",
            "method": "POST",
            "url": f"{ORIGIN}/api/workspaces",
            "response_status": 200,
            "response_body": json.dumps({"workspace_id": workspace_id}),
        },
        {
            "persona_id": "owner",
            "method": "GET",
            "url": f"{ORIGIN}/api/workspaces",
            "response_status": 200,
            "response_body": json.dumps({"workspace_id": workspace_id}),
        },
        {
            **_source_record(),
            "url": f"{ORIGIN}/api/workspaces/{workspace_id}/invites",
        },
    ]

    result = _leads(source, [_peer_record()])

    assert result["candidate_count"] == 1
    candidate = result["candidates"][0]
    assert candidate["dependency_chain_status"] == "ambiguous"
    assert "required_source_refs" not in candidate
