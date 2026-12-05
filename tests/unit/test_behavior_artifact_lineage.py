"""Exact derived-artifact edges across ordinary captured HTTP exchanges."""

from __future__ import annotations

from dataclasses import replace
import json

import pytest

from core.behavior.lineage import RehydrationDenied, ValueLineageLedger
from core.behavior.normalize import stable_hash


ORIGIN = "https://owned.example.test"
INVITE = "invite_76c17b8f270e4a9bb92c"
EXPORT = "export_1a20c7513f6e4b19b001"


def _record(
    record_id: str,
    persona: str,
    method: str,
    path: str,
    *,
    request_body: object = None,
    response_body: object = None,
    status: int = 200,
) -> dict[str, object]:
    return {
        "id": record_id,
        "persona_id": persona,
        "method": method,
        "url": ORIGIN + path,
        "request_body": json.dumps(request_body) if request_body is not None else None,
        "response_status": status,
        "response_body": json.dumps(response_body) if response_body is not None else None,
    }


def test_exact_artifact_value_crosses_world_and_field_name_without_authority():
    ledger = ValueLineageLedger(
        [
            _record(
                "owner-issue", "owner", "POST", "/api/invites",
                request_body={"recipient": "member"},
                response_body={"invite_token": INVITE},
            ),
            _record(
                "member-redeem", "member", "POST", f"/api/invites/{INVITE}/accept",
                response_body={"joined": True},
            ),
            _record(
                "member-export", "member", "POST", "/api/export-links",
                response_body={"export_handle": EXPORT},
            ),
            _record(
                "member-download", "member", "GET", f"/api/exports/{EXPORT}",
                response_body={"marker": "owned-canary-12345678"},
            ),
        ]
    )

    edges = ledger.artifact_candidates
    assert len(edges) == 2
    invite = next(edge for edge in edges if edge.producer_capability.name == "invite_token")
    export = next(edge for edge in edges if edge.producer_capability.name == "export_handle")
    assert invite.producer_world_ref == stable_hash("world", "owner")
    assert invite.consumer_world_ref == stable_hash("world", "member")
    assert invite.consumer_capability.name == "invite_id"
    assert export.producer_world_ref == export.consumer_world_ref
    assert export.consumer_capability.name == "export_id"
    step = ledger.rehydrate_artifact_consumer(export)
    assert step.url.endswith(f"/api/exports/{EXPORT}")
    assert EXPORT not in repr(step)
    assert EXPORT not in json.dumps(step.redacted_summary())
    assert all(not edge.executable and not edge.finding_authority for edge in edges)
    public = json.dumps(ledger.snapshot())
    assert len(ledger.snapshot()["artifact_candidates"]) == 2
    assert INVITE not in public and EXPORT not in public


def test_same_capability_name_without_same_value_creates_no_edge():
    ledger = ValueLineageLedger(
        [
            _record("issue", "owner", "POST", "/api/invites", response_body={"invite_token": INVITE}),
            _record(
                "redeem", "member", "POST",
                "/api/invites/invite_11111111111111111111/accept",
                response_body={"joined": False},
                status=403,
            ),
        ]
    )
    assert ledger.artifact_candidates == ()


@pytest.mark.parametrize("response_body", (
    f'{{"export_handle":"{EXPORT}","export_handle":"{EXPORT}"}}',
    f'{{"issued":{{"export_handle":"{EXPORT}","export_handle":"{EXPORT}"}}}}',
))
def test_duplicate_producer_json_key_cannot_create_an_artifact_lead(response_body):
    issue = _record("issue", "owner", "POST", "/api/exports")
    issue["response_body"] = response_body
    read = _record("read", "member", "GET", f"/api/exports/{EXPORT}")

    assert ValueLineageLedger([issue, read]).artifact_candidates == ()


def test_duplicate_consumer_json_key_cannot_create_an_artifact_lead():
    issue = _record(
        "issue", "owner", "POST", "/api/invites",
        response_body={"invite_token": INVITE},
    )
    redeem = _record("redeem", "member", "POST", "/api/invites/redeem")
    redeem["request_body"] = (
        f'{{"invite_token":"{INVITE}","invite_token":"{INVITE}"}}'
    )

    assert ValueLineageLedger([issue, redeem]).artifact_candidates == ()


@pytest.mark.parametrize(
    ("record_index", "truncation_flag"),
    (
        (0, "response_truncated"),
        (0, "response_body_truncated"),
        (0, "request_truncated"),
        (1, "request_truncated"),
        (1, "request_body_truncated"),
    ),
)
def test_truncated_artifact_evidence_creates_no_edge(
    record_index: int, truncation_flag: str
):
    records = [
        _record("issue", "owner", "POST", "/api/invites", response_body={"invite_token": INVITE}),
        _record("redeem", "member", "POST", f"/api/invites/{INVITE}/accept"),
    ]
    records[record_index][truncation_flag] = True

    ledger = ValueLineageLedger(records)

    assert ledger.artifact_candidates == ()


def test_ambiguous_producer_is_not_treated_as_exact_artifact_lineage():
    ledger = ValueLineageLedger(
        [
            _record("issue-1", "owner", "POST", "/api/invites", response_body={"invite_token": INVITE}),
            _record("issue-2", "owner", "GET", "/api/invites", response_body={"invite_token": INVITE}),
            _record(
                "redeem", "member", "POST", f"/api/invites/{INVITE}/accept",
                response_body={"joined": True},
            ),
        ]
    )
    assert ledger.artifact_candidates == ()


def test_backward_artifact_chain_refuses_an_ambiguous_required_input():
    workspace = "workspace_1234567890abcdef"
    ledger = ValueLineageLedger(
        [
            _record("workspace-1", "member", "POST", "/api/workspaces", response_body={"workspace_id": workspace}),
            _record("workspace-2", "member", "GET", "/api/workspaces", response_body={"workspace_id": workspace}),
            _record("export", "member", "POST", f"/api/workspaces/{workspace}/export-links", response_body={"export_handle": EXPORT}),
            _record("download", "member", "GET", f"/api/exports/{EXPORT}"),
        ]
    )
    export = next(
        item for item in ledger.artifact_candidates
        if item.producer_capability.name == "export_handle"
    )

    with pytest.raises(RehydrationDenied, match="ambiguous"):
        ledger.artifact_required_sources(export)


def test_lineage_candidate_rejects_tampered_hash():
    ledger = ValueLineageLedger(
        [
            _record("issue", "owner", "POST", "/api/invites", response_body={"invite_token": INVITE}),
            _record("redeem", "member", "POST", f"/api/invites/{INVITE}/accept"),
        ]
    )
    assert len(ledger.artifact_candidates) == 1
    with pytest.raises(ValueError, match="artifact lineage candidate"):
        replace(
            ledger.artifact_candidates[0],
            artifact_ref=stable_hash("derived_artifact", "different"),
        )


def test_artifact_consumer_request_requires_the_exact_capture():
    first = ValueLineageLedger(
        [
            _record("issue", "owner", "POST", "/api/invites", response_body={"invite_token": INVITE}),
            _record("redeem", "member", "POST", f"/api/invites/{INVITE}/accept"),
        ]
    )
    second = ValueLineageLedger(
        [
            _record("issue", "owner", "POST", "/api/invites", response_body={"invite_token": EXPORT}),
            _record("redeem", "member", "POST", f"/api/invites/{EXPORT}/accept"),
        ]
    )
    with pytest.raises(RehydrationDenied, match="not bound"):
        first.rehydrate_artifact_consumer(second.artifact_candidates[0])


def test_public_artifact_candidate_redacts_dynamic_field_names_and_locators():
    dynamic_field = "export_handle_private_credential_1234567890"
    ledger = ValueLineageLedger(
        [
            _record("issue", "member", "POST", "/api/exports", response_body={dynamic_field: EXPORT}),
            _record("read", "member", "GET", f"/api/exports/{EXPORT}"),
        ]
    )
    assert len(ledger.artifact_candidates) == 1
    public = json.dumps(ledger.snapshot()) + repr(ledger.artifact_candidates[0])
    assert dynamic_field not in public
    assert EXPORT not in public
