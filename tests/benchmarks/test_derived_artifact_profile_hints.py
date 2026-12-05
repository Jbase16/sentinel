"""A VAL-shaped capture yields redacted locator hints, never an executable profile."""

from __future__ import annotations

import json

from core.behavior.affordances import ClientArtifact
from core.behavior.derived_artifact_openapi import (
    compile_derived_artifact_openapi_draft,
)
from core.behavior.lineage import ValueLineageLedger


ORIGIN = "https://app.sentinel-lab.test:8443"
DOC = "doc-" + "a" * 24
HANDLE = "exp-" + "b" * 24
MARKER = "owned-canary-" + "c" * 24


def _operation(method: str, operation_id: str, *parameters: str) -> dict:
    return {
        method.lower(): {
            "operationId": operation_id,
            "parameters": [
                {
                    "in": "path", "name": name, "required": True,
                    "schema": {"type": "string"},
                }
                for name in parameters
            ],
            "responses": {"200": {"description": "observed route"}},
        },
    }


def _document() -> dict:
    return {
        "openapi": "3.0.3",
        "paths": {
            "/api/documents": _operation("POST", "createDocument"),
            "/api/documents/{doc_id}/export-links": _operation(
                "POST", "issueExport", "doc_id"
            ),
            "/api/document-exports/{handle}": _operation(
                "GET", "readExport", "handle"
            ),
            "/api/documents/{doc_id}/members/{member_id}": _operation(
                "PATCH", "revokeMember", "doc_id", "member_id"
            ),
            "/api/documents/{doc_id}": _operation(
                "GET", "readDocument", "doc_id"
            ),
            "/api/documents/{doc_id}/retire": _operation(
                "PATCH", "retireDocument", "doc_id"
            ),
        },
    }


def _capture(*, duplicate_resource: bool = False, truncated: bool = False):
    creation_response = {"documentId": DOC}
    if duplicate_resource:
        creation_response["mirror"] = DOC
    records = [
        {
            "persona_id": "owner", "method": "POST",
            "url": ORIGIN + "/api/documents",
            "request_body": json.dumps({"body": MARKER}),
            "response_status": 201,
            "response_body": json.dumps(creation_response),
        },
        {
            "persona_id": "owner", "method": "POST",
            "url": ORIGIN + f"/api/documents/{DOC}/export-links",
            "request_body": json.dumps({"member_email": "member@lab.test"}),
            "response_status": 201,
            "response_body": json.dumps({
                "export_handle": HANDLE, "documentId": DOC,
                "memberId": "member-id-123",
            }),
        },
        {
            "persona_id": "member", "method": "GET",
            "url": ORIGIN + f"/api/document-exports/{HANDLE}",
            "response_status": 200,
            "response_body": json.dumps({"documentId": DOC, "body": MARKER}),
            "response_body_truncated": truncated,
        },
    ]
    ledger = ValueLineageLedger(records)
    assert len(ledger.artifact_candidates) == 1
    return ledger, ledger.artifact_candidates[0], ledger.observations[0].source_ref


def _draft(*, duplicate_resource: bool = False, truncated: bool = False):
    ledger, candidate, creation_source_ref = _capture(
        duplicate_resource=duplicate_resource, truncated=truncated,
    )
    return compile_derived_artifact_openapi_draft(
        ClientArtifact(ORIGIN + "/openapi.json", json.dumps(_document()), kind="openapi"),
        ledger, candidate,
        target_origin=ORIGIN,
        owner_persona_id="owner",
        member_persona_id="member",
        creation_source_ref=creation_source_ref,
        selected_operation_ids={
            "revoke": "revokeMember",
            "direct_control": "readDocument",
            "cleanup": "retireDocument",
        },
    )


def test_val_shaped_capture_proposes_only_exact_redacted_profile_locators():
    draft = _draft()
    hints = draft.to_dict()["profile_hints"]
    locators = hints["locators"]
    assert locators == {
        "creation_marker_locator": {"kind": "request_json", "pointer": "/body"},
        "creation_resource_locator": {"kind": "response_json", "pointer": "/documentId"},
        "producer_resource_locator": {"kind": "request_path", "pointer": "/segments/2"},
        "baseline_resource_locator": {"kind": "response_json", "pointer": "/documentId"},
        "effect_pointer": "/body",
    }
    assert hints["phase_request_templates"]["revoke"] == {
        "route_ref": dict(draft.route_bindings)["revoke"],
        "method": "PATCH",
        "path_template": "/api/documents/{doc_id}/members/{member_id}",
        "actor_role": "owner",
    }
    assert hints["phase_request_templates"]["direct_control"]["actor_role"] == "member"
    assert "cleanup_reversibility" in hints["review_required"]
    assert hints["executable"] is False
    assert draft.executable is False
    public = json.dumps(draft.to_dict())
    assert all(secret not in public for secret in (MARKER, DOC, HANDLE, "member@lab.test"))


def test_ambiguous_or_truncated_capture_keeps_unverified_locators_empty():
    duplicate = _draft(duplicate_resource=True).to_dict()["profile_hints"]["locators"]
    assert duplicate["creation_marker_locator"] is not None
    assert duplicate["creation_resource_locator"] is None
    assert duplicate["producer_resource_locator"] is None
    assert duplicate["baseline_resource_locator"] is None

    truncated = _draft(truncated=True).to_dict()["profile_hints"]["locators"]
    assert all(value is None for value in truncated.values())
