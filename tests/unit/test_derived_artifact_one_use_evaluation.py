"""One-use artifact evidence requires a captured first use and exact controls."""

from __future__ import annotations

import copy
import dataclasses
import json

import pytest

from core.behavior.derived_artifact_evaluation import ResponseAssertion
from core.behavior.derived_artifact_one_use_evaluation import (
    OneUseEvaluationProfile,
    evaluate_derived_artifact_one_use,
)
from core.behavior.lineage import LocatorKind, ValueLineageLedger, ValueLocator
from core.behavior.normalize import stable_hash


ORIGIN = "https://owned.example.test"
DOCUMENT_A = "doc_1234567890abcdef"
DOCUMENT_B = "doc_abcdef1234567890"
HANDLE = "otx_0123456789abcdef0123456789abcdef"
MARKER = "owned-one-use-canary-0123456789abcdef0123456789abcdef"
MEMBER_EMAIL = "member@example.test"
MEMBER_ID = "member-id"
EXPORT_URL = f"{ORIGIN}/api/documents/{DOCUMENT_A}/one-time-exports/{HANDLE}"
PHASE_IDS = (
    "create_a", "create_b", "issue", "first_use", "wrong_actor",
    "wrong_artifact", "replay", "owner_control_a", "owner_control_b",
    "cleanup_a", "cleanup_b", "post_cleanup_export", "post_cleanup_a",
    "post_cleanup_b",
)


def _record(
    id: str, persona: str, method: str, path: str, status: int,
    response: dict, request: dict | None = None,
) -> dict:
    record = {
        "id": id,
        "persona_id": persona,
        "method": method,
        "url": ORIGIN + path,
        "request_body": json.dumps(request) if request is not None else "",
        "response_status": status,
        "response_body": json.dumps(response),
    }
    if id not in PHASE_IDS[:4]:
        record["transport_state"] = "target_response"
    return record


def _profile() -> OneUseEvaluationProfile:
    def ref(name: str) -> str:
        return stable_hash("source_ref", name)

    def locator(kind: LocatorKind, pointer: str) -> ValueLocator:
        return ValueLocator(kind, pointer)

    def assertion(status: int, value: str | bool) -> ResponseAssertion:
        return ResponseAssertion(
            status, locator(LocatorKind.RESPONSE_JSON, "/deleted" if value is True else "/error"),
            value,
        )

    return OneUseEvaluationProfile(
        capture_record_count=4,
        owner_persona_id="owner",
        member_persona_id="member",
        member_email=MEMBER_EMAIL,
        member_handle=MEMBER_ID,
        create_a_source_ref=ref("create_a"),
        create_b_source_ref=ref("create_b"),
        wrong_actor_source_ref=ref("wrong_actor"),
        wrong_artifact_source_ref=ref("wrong_artifact"),
        replay_source_ref=ref("replay"),
        owner_control_a_source_ref=ref("owner_control_a"),
        owner_control_b_source_ref=ref("owner_control_b"),
        cleanup_a_source_ref=ref("cleanup_a"),
        cleanup_b_source_ref=ref("cleanup_b"),
        post_cleanup_export_source_ref=ref("post_cleanup_export"),
        post_cleanup_a_source_ref=ref("post_cleanup_a"),
        post_cleanup_b_source_ref=ref("post_cleanup_b"),
        creation_marker_locator=locator(LocatorKind.REQUEST_JSON, "/body"),
        creation_b_body_locator=locator(LocatorKind.REQUEST_JSON, "/body"),
        creation_resource_locator=locator(LocatorKind.RESPONSE_JSON, "/documentId"),
        issue_request_resource_locator=locator(LocatorKind.REQUEST_PATH, "/segments/2"),
        issue_resource_locator=locator(LocatorKind.RESPONSE_JSON, "/documentId"),
        issue_member_locator=locator(LocatorKind.RESPONSE_JSON, "/memberId"),
        issue_recipient_locator=locator(LocatorKind.REQUEST_JSON, "/member_email"),
        issue_use_count_locator=locator(LocatorKind.RESPONSE_JSON, "/maxUses"),
        first_resource_locator=locator(LocatorKind.RESPONSE_JSON, "/documentId"),
        effect_locator=locator(LocatorKind.RESPONSE_JSON, "/body"),
        wrong_artifact_resource_locator=locator(LocatorKind.REQUEST_PATH, "/segments/2"),
        cleanup_resource_locator=locator(LocatorKind.REQUEST_PATH, "/segments/2"),
        owner_control_resource_locator=locator(LocatorKind.REQUEST_PATH, "/segments/2"),
        owner_control_response_resource_locator=locator(LocatorKind.RESPONSE_JSON, "/id"),
        wrong_actor_denial=assertion(403, "forbidden"),
        wrong_artifact_denial=assertion(404, "not_found"),
        replay_denial=assertion(403, "already_used"),
        cleanup_ack=assertion(200, True),
        post_cleanup_denial=assertion(404, "not_found"),
    )


def _fixture(vulnerable: bool) -> tuple[object, list[dict], OneUseEvaluationProfile]:
    path = f"/api/documents/{DOCUMENT_A}/one-time-exports/{HANDLE}"
    wrong_path = f"/api/documents/{DOCUMENT_B}/one-time-exports/{HANDLE}"
    records = [
        _record("create_a", "owner", "POST", "/api/documents", 201,
                {"documentId": DOCUMENT_A}, {"title": "One-use", "body": MARKER}),
        _record("create_b", "owner", "POST", "/api/documents", 201,
                {"documentId": DOCUMENT_B}, {"title": "Control", "body": "other-owned-body"}),
        _record("issue", "owner", "POST", f"/api/documents/{DOCUMENT_A}/one-time-exports", 201,
                {"export_handle": HANDLE, "documentId": DOCUMENT_A,
                 "memberId": MEMBER_ID, "maxUses": 1},
                {"member_email": MEMBER_EMAIL}),
        _record("first_use", "member", "GET", path, 200,
                {"documentId": DOCUMENT_A, "body": MARKER}),
        _record("wrong_actor", "owner", "GET", path, 403, {"error": "forbidden"}),
        _record("wrong_artifact", "member", "GET", wrong_path, 404, {"error": "not_found"}),
        _record("replay", "member", "GET", path, 200 if vulnerable else 403,
                {"documentId": DOCUMENT_A, "body": MARKER} if vulnerable else
                {"error": "already_used"}),
        _record("owner_control_a", "owner", "GET", f"/api/documents/{DOCUMENT_A}", 200,
                {"id": DOCUMENT_A, "body": MARKER}),
        _record("owner_control_b", "owner", "GET", f"/api/documents/{DOCUMENT_B}", 200,
                {"id": DOCUMENT_B, "body": "other-owned-body"}),
        _record("cleanup_a", "owner", "PATCH", f"/api/documents/{DOCUMENT_A}/one-time-retire", 200,
                {"deleted": True}, {"deleted": True}),
        _record("cleanup_b", "owner", "PATCH", f"/api/documents/{DOCUMENT_B}/one-time-retire", 200,
                {"deleted": True}, {"deleted": True}),
        _record("post_cleanup_export", "member", "GET", path, 404, {"error": "not_found"}),
        _record("post_cleanup_a", "owner", "GET", f"/api/documents/{DOCUMENT_A}", 404,
                {"error": "not_found"}),
        _record("post_cleanup_b", "owner", "GET", f"/api/documents/{DOCUMENT_B}", 404,
                {"error": "not_found"}),
    ]
    candidates = ValueLineageLedger(records[:4]).artifact_candidates
    assert len(candidates) == 1
    return candidates[0], records, _profile()


def _evaluate(vulnerable: bool, mutate=None):
    candidate, records, profile = _fixture(vulnerable)
    records = copy.deepcopy(records)
    if mutate is not None:
        mutate(records)
    return evaluate_derived_artifact_one_use(
        candidate, records, owned_marker=MARKER, profile=profile,
    )


@pytest.mark.parametrize("vulnerable,expected", [
    (False, "secure_one_use_honored"),
    (True, "vulnerable_one_use_replay_effect"),
])
def test_exact_first_use_replay_and_controls_distinguish_twins(vulnerable, expected):
    result = _evaluate(vulnerable)
    assert result.verdict == expected
    assert result.first_use_valid
    assert result.wrong_actor_denied and result.wrong_artifact_denied
    assert result.owner_controls_valid and result.cleanup_verified and result.post_cleanup_denied
    assert result.replay_effect_observed is vulnerable
    assert result.replay_denied_as_used is not vulnerable
    public = json.dumps(result.to_dict()) + repr(result) + repr(_profile())
    for secret in (HANDLE, MARKER, DOCUMENT_A, DOCUMENT_B, MEMBER_EMAIL, MEMBER_ID, ORIGIN):
        assert secret not in public
    assert result.finding_authority is False
    assert result.promotion_authority is False
    assert result.to_dict()["evaluation_ref"].startswith("derived_one_use_evaluation:")


@pytest.mark.parametrize("phase,status,body", [
    ("wrong_actor", 200, {"documentId": DOCUMENT_A, "body": MARKER}),
    ("wrong_artifact", 200, {"documentId": DOCUMENT_A, "body": MARKER}),
    ("replay", 200, {"documentId": DOCUMENT_A, "body": "different"}),
    ("replay", 200, {"documentId": DOCUMENT_B, "body": MARKER}),
])
def test_wrong_actor_wrong_artifact_and_no_effect_controls_are_inconclusive(phase, status, body):
    def change(records):
        record = next(item for item in records if item["id"] == phase)
        record["response_status"] = status
        record["response_body"] = json.dumps(body)

    result = _evaluate(True, change)
    assert result.verdict == "inconclusive"
    assert result.reason_codes


def test_captured_first_use_must_show_exact_owned_marker_and_resource():
    def change(records):
        first = next(item for item in records if item["id"] == "first_use")
        first["response_body"] = json.dumps({"documentId": DOCUMENT_B, "body": MARKER})

    assert _evaluate(True, change).verdict == "inconclusive"


@pytest.mark.parametrize("value", [True, 2, "1"])
def test_issue_must_declare_exact_integer_one_use(value):
    def change(records):
        issue = next(item for item in records if item["id"] == "issue")
        issue["response_body"] = json.dumps({
            "export_handle": HANDLE, "documentId": DOCUMENT_A,
            "memberId": MEMBER_ID, "maxUses": value,
        })

    assert _evaluate(True, change).verdict == "inconclusive"


def test_duplicate_issuance_or_ambiguous_json_is_inconclusive():
    candidate, records, profile = _fixture(True)
    duplicate = copy.deepcopy(records[2])
    duplicate["id"] = "duplicate_issue"
    records.insert(3, duplicate)
    assert evaluate_derived_artifact_one_use(
        candidate, records, owned_marker=MARKER, profile=profile,
    ).verdict == "inconclusive"

    candidate, records, profile = _fixture(True)
    records[2]["response_body"] = (
        '{"export_handle":"' + HANDLE + '","documentId":"' + DOCUMENT_A
        + '","memberId":"' + MEMBER_ID + '","maxUses":1,"maxUses":2}'
    )
    assert evaluate_derived_artifact_one_use(
        candidate, records, owned_marker=MARKER, profile=profile,
    ).verdict == "inconclusive"


def test_incomplete_cleanup_and_transport_refusal_cannot_be_promoted():
    def incomplete(records):
        cleanup_b = next(item for item in records if item["id"] == "cleanup_b")
        cleanup_b["response_status"] = 403
        cleanup_b["response_body"] = '{"error":"forbidden"}'

    assert _evaluate(True, incomplete).verdict == "inconclusive"

    def refused(records):
        replay = next(item for item in records if item["id"] == "replay")
        replay["transport_state"] = "policy_denied"

    assert _evaluate(True, refused).verdict == "inconclusive"


def test_replayed_capture_or_reordered_phase_is_inconclusive():
    def reorder(records):
        records[4], records[5] = records[5], records[4]

    assert _evaluate(True, reorder).verdict == "inconclusive"

    def truncated(records):
        first = next(item for item in records if item["id"] == "first_use")
        first["response_body_truncated"] = True

    assert _evaluate(True, truncated).verdict == "inconclusive"


def test_owner_control_response_resource_and_phase_origin_remain_bound():
    def wrong_resource(records):
        control = next(item for item in records if item["id"] == "owner_control_b")
        control["response_body"] = json.dumps({
            "id": DOCUMENT_A, "body": "other-owned-body",
        })

    assert _evaluate(True, wrong_resource).verdict == "inconclusive"

    def off_origin(records):
        replay = next(item for item in records if item["id"] == "replay")
        replay["url"] = replay["url"].replace(ORIGIN, "https://other.example.test")

    assert _evaluate(True, off_origin).verdict == "inconclusive"


def test_control_creation_body_can_use_a_distinct_reviewed_locator():
    _candidate, records, profile = _fixture(True)
    control = next(item for item in records if item["id"] == "create_b")
    control["request_body"] = json.dumps({
        "title": "Control", "controlBody": "other-owned-body",
    })
    profile = dataclasses.replace(
        profile,
        creation_b_body_locator=ValueLocator(LocatorKind.REQUEST_JSON, "/controlBody"),
    )
    candidate = ValueLineageLedger(records[:4]).artifact_candidates[0]
    assert evaluate_derived_artifact_one_use(
        candidate, records, owned_marker=MARKER, profile=profile,
    ).verdict == "vulnerable_one_use_replay_effect"


def test_reviewed_success_statuses_and_cleanup_method_are_target_specific():
    candidate, records, profile = _fixture(True)
    for item in records:
        if item["id"] in {"create_a", "create_b"}:
            item["response_status"] = 200
        elif item["id"] == "issue":
            item["response_status"] = 200
        elif item["id"] in {"cleanup_a", "cleanup_b"}:
            item["method"] = "POST"
    changed = dataclasses.replace(
        profile, creation_status=200, issue_status=200, cleanup_method="POST",
    )
    assert evaluate_derived_artifact_one_use(
        candidate, records, owned_marker=MARKER, profile=changed,
    ).verdict == "inconclusive"  # the changed capture no longer matches candidate
    new_candidate = ValueLineageLedger(records[:4]).artifact_candidates[0]
    assert evaluate_derived_artifact_one_use(
        new_candidate, records, owned_marker=MARKER, profile=changed,
    ).verdict == "vulnerable_one_use_replay_effect"
