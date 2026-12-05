"""Hermetic secure/vulnerable twins for the captured-first-use experiment."""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from core.behavior.derived_artifact_evaluation import ResponseAssertion
from core.behavior.derived_artifact_experiment import PersonaExecutorRoute, ProfileRequest
from core.behavior.derived_artifact_one_use import (
    ONE_USE_ARTIFACT_WORKFLOW,
    OneUseArtifactDenied,
    OneUseArtifactRunner,
    OneUseResponseAssertions,
    compile_one_use_artifact_experiment,
    one_use_receipt_fingerprint,
)
from core.behavior.lineage import LocatorKind, ValueLineageLedger, ValueLocator
from core.behavior.normalize import stable_hash
from core.behavior.receipts import BehavioralReceiptStore
from core.cortex.execution_policy import ExecutionPolicy, PolicyExecutor
from core.foundry.authorization import AuthorizationEnvelope
from core.safety.proof_budget import ProofBudget


ORIGIN = "http://127.0.0.1:8457"
HANDLE = "one_use_export_0123456789abcdef"


@dataclass
class _Twin:
    app: FastAPI
    documents: dict[str, dict]
    link: dict


def _twin(*, vulnerable: bool) -> _Twin:
    app = FastAPI()
    documents: dict[str, dict] = {}
    link: dict = {"uses": 0, "handle": HANDLE, "doc_id": None}

    def actor(request: Request) -> str:
        return request.headers.get("X-Test-Actor", "")

    @app.post("/api/documents")
    async def create_document(request: Request):
        if actor(request) != "owner":
            return JSONResponse({"error": "forbidden"}, status_code=403)
        body = await request.json()
        doc_id = f"doc_{len(documents) + 1:016x}"
        documents[doc_id] = {"body": body["body"], "deleted": False}
        return JSONResponse({"documentId": doc_id}, status_code=201)

    @app.post("/api/documents/{doc_id}/one-time-exports")
    async def issue(doc_id: str, request: Request):
        if actor(request) != "owner" or doc_id not in documents:
            return JSONResponse({"error": "forbidden"}, status_code=403)
        body = await request.json()
        if body.get("member_email") != "bob@owned.test":
            return JSONResponse({"error": "invalid_member"}, status_code=422)
        link["doc_id"] = doc_id
        return JSONResponse({
            "export_handle": HANDLE, "documentId": doc_id,
            "memberId": "member_1", "maxUses": 1,
        }, status_code=201)

    @app.get("/api/documents/{doc_id}/one-time-exports/{handle}")
    async def read_export(doc_id: str, handle: str, request: Request):
        if doc_id not in documents or documents[doc_id]["deleted"]:
            return JSONResponse({"error": "not_found"}, status_code=404)
        if handle != link["handle"] or doc_id != link["doc_id"]:
            return JSONResponse({"error": "not_found"}, status_code=404)
        if actor(request) != "member":
            return JSONResponse({"error": "forbidden"}, status_code=403)
        if not vulnerable and link["uses"] >= 1:
            return JSONResponse({"error": "already_used"}, status_code=403)
        link["uses"] += 1
        return JSONResponse({"documentId": doc_id, "body": documents[doc_id]["body"]})

    @app.get("/api/documents/{doc_id}")
    async def read_document(doc_id: str, request: Request):
        document = documents.get(doc_id)
        if document is None or document["deleted"]:
            return JSONResponse({"error": "not_found"}, status_code=404)
        if actor(request) != "owner":
            return JSONResponse({"error": "forbidden"}, status_code=403)
        return JSONResponse({"id": doc_id, "body": document["body"]})

    @app.patch("/api/documents/{doc_id}/one-time-retire")
    async def retire(doc_id: str, request: Request):
        document = documents.get(doc_id)
        if document is None or document["deleted"]:
            return JSONResponse({"error": "not_found"}, status_code=404)
        if actor(request) != "owner" or (await request.json()) != {"deleted": True}:
            return JSONResponse({"error": "forbidden"}, status_code=403)
        document["deleted"] = True
        return JSONResponse({"deleted": True})

    return _Twin(app, documents, link)


async def _prepared_one_use(
    tmp_path, *, vulnerable: bool, capture_change=None, sender_change=None,
    response_change=None, budget_limit: int = 10,
):
    twin = _twin(vulnerable=vulnerable)
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=twin.app), base_url=ORIGIN,
    )
    marker = "owned-one-use-canary-" + secrets.token_hex(16)
    records: list[dict] = []
    raw_calls: list[tuple[str, str, str]] = []

    async def capture(method: str, path: str, persona: str, body=None):
        response = await client.request(
            method, path, headers={"X-Test-Actor": persona}, json=body,
        )
        records.append({
            "id": f"capture-{len(records)}", "persona_id": persona,
            "method": method, "url": str(response.request.url),
            "request_body": json.dumps(body) if body is not None else None,
            "response_status": response.status_code,
            "response_body": response.text,
        })
        return response

    created_a = await capture("POST", "/api/documents", "owner", {
        "title": "A", "body": marker,
    })
    created_b = await capture("POST", "/api/documents", "owner", {
        "title": "B", "body": "Other owned document",
    })
    doc_a = created_a.json()["documentId"]
    doc_b = created_b.json()["documentId"]
    issued = await capture(
        "POST", f"/api/documents/{doc_a}/one-time-exports", "owner",
        {"member_email": "bob@owned.test"},
    )
    assert issued.json()["export_handle"] == HANDLE
    export_path = f"/api/documents/{doc_a}/one-time-exports/{HANDLE}"
    first = await capture("GET", export_path, "member")
    assert first.status_code == 200
    if capture_change is not None:
        capture_change(records)
    ledger = ValueLineageLedger(records)
    candidate = next(
        item for item in ledger.artifact_candidates
        if item.producer_capability.name == "export_handle"
    )

    envelope = AuthorizationEnvelope(
        envelope_id="one-use-local-benchmark",
        researcher_identity="local-researcher",
        target_handle="owned-one-use-fixture",
        authorized_origins=[ORIGIN],
        authorization_basis="owned hermetic one-use twin",
        disclosure_attestation=True,
        allowed_workflows=[ONE_USE_ARTIFACT_WORKFLOW],
    )
    envelope.sign()
    policy = ExecutionPolicy(
        "lab", scope_filter=lambda url: url.startswith(ORIGIN + "/api/documents/"),
        budget=ProofBudget(
            max_total_requests=budget_limit, max_requests_per_endpoint=5,
            max_cross_object_reads=0, max_privilege_mutations=2,
            max_creates=0, allow_delete=False,
            allow_real_user_data_access=False,
        ),
    )

    def sender(persona: str):
        async def send(method: str, url: str, body=None, **kwargs):
            raw_calls.append((persona, method, url))
            if sender_change is not None:
                sender_change(persona, method, url)
            response = await client.request(
                method, url,
                headers={"X-Test-Actor": persona, **dict(kwargs.get("headers") or {})},
                content=body if isinstance(body, (str, bytes)) else None,
                json=body if isinstance(body, (dict, list)) else None,
            )
            status, payload = response.status_code, response.json()
            if response_change is not None:
                return response_change(persona, method, url, status, payload, len(raw_calls))
            return status, payload
        return send

    owner_executor = PolicyExecutor(sender("owner"), policy)
    member_executor = PolicyExecutor(sender("member"), policy)
    source_ref = stable_hash("one_use_reviewed_profile", "fixture")

    def request(method: str, path: str, persona: str, body=None) -> ProfileRequest:
        return ProfileRequest.build(
            method=method, url=ORIGIN + path, body=body, headers={},
            actor_persona_id=persona, target_owner_persona_id="owner",
            expected_side_effect="owned_one_use_control", proof_goal="owned_one_use_control",
            source_ref=source_ref,
        )

    def response(pointer):
        return ValueLocator(LocatorKind.RESPONSE_JSON, pointer)

    def request_json(pointer):
        return ValueLocator(LocatorKind.REQUEST_JSON, pointer)

    def request_path(pointer):
        return ValueLocator(LocatorKind.REQUEST_PATH, pointer)
    assertions = OneUseResponseAssertions(
        wrong_actor_denial=ResponseAssertion(403, response("/error"), "forbidden"),
        wrong_artifact_denial=ResponseAssertion(404, response("/error"), "not_found"),
        replay_denial=ResponseAssertion(403, response("/error"), "already_used"),
        cleanup_ack=ResponseAssertion(200, response("/deleted"), True),
        post_cleanup_denial=ResponseAssertion(404, response("/error"), "not_found"),
        creation_status=201, issue_status=201, cleanup_method="PATCH",
    )
    compile_kwargs = dict(
        target_origin=ORIGIN,
        owner_persona_id="owner", member_persona_id="member",
        creation_a_source_ref=ledger.observations[0].source_ref,
        creation_b_source_ref=ledger.observations[1].source_ref,
        creation_marker_locator=request_json("/body"),
        creation_a_resource_locator=response("/documentId"),
        creation_b_body_locator=request_json("/body"),
        creation_b_resource_locator=response("/documentId"),
        issue_request_resource_locator=request_path("/segments/2"),
        issue_resource_locator=response("/documentId"),
        issue_member_locator=response("/memberId"),
        issue_recipient_locator=request_json("/member_email"),
        issue_max_uses_locator=response("/maxUses"),
        first_use_request_resource_locator=request_path("/segments/2"),
        first_use_resource_locator=response("/documentId"),
        first_use_effect_locator=response("/body"),
        wrong_artifact_resource_locator=request_path("/segments/2"),
        owner_control_a_resource_locator=request_path("/segments/2"),
        owner_control_b_resource_locator=request_path("/segments/2"),
        owner_control_response_resource_locator=response("/id"),
        cleanup_a_resource_locator=request_path("/segments/2"),
        cleanup_b_resource_locator=request_path("/segments/2"),
        member_handle="member_1", member_email="bob@owned.test",
        marker=marker, control_body="Other owned document", member_headers={},
        wrong_actor=request("GET", export_path, "owner"),
        wrong_artifact=request(
            "GET", f"/api/documents/{doc_b}/one-time-exports/{HANDLE}", "member",
        ),
        owner_control_a=request("GET", f"/api/documents/{doc_a}", "owner"),
        owner_control_b=request("GET", f"/api/documents/{doc_b}", "owner"),
        cleanup_a=request(
            "PATCH", f"/api/documents/{doc_a}/one-time-retire", "owner",
            {"deleted": True},
        ),
        cleanup_b=request(
            "PATCH", f"/api/documents/{doc_b}/one-time-retire", "owner",
            {"deleted": True},
        ),
        assertions=assertions, envelope=envelope,
        executor=member_executor,
        scope_ref=stable_hash("one_use_scope", ORIGIN),
    )
    try:
        plan = compile_one_use_artifact_experiment(ledger, candidate, **compile_kwargs)
    except BaseException:
        await client.aclose()
        raise
    receipts = BehavioralReceiptStore(root=tmp_path / "receipts")
    runner = OneUseArtifactRunner({
        "owner": PersonaExecutorRoute("owner", owner_executor),
        "member": PersonaExecutorRoute("member", member_executor),
    }, receipts)
    return twin, client, runner, plan, ledger, envelope, raw_calls, compile_kwargs


@pytest.mark.asyncio
@pytest.mark.parametrize("vulnerable", [False, True])
async def test_one_use_twins_use_captured_first_read_and_ten_governed_requests(
    tmp_path, vulnerable: bool,
):
    twin, client, runner, plan, ledger, envelope, calls, _ = await _prepared_one_use(
        tmp_path, vulnerable=vulnerable,
    )
    try:
        result = await runner.run(plan, envelope=envelope, ledger=ledger)
        expected = (
            "vulnerable_one_use_replay_effect" if vulnerable
            else "secure_one_use_honored"
        )
        assert result.verdict == expected
        assert result.cleanup_verified is True
        assert result.receipt.outcome["phase_evidence"]["captured_first_use_ref"] == (
            plan.captured_first_use_ref
        )
        assert [item["index"] for item in result.receipt.outcome["phase_evidence"]["steps"]] == list(range(10))
        assert len(calls) == 10
        assert [item[1] for item in calls] == [
            "GET", "GET", "GET", "GET", "GET", "PATCH", "PATCH",
            "GET", "GET", "GET",
        ]
        assert twin.documents[plan.owned_resource]["deleted"] is True
        assert twin.documents[plan.control_resource]["deleted"] is True
        public = str(result.receipt.to_dict()) + str(plan.to_dict())
        assert plan.marker not in public
        assert HANDLE not in public
        assert plan.owned_resource not in public
        with pytest.raises(OneUseArtifactDenied, match="already_spent"):
            await runner.run(plan, envelope=envelope, ledger=ledger)
        assert len(calls) == 10
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_native_bodyless_get_capture_uses_the_same_exact_replay(tmp_path):
    def native_empty_body(records):
        records[3]["request_body"] = ""

    _twin, client, runner, plan, ledger, envelope, calls, _ = await _prepared_one_use(
        tmp_path, vulnerable=True, capture_change=native_empty_body,
    )
    try:
        assert ledger._record(plan.candidate.consumer_source_ref)["request_body"] == ""
        assert plan.replay.body is None
        assert plan.wrong_actor.body is None
        assert plan.wrong_artifact.body is None
        result = await runner.run(plan, envelope=envelope, ledger=ledger)
        assert result.verdict == "vulnerable_one_use_replay_effect"
        assert result.cleanup_verified is True
        assert len(calls) == 10
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_nonempty_captured_get_body_cannot_be_substituted_by_bodyless_controls(
    tmp_path,
):
    def unexpected_body(records):
        records[3]["request_body"] = "unexpected body"

    with pytest.raises(OneUseArtifactDenied, match="profile_resource_or_actor_mismatch"):
        await _prepared_one_use(
            tmp_path, vulnerable=True, capture_change=unexpected_body,
        )


@pytest.mark.asyncio
async def test_one_use_compiler_refuses_duplicate_issuer_json_before_proof(tmp_path):
    def duplicate(records):
        records[2]["response_body"] = (
            '{"export_handle":"' + HANDLE + '","documentId":"doc_0000000000000001",'
            '"memberId":"member_1","maxUses":1,"maxUses":2}'
        )
    _twin, client, _runner, _plan, ledger, _envelope, calls, _kwargs = await _prepared_one_use(
        tmp_path, vulnerable=True,
    )
    try:
        corrupted = [ledger._record(item.source_ref) for item in ledger.observations]
        duplicate(corrupted)
        bad_ledger = ValueLineageLedger(corrupted)
        # Ambiguous JSON is refused while deriving leads, before the one-use
        # compiler can receive a candidate or send proof traffic.
        assert not any(
            item.producer_capability.name == "export_handle"
            for item in bad_ledger.artifact_candidates
        )
        assert calls == []
    finally:
        await client.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("changed_count", [2, True])
async def test_one_use_compiler_refuses_non_single_issue_before_proof(
    tmp_path, changed_count,
):
    def change(records):
        issued = json.loads(records[2]["response_body"])
        issued["maxUses"] = changed_count
        records[2]["response_body"] = json.dumps(issued)

    with pytest.raises(OneUseArtifactDenied, match="issue_or_first_read_unconfirmed"):
        await _prepared_one_use(
            tmp_path, vulnerable=True, capture_change=change,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("recipient", ["other@example.test", "duplicate"])
async def test_one_use_compiler_refuses_unverified_issued_audience_before_proof(
    tmp_path, recipient,
):
    def change(records):
        records[2]["request_body"] = (
            '{"member_email":"bob@owned.test",'
            '"member_email":"other@example.test"}'
            if recipient == "duplicate" else json.dumps({"member_email": recipient})
        )

    with pytest.raises(OneUseArtifactDenied, match=(
        "capture_json_ambiguous" if recipient == "duplicate"
        else "issue_or_first_read_unconfirmed"
    )):
        await _prepared_one_use(
            tmp_path, vulnerable=True, capture_change=change,
        )


@pytest.mark.asyncio
async def test_one_use_compiler_refuses_wrong_captured_first_body(tmp_path):
    def change(records):
        first = json.loads(records[3]["response_body"])
        first["body"] = "other"
        records[3]["response_body"] = json.dumps(first)

    with pytest.raises(OneUseArtifactDenied, match="issue_or_first_read_unconfirmed"):
        await _prepared_one_use(
            tmp_path, vulnerable=True, capture_change=change,
        )


@pytest.mark.asyncio
async def test_one_use_compiler_refuses_wrong_actor_and_artifact_before_traffic(tmp_path):
    twin, client, runner, plan, ledger, envelope, calls, kwargs = await _prepared_one_use(
        tmp_path, vulnerable=True,
    )
    try:
        wrong_actor = dict(kwargs)
        wrong_actor["wrong_actor"] = kwargs["wrong_artifact"]
        with pytest.raises(OneUseArtifactDenied, match="resource_or_actor_mismatch"):
            compile_one_use_artifact_experiment(ledger, plan.candidate, **wrong_actor)

        wrong_artifact = dict(kwargs)
        wrong_artifact["wrong_artifact"] = kwargs["wrong_actor"]
        with pytest.raises(OneUseArtifactDenied, match="resource_or_actor_mismatch"):
            compile_one_use_artifact_experiment(ledger, plan.candidate, **wrong_artifact)
        assert calls == []
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_one_use_preflight_budget_denial_sends_nothing(tmp_path):
    twin, client, runner, plan, ledger, envelope, calls, _ = await _prepared_one_use(
        tmp_path, vulnerable=True, budget_limit=9,
    )
    try:
        with pytest.raises(OneUseArtifactDenied, match="budget_unavailable"):
            await runner.run(plan, envelope=envelope, ledger=ledger)
        assert calls == []
        assert all(not item["deleted"] for item in twin.documents.values())
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_one_use_unconfirmed_replay_body_stays_inconclusive(tmp_path):
    def change(persona, method, url, status, payload, count):
        if count == 3 and persona == "member" and status == 200:
            return status, {"documentId": payload["documentId"], "body": "other-body"}
        return status, payload

    twin, client, runner, plan, ledger, envelope, calls, _ = await _prepared_one_use(
        tmp_path, vulnerable=True, response_change=change,
    )
    try:
        result = await runner.run(plan, envelope=envelope, ledger=ledger)
        assert result.verdict == "inconclusive"
        assert result.replay_effect_observed is False
        assert result.cleanup_verified is True
        assert len(calls) == 10
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_one_use_uncertain_cleanup_attempts_second_and_aborts(tmp_path):
    def fail_first_cleanup(persona, method, url):
        if method == "PATCH" and url.endswith("doc_0000000000000001/one-time-retire"):
            raise RuntimeError("uncertain transport")

    twin, client, runner, plan, ledger, envelope, calls, _ = await _prepared_one_use(
        tmp_path, vulnerable=True, sender_change=fail_first_cleanup,
    )
    try:
        with pytest.raises(OneUseArtifactDenied, match="runtime_failed"):
            await runner.run(plan, envelope=envelope, ledger=ledger)
        assert any(
            method == "PATCH" and url.endswith("doc_0000000000000002/one-time-retire")
            for _, method, url in calls
        )
        assert twin.documents[plan.control_resource]["deleted"] is True
        receipt = runner.receipts.load(one_use_receipt_fingerprint(plan))
        assert receipt is not None and receipt.state == "aborted"
        assert receipt.terminal_evidence["cleanup_attention_required"] is True
    finally:
        await client.aclose()
