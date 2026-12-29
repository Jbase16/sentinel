"""Additional page resource contexts require fresh exact native observations."""

from dataclasses import replace

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from core.server.routers import h1_signup_entry as entry
from tests.unit.test_h1_native_module_observation import _context
from tests.unit.test_h1_native_resource_observation import _Driver, _install
from tests.unit.test_h1_signup_entry import HANDLE, URL, _envelope


CONTINUATION = URL + "login?email=owned+test@example.test#name_and_password"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    entry._PACERS.clear()
    entry._OBSERVATIONS.clear()


async def _additional_page(monkeypatch, page=CONTINUATION):
    body = {"h1_program_handle": HANDLE, "target_url": page, "resource_discovery_only": True}
    reviewed = await entry.review_h1_signup_entry_endpoint(entry.SignupEntryReviewRequest(**body), _=True)
    envelope = _envelope(reviewed, max_accounts=0)
    driver = _Driver({
        "source_url": page, "document_sha256": "d" * 64, "document_bytes": 100,
        "module_import_map_present": False,
        "resource_candidates": [{
            "url": "https://static.example.test/continuation.js", "resource_type": "script", "top_page_url": page,
        }],
    })
    _install(monkeypatch, driver)
    request = entry.SignupEntryObserveRequest(
        **body, envelope_id=envelope.envelope_id, review_ref=reviewed["review_ref"],
    )
    observed = await entry.observe_h1_native_resources_endpoint(request, _=True)
    return observed, driver, request


def _review_request(primary, references):
    return entry.SignupResourceReviewRequest(
        h1_program_handle=HANDLE, source_observation_ref=primary.source_observation_ref,
        resources=primary.native_resource_manifest["resources"],
        additional_context_observation_refs=references,
    )


@pytest.mark.asyncio
async def test_exact_native_continuation_can_join_primary_resource_manifest(monkeypatch):
    primary, _, _, _ = await _context(monkeypatch)
    context, driver, _ = await _additional_page(monkeypatch)
    assert context["source_url"] == CONTINUATION
    assert context["resource_candidates"][0]["top_page_url"] == CONTINUATION
    assert ("navigate", CONTINUATION) in driver.calls
    assert context["eligible_signup_urls"] == []
    reviewed = await entry.review_h1_signup_resources_endpoint(
        _review_request(primary, [context["observation_ref"]]), _=True,
    )
    manifest = reviewed["native_resource_manifest"]
    assert manifest["schema_version"] == 3
    assert manifest["page_contexts"] == [
        {"source_url": URL + "login", "document_sha256": primary.native_resource_manifest["document_sha256"]},
        {"source_url": CONTINUATION, "document_sha256": "d" * 64},
    ]
    assert all(item["top_page_url"] == URL + "login" for item in manifest["resources"])
    assert all(item["permission_basis"] == "h1_scope" for item in manifest["resources"])
    assert reviewed["additional_context_observation_refs"] == [context["observation_ref"]]
    assert reviewed["account_creation_authority"] is False
    unchanged = await entry.review_h1_signup_resources_endpoint(_review_request(primary, []), _=True)
    assert unchanged["native_resource_manifest"]["schema_version"] == 1
    assert "page_contexts" not in unchanged["native_resource_manifest"]


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [
    "missing", "expired", "researcher", "program", "scope_marker", "origin", "http_source",
    "duplicate_reference", "primary_reference", "duplicate_page", "cross_origin_page",
])
async def test_additional_context_must_remain_fresh_native_and_bound(monkeypatch, failure):
    primary, _, _, _ = await _context(monkeypatch)
    context, _, _ = await _additional_page(monkeypatch)
    reference = context["observation_ref"]
    record = entry._OBSERVATIONS[reference]
    changes = {
        "expired": {"observed_at": record.observed_at - entry._OBSERVATION_TTL},
        "researcher": {"researcher_identity": "other"},
        "program": {"handle": "other"},
        "scope_marker": {"review_digest": "f" * 64},
        "origin": {"origin": "https://elsewhere.example.test"},
        "http_source": {"source_kind": "http_entry"},
        "duplicate_page": {"source_url": URL + "login"},
        "cross_origin_page": {"source_url": "https://elsewhere.example.test/login#step"},
    }
    if failure in changes:
        entry._OBSERVATIONS[reference] = replace(record, **changes[failure])
    references = [reference]
    if failure == "missing":
        references = ["h1_signup_entry_observation:" + "f" * 64]
    elif failure == "duplicate_reference":
        references *= 2
    elif failure == "primary_reference":
        references = [primary.source_observation_ref]
    with pytest.raises(HTTPException) as error:
        await entry.review_h1_signup_resources_endpoint(_review_request(primary, references), _=True)
    assert error.value.status_code == 409


@pytest.mark.asyncio
async def test_context_receipts_do_not_broaden_signup_or_http_entry_modes(monkeypatch):
    primary, _, _, _ = await _context(monkeypatch)
    _, driver, resource_request = await _additional_page(monkeypatch)
    calls = list(driver.calls)
    with pytest.raises(HTTPException, match="signup_entry_url_invalid"):
        await entry.review_h1_signup_entry_endpoint(entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=CONTINUATION,
        ), _=True)
    with pytest.raises(HTTPException, match="signup_entry_url_invalid"):
        await entry.observe_h1_signup_entry_endpoint(resource_request, _=True)
    assert driver.calls == calls
    with pytest.raises(ValidationError):
        _review_request(primary, ["h1_signup_entry_observation:" + f"{i:064x}" for i in range(8)])


@pytest.mark.asyncio
@pytest.mark.parametrize("email", ["owned%2Btest@example.test", "owned%2Btest%40example.test"])
async def test_encoded_query_context_preserves_navigation_receipt_and_signed_binding(monkeypatch, email):
    primary, _, _, _ = await _context(monkeypatch)
    encoded_page = CONTINUATION.replace("owned+test@example.test", email)
    context, driver, _ = await _additional_page(monkeypatch, page=encoded_page)
    assert ("navigate", encoded_page) in driver.calls
    assert context["source_url"] == encoded_page
    assert context["resource_candidates"][0]["top_page_url"] == encoded_page
    record = entry._OBSERVATIONS[context["observation_ref"]]
    assert record.source_url == encoded_page
    assert record.resource_candidates[0][2] == encoded_page
    reviewed = await entry.review_h1_signup_resources_endpoint(
        _review_request(primary, [context["observation_ref"]]), _=True,
    )
    assert reviewed["native_resource_manifest"]["page_contexts"][1]["source_url"] == encoded_page
    assert reviewed["native_resource_manifest"]["schema_version"] == 3
