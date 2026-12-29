"""Native resource observation is signed, bounded, no-submit, and ephemeral."""

from __future__ import annotations

import asyncio
import copy

import pytest
from fastapi import HTTPException

from core.server.routers import h1_signup_entry as entry
from tests.unit.test_h1_signup_entry import HANDLE, POLICY, URL, USERNAME, _envelope, _h1


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    entry._PACERS.clear()
    entry._OBSERVATIONS.clear()


def _snapshot():
    return {
        "source_url": URL + "login", "document_sha256": "a" * 64,
        "document_bytes": 1200,
        "resource_candidates": [{
            "url": "https://static.example.test/login.js", "resource_type": "script",
            "top_page_url": URL + "login",
        }],
    }


class _Driver:
    def __init__(self, snapshot=None, failure=None):
        self.calls = []
        self.snapshot = _snapshot() if snapshot is None else snapshot
        self.failure = failure

    async def restrict_to_origins(self, origins, **kwargs):
        self.calls.append(("restrict", origins, kwargs))

    def set_h1_research_username(self, username):
        self.calls.append(("username", username))

    async def navigate(self, url):
        self.calls.append(("navigate", url))
        if self.failure == "navigate":
            raise RuntimeError("synthetic navigation failure")

    async def wait_for(self, selector, timeout):
        self.calls.append(("wait", selector, timeout))

    async def h1_page_resource_snapshot(self, url):
        self.calls.append(("snapshot", url))
        if self.failure == "snapshot":
            raise RuntimeError("synthetic snapshot failure")
        return copy.deepcopy(self.snapshot)

    async def close(self):
        self.calls.append(("close",))


async def _request(monkeypatch, *, policy="Owned accounts only", max_accounts=0):
    _h1(monkeypatch, policy=policy, scope_domain="*.example.test", scope_asset_type="Wildcard")
    body = {"h1_program_handle": HANDLE, "target_url": URL + "login", "resource_discovery_only": True}
    review = await entry.review_h1_signup_entry_endpoint(entry.SignupEntryReviewRequest(**body), _=True)
    envelope = _envelope(review, max_accounts=max_accounts)
    return entry.SignupEntryObserveRequest(
        **body, envelope_id=envelope.envelope_id, review_ref=review["review_ref"],
    )


def _install(monkeypatch, driver):
    async def launch(**kwargs):
        driver.calls.append(("launch", kwargs))
        return driver
    monkeypatch.setattr(entry.GhostNativeDriver, "launch", launch)


@pytest.mark.asyncio
async def test_native_observation_locks_before_navigation_and_retains_only_resources(monkeypatch):
    request = await _request(monkeypatch)
    driver = _Driver()
    _install(monkeypatch, driver)
    result = await entry.observe_h1_native_resources_endpoint(request, _=True)
    assert [call[0] for call in driver.calls] == [
        "launch", "restrict", "username", "navigate", "wait", "snapshot", "close",
    ]
    assert driver.calls[1] == ("restrict", [URL.rstrip("/")], {"lockdown_mode": True})
    assert driver.calls[2] == ("username", USERNAME)
    assert driver.calls[3] == ("navigate", request.target_url)
    assert result["observation_status"] == "native_resources_observed"
    assert result["target_requests_sent"] is None
    assert result["navigation_count"] == 1
    assert result["request_count_kind"] == "native_main_navigation_only"
    assert result["account_creation_authority"] is False
    assert result["eligible_signup_urls"] == []
    assert entry._OBSERVATIONS[result["observation_ref"]].eligible_signup_urls == ()
    assert result["resource_candidates"][0]["scope_eligible"] is True
    selected = {key: value for key, value in result["resource_candidates"][0].items() if key != "scope_eligible"}
    reviewed = await entry.review_h1_signup_resources_endpoint(entry.SignupResourceReviewRequest(
        h1_program_handle=HANDLE, source_observation_ref=result["observation_ref"], resources=[selected],
    ), _=True)
    assert reviewed["native_resource_manifest"]["document_sha256"] == "a" * 64
    with pytest.raises(HTTPException, match="observed_candidate_unavailable"):
        await entry.review_h1_signup_entry_endpoint(entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL + "signup", source_observation_ref=result["observation_ref"],
        ), _=True)


@pytest.mark.asyncio
async def test_native_observation_allows_only_explicit_exact_page_dependency(monkeypatch):
    request = await _request(monkeypatch)
    snapshot = _snapshot()
    snapshot["resource_candidates"].append({
        "url": "https://cdn.vendor.com/runtime.js", "resource_type": "script",
        "top_page_url": request.target_url,
    })
    driver = _Driver(snapshot)
    _install(monkeypatch, driver)
    observed = await entry.observe_h1_native_resources_endpoint(request, _=True)
    selection = [
        {key: value for key, value in resource.items() if key != "scope_eligible"}
        for resource in observed["resource_candidates"]
    ]
    assert [item["scope_eligible"] for item in observed["resource_candidates"]] == [True, False]
    review_request = {
        "h1_program_handle": HANDLE, "source_observation_ref": observed["observation_ref"],
        "resources": selection,
    }
    with pytest.raises(HTTPException, match="outside_scope"):
        await entry.review_h1_signup_resources_endpoint(entry.SignupResourceReviewRequest(**review_request), _=True)
    selection[1]["permission_basis"] = "observed_page_dependency"
    reviewed = await entry.review_h1_signup_resources_endpoint(
        entry.SignupResourceReviewRequest(**review_request), _=True,
    )
    manifest = reviewed["native_resource_manifest"]
    assert manifest["schema_version"] == 2
    assert manifest["resources"][0]["permission_basis"] == "h1_scope"
    assert manifest["resources"][1]["permission_basis"] == "observed_page_dependency"
    assert manifest["document_sha256"] == snapshot["document_sha256"]
    assert reviewed["account_creation_authority"] is False
    assert [call[0] for call in driver.calls].count("navigate") == 1
    for change in (
        {"url": "https://cdn.vendor.com/unobserved.js"},
        {"resource_type": "image"}, {"top_page_url": URL + "other"},
    ):
        changed = copy.deepcopy(review_request)
        changed["resources"][1].update(change)
        with pytest.raises(HTTPException, match="observation_unavailable"):
            await entry.review_h1_signup_resources_endpoint(entry.SignupResourceReviewRequest(**changed), _=True)


@pytest.mark.asyncio
async def test_native_page_dependency_rechecks_researcher_scope_and_receipt_expiry(monkeypatch):
    request = await _request(monkeypatch)
    snapshot = _snapshot()
    snapshot["resource_candidates"][0]["url"] = "https://cdn.vendor.com/runtime.js"
    driver = _Driver(snapshot)
    _install(monkeypatch, driver)
    observed = await entry.observe_h1_native_resources_endpoint(request, _=True)
    resource = snapshot["resource_candidates"][0] | {"permission_basis": "observed_page_dependency"}
    reviewed_request = entry.SignupResourceReviewRequest(
        h1_program_handle=HANDLE, source_observation_ref=observed["observation_ref"], resources=[resource],
    )
    monkeypatch.setattr(entry.HackerOneClient, "credential_username", lambda _: "other")
    with pytest.raises(HTTPException, match="observation_unavailable"):
        await entry.review_h1_signup_resources_endpoint(reviewed_request, _=True)
    _h1(monkeypatch, policy="Changed", scope_domain="*.example.test", scope_asset_type="Wildcard")
    with pytest.raises(HTTPException, match="observation_unavailable"):
        await entry.review_h1_signup_resources_endpoint(reviewed_request, _=True)
    _h1(monkeypatch, policy="Owned accounts only", scope_domain="*.example.test", scope_asset_type="Wildcard")
    receipt = entry._OBSERVATIONS[observed["observation_ref"]]
    monkeypatch.setattr(entry.time, "monotonic", lambda: receipt.observed_at + entry._OBSERVATION_TTL)
    with pytest.raises(HTTPException, match="observation_unavailable"):
        await entry.review_h1_signup_resources_endpoint(reviewed_request, _=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["accounts", "header", "policy", "review"])
async def test_native_observation_refuses_changed_or_unsupported_authority_before_launch(monkeypatch, failure):
    request = await _request(
        monkeypatch, policy=POLICY if failure == "header" else "Owned accounts only",
        max_accounts=1 if failure == "accounts" else 0,
    )
    if failure == "policy":
        _h1(monkeypatch, policy="Changed", scope_domain="*.example.test", scope_asset_type="Wildcard")
    if failure == "review":
        request.review_ref = "h1_signup_entry_review:" + "0" * 64
    driver = _Driver()
    _install(monkeypatch, driver)
    with pytest.raises(HTTPException) as error:
        await entry.observe_h1_native_resources_endpoint(request, _=True)
    assert error.value.status_code == 409
    assert driver.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("discovery", [False, True])
async def test_old_http_entry_envelopes_do_not_grant_native_execution(monkeypatch, discovery):
    _h1(monkeypatch, policy=f"Sign up at {URL}")
    body = {"h1_program_handle": HANDLE, "target_url": URL, "discovery_only": discovery}
    reviewed = await entry.review_h1_signup_entry_endpoint(entry.SignupEntryReviewRequest(**body), _=True)
    envelope = _envelope(reviewed, max_accounts=0)
    driver = _Driver()
    _install(monkeypatch, driver)
    with pytest.raises(HTTPException, match="h1_native_resource_review_mode_invalid"):
        await entry.observe_h1_native_resources_endpoint(entry.SignupEntryObserveRequest(
            **body, envelope_id=envelope.envelope_id, review_ref=reviewed["review_ref"],
        ), _=True)
    assert driver.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [
    {"extra": True}, {"source_url": URL + "other"}, {"document_sha256": "raw-content"},
    {"document_bytes": True}, {"document_bytes": 0}, {"document_bytes": 2 * 1024 * 1024 + 1},
    {"resource_candidates": [{"url": "https://static.example.test/login.js", "resource_type": "raw", "top_page_url": URL + "login"}]},
    {"resource_candidates": _snapshot()["resource_candidates"] * 2},
    {"resource_candidates": _snapshot()["resource_candidates"] * 33},
])
async def test_native_snapshot_validation_closes_window_without_receipt(monkeypatch, change):
    request = await _request(monkeypatch)
    driver = _Driver(_snapshot() | change)
    _install(monkeypatch, driver)
    with pytest.raises(HTTPException) as error:
        await entry.observe_h1_native_resources_endpoint(request, _=True)
    assert error.value.status_code == 502
    assert driver.calls[-1] == ("close",)
    assert entry._OBSERVATIONS == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["navigate", "snapshot"])
async def test_native_observation_closes_after_driver_failure(monkeypatch, failure):
    request = await _request(monkeypatch)
    driver = _Driver(failure=failure)
    _install(monkeypatch, driver)
    with pytest.raises(HTTPException):
        await entry.observe_h1_native_resources_endpoint(request, _=True)
    assert driver.calls[-1] == ("close",)
    assert entry._OBSERVATIONS == {}


@pytest.mark.asyncio
async def test_native_observation_accepts_empty_declarations_without_resource_authority(monkeypatch):
    request = await _request(monkeypatch)
    driver = _Driver(_snapshot() | {"resource_candidates": []})
    _install(monkeypatch, driver)
    result = await entry.observe_h1_native_resources_endpoint(request, _=True)
    assert result["resource_candidates"] == []
    assert result["eligible_signup_urls"] == []
    assert driver.calls[-1] == ("close",)


@pytest.mark.asyncio
async def test_cancelled_launch_is_recovered_and_closed(monkeypatch):
    request = await _request(monkeypatch)
    driver = _Driver()
    started, release = asyncio.Event(), asyncio.Event()

    async def launch(**_kwargs):
        started.set()
        await release.wait()
        return driver

    monkeypatch.setattr(entry.GhostNativeDriver, "launch", launch)
    task = asyncio.create_task(entry.observe_h1_native_resources_endpoint(request, _=True))
    await started.wait()
    task.cancel()
    await asyncio.sleep(0)
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert driver.calls == [("close",)]
    assert entry._OBSERVATIONS == {}


@pytest.mark.asyncio
async def test_cancelled_snapshot_closes_window(monkeypatch):
    request = await _request(monkeypatch)
    driver = _Driver()
    started = asyncio.Event()

    async def snapshot(_url):
        started.set()
        await asyncio.Future()

    driver.h1_page_resource_snapshot = snapshot
    _install(monkeypatch, driver)
    task = asyncio.create_task(entry.observe_h1_native_resources_endpoint(request, _=True))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert driver.calls[-1] == ("close",)
    assert entry._OBSERVATIONS == {}
