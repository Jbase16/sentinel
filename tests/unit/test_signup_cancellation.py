"""Stopping a scan quiesces its signup without inventing account truth."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from core.foundry.h1_pending_signup_receipt import load_pending_h1_receipt
from core.foundry.signup import SignupJobState, SignupOrchestrator
from core.foundry.vault import PersonaVault
from tests.unit.test_foundry_replay import MockDriver
from tests.unit.test_h1_staged_signup import MARKER, ORIGIN, USERNAME, _setup, _stub_h1


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "personas"))
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    monkeypatch.setenv("SENTINELFORGE_H1_PENDING_STORE", str(tmp_path / "pending"))
    _stub_h1(monkeypatch, stub_orchestrator=False)


async def start_case(*, phase="before_submit", block_cleanup=False):
    request, recipe, persona, envelope = _setup()
    reached, cleanup_entered, cleanup_release = asyncio.Event(), asyncio.Event(), asyncio.Event()
    if not block_cleanup:
        cleanup_release.set()

    class Driver(MockDriver):
        session_id = "owned-cancellation-session"

        async def restrict_to_origins(self, origins, *, lockdown_mode=False):
            assert origins == [ORIGIN] and lockdown_mode

        def set_h1_research_username(self, username):
            assert username == USERNAME

        async def wait_for(self, selector, timeout_s):
            await super().wait_for(selector, timeout_s)
            if phase == "before_submit":
                reached.set()
                await asyncio.Event().wait()

        async def click(self, selector):
            await super().click(selector)
            if phase == "after_submit":
                reached.set()
                await asyncio.Event().wait()

        async def retain_for_persona(self, persona_id, *, pending_verification=False):
            self.calls.append({"op": "retain", "persona_id": persona_id,
                               "pending_verification": pending_verification})
            cleanup_entered.set()
            await cleanup_release.wait()

        async def close(self):
            self.calls.append({"op": "close"})
            cleanup_entered.set()
            await cleanup_release.wait()

    driver = Driver()

    async def factory():
        return driver

    vault = PersonaVault(max_accounts_per_service=1)
    orchestrator = SignupOrchestrator(driver_factory=factory, vault=vault)
    job = await orchestrator.start(
        request.recipe_id, persona.persona_id, envelope_id=envelope.envelope_id,
        native_egress_origin=ORIGIN, h1_credential_username=USERNAME,
        reviewed_objects=(recipe, persona, envelope, MARKER),
    )
    return SimpleNamespace(orchestrator=orchestrator, job=job, vault=vault,
                           driver=driver, reached=reached, cleanup_entered=cleanup_entered,
                           cleanup_release=cleanup_release)


@pytest.mark.asyncio
async def test_cancel_before_first_task_step_aborts_without_reservation():
    case = await start_case()
    task = case.orchestrator._tasks[case.job.job_id]
    assert await case.orchestrator.cancel_job(case.job.job_id) is case.job
    assert task.done() and task.cancelled()
    assert case.job.state is SignupJobState.ABORTED
    assert case.job.finished_at is not None
    assert case.job.job_id not in case.orchestrator._tasks
    assert not case.driver.calls
    assert not case.vault.audit_records()


@pytest.mark.asyncio
async def test_cancel_before_submit_releases_reservation_and_awaits_close():
    case = await start_case(block_cleanup=True)
    await asyncio.wait_for(case.reached.wait(), 3)
    task = case.orchestrator._tasks[case.job.job_id]
    stopping = asyncio.create_task(case.orchestrator.cancel_job(case.job.job_id))
    await asyncio.wait_for(case.cleanup_entered.wait(), 3)
    assert not stopping.done() and not task.done()
    assert case.job.state is SignupJobState.ABORTED
    assert [record.outcome for record in case.vault.audit_records()] == ["reserved", "released"]
    assert not any(call["op"] == "click" for call in case.driver.calls)
    case.cleanup_release.set()
    assert await stopping is case.job
    assert task.done() and task.cancelled()
    assert case.job.finished_at is not None
    assert case.job.pending_window_id is None
    assert case.driver.calls[-1] == {"op": "close"}


@pytest.mark.asyncio
async def test_cancel_after_submit_preserves_counted_attempt_pending_window_and_receipt():
    case = await start_case(phase="after_submit", block_cleanup=True)
    await asyncio.wait_for(case.reached.wait(), 3)
    task = case.orchestrator._tasks[case.job.job_id]
    stopping = asyncio.create_task(case.orchestrator.cancel_job(case.job.job_id))
    await asyncio.wait_for(case.cleanup_entered.wait(), 3)
    assert not stopping.done()
    assert case.job.state is SignupJobState.UNVERIFIED
    assert [record.outcome for record in case.vault.audit_records()] == ["reserved", "submitted_unverified"]
    case.cleanup_release.set()
    assert await stopping is case.job
    assert task.done() and task.cancelled()
    assert case.job.pending_window_id and case.job.finished_at
    assert not any(call["op"] == "close" for call in case.driver.calls)
    assert case.vault.active_account_successes() == []
    receipt = load_pending_h1_receipt(case.job.job_id)
    assert receipt["pending_window_id"] == case.job.pending_window_id
    assert receipt["native_session_id"] == case.driver.session_id
    assert receipt["attempt_id"] == case.job.h1_attempt_id


@pytest.mark.asyncio
async def test_concurrent_cancellation_does_not_interrupt_exact_job_cleanup():
    case = await start_case(block_cleanup=True)
    await asyncio.wait_for(case.reached.wait(), 3)
    other_started, other_release = asyncio.Event(), asyncio.Event()

    async def unrelated():
        other_started.set()
        await other_release.wait()

    other = asyncio.create_task(unrelated())
    case.orchestrator._tasks["unrelated"] = other
    await other_started.wait()
    first = asyncio.create_task(case.orchestrator.cancel_job(case.job.job_id))
    await asyncio.wait_for(case.cleanup_entered.wait(), 3)
    second = asyncio.create_task(case.orchestrator.cancel_job(case.job.job_id))
    await asyncio.sleep(0)
    assert not first.done() and not second.done() and not other.done()
    case.cleanup_release.set()
    assert await asyncio.gather(first, second) == [case.job, case.job]
    assert sum(call["op"] == "close" for call in case.driver.calls) == 1
    assert not other.done()
    other_release.set()
    await other
    case.orchestrator._tasks.pop("unrelated")


@pytest.mark.asyncio
async def test_cancelled_waiter_still_waits_for_native_cleanup():
    case = await start_case(block_cleanup=True)
    await asyncio.wait_for(case.reached.wait(), 3)
    stopping = asyncio.create_task(case.orchestrator.cancel_job(case.job.job_id))
    await asyncio.wait_for(case.cleanup_entered.wait(), 3)
    stopping.cancel()
    await asyncio.sleep(0)
    assert not stopping.done()
    case.cleanup_release.set()
    with pytest.raises(asyncio.CancelledError):
        await stopping
    assert case.job.state is SignupJobState.ABORTED
    assert case.job.job_id not in case.orchestrator._tasks


@pytest.mark.asyncio
async def test_cancel_finished_or_unknown_job_is_idempotent():
    case = await start_case(phase="complete")
    await case.orchestrator.wait_for_job(case.job.job_id)
    assert case.job.state is SignupJobState.UNVERIFIED
    before = (case.job.to_dict(), list(case.driver.calls), case.vault.audit_records())
    assert await case.orchestrator.cancel_job(case.job.job_id) is case.job
    assert await case.orchestrator.cancel_job(case.job.job_id) is case.job
    assert await case.orchestrator.cancel_job("unknown") is None
    assert (case.job.to_dict(), case.driver.calls, case.vault.audit_records()) == before
