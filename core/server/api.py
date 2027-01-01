"""Module api: inline documentation for /Users/jason/Developer/sentinelforge/core/server/api.py."""
#
# PURPOSE:
# The main entry point for the SentinelForge API Server.
# It initializes the application, mounts routers, and handles the global lifecycle.
#
# ARCHITECTURE:
# - ApplicationState: Singleton holding global state (core/server/state.py)
# - Routers: Modular route handlers (core/server/routers/)
# - Lifespan: Handles startup/shutdown sequences
#

from __future__ import annotations

import logging
import os
import asyncio
import json
import inspect
from datetime import datetime, timezone
from typing import Optional, Dict, Any
from contextlib import asynccontextmanager

from fastapi import FastAPI, APIRouter, Request, Depends
from fastapi.routing import APIRoute
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from core.base.config import get_config, setup_logging, SecurityInterlock, normalize_tool_path
from core.server.state import get_state
from core.server.routers.auth import verify_token
from core.data.db import Database
from core.errors import SentinelError

logger = logging.getLogger(__name__)

# Pre-bind security interlock: fail closed before uvicorn binds.
SecurityInterlock.verify_safe_boot(get_config())


def _boot_manifest_path() -> Optional[str]:
    path = os.getenv("SENTINEL_BOOT_MANIFEST")
    return path if path else None


def _write_boot_manifest(state: str, detail: Optional[Dict[str, Any]] = None) -> None:
    manifest_path = _boot_manifest_path()
    if not manifest_path:
        return
    payload = {
        "state": state,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    if detail:
        payload.update(detail)
    try:
        os.makedirs(os.path.dirname(manifest_path), exist_ok=True)
        with open(manifest_path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
    except Exception as exc:
        logger.warning(f"[BootManifest] Failed to write manifest: {exc}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    FastAPI lifespan context manager for startup and shutdown.
    """
    # === STARTUP ===
    state = get_state()
    config = get_config()
    build_sha = os.getenv("SENTINEL_BUILD_SHA", "dev")
    build_id = os.getenv("SENTINEL_BUILD_ID", "local")
    app.state.boot_status = {
        "state": "starting",
        "build_sha": build_sha,
        "build_id": build_id,
        "module_path": __file__,
        "db_ready": False,
        "nexus_ready": False,
        "cronus_ready": False,
    }

    setup_logging(config)

    # Normalise the spawned-subprocess PATH so shutil.which() resolves
    # system tools (/opt/homebrew/bin/httpx, etc.) before any venv-shadowed
    # binaries (e.g. the Python httpx HTTP-client package which installs
    # a console_script of the same name). Without this, the scheduler
    # selects nuclei/nikto/httpx but the wrong binary is executed.
    # See docs/CALIBRATION_RUN_001.md Bug #1.
    prepended_paths = normalize_tool_path()
    if prepended_paths:
        logger.info(f"[Startup] PATH normalised; prepended: {prepended_paths}")

    logger.info(f"SentinelForge API Starting on {config.api_host}:{config.api_port}")
    logger.info(
        "[Startup] build_sha=%s build_id=%s module=%s",
        build_sha,
        build_id,
        __file__,
    )

    _write_boot_manifest(
        "starting",
        {
            "pid": os.getpid(),
            "api_host": config.api_host,
            "api_port": config.api_port,
            "require_auth": config.security.require_auth,
            "ai_provider": config.ai.provider,
            "ollama_url": config.ai.ollama_url,
        },
    )

    try:
        state.api_loop = asyncio.get_running_loop()
    except RuntimeError:
        state.api_loop = None

    # Async DB Init
    db = Database.instance()
    await db.init()
    app.state.boot_status["db_ready"] = True

    # R5D10 recovery is intentionally local-only: it inspects completed
    # behavioral receipts and retries bounded canonical writes.  Failure keeps
    # the API available for diagnosis but does not grant execution authority.
    try:
        from core.behavior.capability_effect_promotion import (
            CapabilityEffectPromotionService,
        )

        reconciled = CapabilityEffectPromotionService(config).reconcile()
        app.state.boot_status["capability_effect_reconciliation"] = {
            "state": "complete",
            "sources_inspected": len(reconciled),
        }
    except Exception as exc:
        logger.error("[Startup] capability evidence reconciliation failed: %s", exc)
        app.state.boot_status["capability_effect_reconciliation"] = {
            "state": "unavailable",
        }

    # Workflow recovery consumes completed local receipts only. It neither
    # resumes the target workflow nor grants promotion when its gate is off.
    try:
        from core.behavior.workflow_effect_promotion import (
            WorkflowEffectPromotionService,
        )

        reconciled = WorkflowEffectPromotionService(config).reconcile()
        app.state.boot_status["workflow_effect_reconciliation"] = {
            "state": "bounded_pass",
            "outcomes_returned": len(reconciled),
            "attempt_limit": 256,
        }
    except Exception as exc:
        logger.error("[Startup] workflow evidence reconciliation failed: %s", exc)
        app.state.boot_status["workflow_effect_reconciliation"] = {
            "state": "unavailable",
        }

    # Initialize global event sequence counter
    from core.cortex.events import initialize_event_sequence_from_db, set_strict_contract_mode
    await initialize_event_sequence_from_db()
    
    # ANCHOR: Enforce strict contract validation
    # This prevents invalid events from circulating in the system.
    set_strict_contract_mode(True)

    # Session cleanup loop
    async def session_cleanup_loop():
        while True:
            try:
                await asyncio.sleep(86400)
                removed = await state.cleanup_old_sessions()
                if removed > 0:
                    logger.info(f"Session cleanup: removed {removed} old sessions")
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Session cleanup error: {e}")

    state.session_cleanup_task = asyncio.create_task(session_cleanup_loop())
    logger.info("Session cleanup task started")

    _write_boot_manifest("ready")

    # Initialize The Nervous System (Nexus)
    from core.cortex.manager import NexusManager
    nexus_manager = NexusManager()
    nexus_manager.start()
    app.state.boot_status["nexus_ready"] = True

    # Initialize The Time Machine (Cronus)
    from core.cronus.manager import CronusManager
    cronus_manager = CronusManager()
    cronus_manager.start()
    app.state.boot_status["cronus_ready"] = True
    
    # Initialize The Source (Mimic)
    from core.mimic.manager import MimicManager, MimicConfig
    from core.cortex.events import get_event_bus
    # Using get_event_bus() assuming strict mode is global
    mimic_manager = MimicManager.get(get_event_bus()) 
    mimic_manager.start()
    app.state.boot_status["mimic_ready"] = True
    
    # Initialize The Brain (Reasoning Engine)
    from core.reasoning.engine import ReasoningEngine
    reasoning_engine = ReasoningEngine.get(get_event_bus())
    reasoning_engine.start()
    app.state.boot_status["reasoning_ready"] = True
    
    app.state.boot_status["state"] = "ready"

    yield

    # === SHUTDOWN ===
    logger.info("SentinelForge API Shutting Down...")
    _write_boot_manifest("stopping")
    app.state.boot_status["state"] = "stopping"

    if state.session_cleanup_task and not state.session_cleanup_task.done():
        state.session_cleanup_task.cancel()
        try:
            await state.session_cleanup_task
        except asyncio.CancelledError:
            pass

    # Shutdown Managers
    async def _shutdown_component(name: str, component: Any) -> None:
        for method_name in ("stop", "shutdown", "close"):
            method = getattr(component, method_name, None)
            if not callable(method):
                continue
            try:
                result = method()
                if inspect.isawaitable(result):
                    await result
                logger.info("[Shutdown] %s.%s complete", name, method_name)
                return
            except Exception as exc:
                logger.error("[Shutdown] %s.%s failed: %s", name, method_name, exc)
                return
        logger.warning("[Shutdown] %s has no stop/shutdown hook", name)

    await _shutdown_component("NexusManager", nexus_manager)
    await _shutdown_component("CronusManager", cronus_manager)
    await _shutdown_component("MimicManager", mimic_manager)
    await _shutdown_component("ReasoningEngine", reasoning_engine)

    from core.data.blackbox import BlackBox
    await BlackBox.instance().shutdown()

    from core.base.sequence import GlobalSequenceAuthority
    await GlobalSequenceAuthority.persist_to_db()

    await db.close()
    _write_boot_manifest("stopped")


# --- FastAPI App ---

app = FastAPI(
    title="SentinelForge API",
    description="AI-augmented offensive security platform",
    version="1.0.0",
    lifespan=lifespan,
)

@app.get(
    "/health",
    include_in_schema=False,
    dependencies=[Depends(verify_token)],
)
def health_alias():
    return {
        "status": "ok",
        "api_file": __file__,
        "pid": os.getpid(),
        }


# Exception handler
@app.exception_handler(SentinelError)
async def sentinel_error_handler(request: Request, exc: SentinelError):
    logger.error(f"[API] {exc.code.value}: {exc.message}", extra=exc.details)
    return JSONResponse(
        status_code=exc.http_status,
        content=exc.to_dict(),
    )


# CORS
config = get_config()
if config.security.allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.security.allowed_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )


# --- Router Mounting ---

v1_router = APIRouter(prefix="/v1")

@v1_router.get("/ping", dependencies=[Depends(verify_token)])
async def ping():
    return {"status": "ok"}

@v1_router.get("/status", dependencies=[Depends(verify_token)])
async def status():
    """
    Comprehensive status endpoint matching Swift EngineStatus structure.
    Returns scan state, AI status, and tool information.
    """
    from core.ai.ai_engine import AIEngine
    from core.toolkit.tools import get_installed_tools, TOOLS
    from core.base.config import get_config
    
    state = get_state()
    
    # Get scan state - ensure it's always present
    scan_state = state.scan_state if state.scan_state else {}
    scan_running = scan_state.get("status") == "running" if scan_state else False
    
    # Get AI status
    try:
        ai_engine = AIEngine.instance()
        ai_status = ai_engine.status()
    except Exception as e:
        logger.warning(f"[Status] Failed to get AI status: {e}")
        ai_status = None
    
    # Get tool status
    try:
        installed_tools = list(get_installed_tools().keys())
        all_tools = list(TOOLS.keys())
        missing_tools = [t for t in all_tools if t not in installed_tools]
        tools_status = {
            "installed": installed_tools,
            "missing": missing_tools,
            "count_installed": len(installed_tools),
            "count_total": len(all_tools)
        }
    except Exception as e:
        logger.warning(f"[Status] Failed to get tool status: {e}")
        tools_status = {
            "installed": [],
            "missing": [],
            "count_installed": 0,
            "count_total": 0
        }
    
    # Build response matching Swift EngineStatus structure
    # Ensure all expected fields are present, even if empty
    response = {
        "status": "ok",
        "scan_running": scan_running,
        "latest_target": scan_state.get("target") if scan_state else None,
        "ai": ai_status,
        "tools": tools_status,
        "scan_state": scan_state,
        "cancel_requested": state.cancel_requested.is_set() if state.cancel_requested else False
    }
    
    return response

@v1_router.get("/health", dependencies=[Depends(verify_token)])
async def health():
    """
    Readiness health endpoint.
    Returns "starting" during FastAPI lifespan startup, "ready" after all initialization completes.
    """
    boot_status = getattr(app.state, "boot_status", None)
    if not boot_status:
        return {"status": "unknown"}
    return {"status": boot_status.get("state", "unknown")}


# Import routers AFTER v1_router exists
from core.server.routers import h1_airtable_email_confirmation, h1_authenticated_resources, h1_module_collections  # noqa: E402
from core.server.routers import target_accounts  # noqa: E402
from core.server.routers import scans, ai, system, realtime, cortex, ghost, forge, verify, foundry, driver, derived_artifact, derived_artifact_one_use, val_derived_exemplar, val_derived_one_use_exemplar, h1_one_use_exemplar, h1_derived_exemplar, h1_derived_guided_capture, h1_initial_retirement, h1_owned_cleanup, h1_category_review, h1_signup_verification, h1_signup_acquisition, h1_provisioned_login, h1_signup_entry, h1_signup_readiness, h1_pending_signup_resume, h1_staged_submit_resume, h1_verified_signup_resume, h1_verified_identity_recheck, h1_signup_identity_shape, h1_doppler_workspace_setup, h1_doppler_workspace_cleanup, h1_doppler_owned_session_recovery, anonymous_one_use, h1_doppler_share_discovery, h1_doppler_share_trial, h1_doppler_share_effect  # noqa: E402

v1_router.include_router(scans.router)
v1_router.include_router(ai.router)
v1_router.include_router(system.router)
v1_router.include_router(ghost.router, prefix="/ghost")
v1_router.include_router(verify.router, prefix="/verify")
v1_router.include_router(foundry.router, prefix="/foundry")
v1_router.include_router(target_accounts.router, prefix="/foundry")
v1_router.include_router(derived_artifact.router, prefix="/foundry")
v1_router.include_router(derived_artifact_one_use.router, prefix="/foundry")
v1_router.include_router(val_derived_exemplar.router, prefix="/foundry")
v1_router.include_router(val_derived_one_use_exemplar.router, prefix="/foundry")
v1_router.include_router(h1_one_use_exemplar.router, prefix="/foundry")
v1_router.include_router(h1_derived_exemplar.router, prefix="/foundry")
v1_router.include_router(h1_derived_guided_capture.router, prefix="/foundry")
v1_router.include_router(h1_initial_retirement.router, prefix="/foundry")
v1_router.include_router(h1_owned_cleanup.router, prefix="/foundry")
v1_router.include_router(h1_category_review.router, prefix="/foundry")
v1_router.include_router(h1_signup_verification.router, prefix="/foundry")
v1_router.include_router(h1_airtable_email_confirmation.router, prefix="/foundry")
v1_router.include_router(h1_signup_acquisition.router, prefix="/foundry")
v1_router.include_router(h1_provisioned_login.router, prefix="/foundry")
v1_router.include_router(h1_authenticated_resources.router, prefix="/foundry")
v1_router.include_router(h1_module_collections.router, prefix="/foundry")
v1_router.include_router(h1_signup_entry.router, prefix="/foundry")
v1_router.include_router(h1_signup_readiness.router, prefix="/foundry")
v1_router.include_router(h1_pending_signup_resume.router, prefix="/foundry")
v1_router.include_router(h1_staged_submit_resume.router, prefix="/foundry")
v1_router.include_router(h1_verified_signup_resume.router, prefix="/foundry")
v1_router.include_router(h1_verified_identity_recheck.router, prefix="/foundry")
v1_router.include_router(h1_signup_identity_shape.router, prefix="/foundry")
v1_router.include_router(h1_doppler_workspace_setup.router, prefix="/foundry")
v1_router.include_router(h1_doppler_workspace_cleanup.router, prefix="/foundry")
v1_router.include_router(h1_doppler_owned_session_recovery.router, prefix="/foundry")
v1_router.include_router(anonymous_one_use.router, prefix="/foundry")
v1_router.include_router(h1_doppler_share_discovery.router, prefix="/foundry")
v1_router.include_router(h1_doppler_share_trial.router, prefix="/foundry")
v1_router.include_router(h1_doppler_share_effect.router, prefix="/foundry")
v1_router.include_router(driver.router, prefix="/driver")
v1_router.include_router(forge.router)

v1_router.include_router(cortex.router)
v1_router.include_router(realtime.sse_router, prefix="/events")


app.include_router(v1_router)

app.include_router(realtime.router)


# Root redirect
@app.get("/")
async def root():
    return {
        "message": "SentinelForge API is running",
        "docs": "/docs",
    }
