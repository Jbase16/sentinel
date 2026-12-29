"""
core/foundry/driver_native.py — Phase 7-PF11: Ghost Native Driver (SND)

Implements the Foundry's Driver protocol (PF3) by proxying commands to the
Swift UI Execution Node over the WebSocket bridge.
This provides physical OS-level inputs in a native WKWebView, completely
bypassing CDP detection mechanisms.
"""
from __future__ import annotations

import asyncio
import logging
import re
import uuid
from typing import Any, Dict, Optional

from core.server.routers.driver import node_manager

logger = logging.getLogger(__name__)
_H1_RESEARCH_USERNAME = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
_RETAINED_REPLAY_COMMANDS = frozenset({
    "navigate", "click", "fill", "wait_for", "extract", "screenshot",
    "current_url", "scroll_into_view",
})


class GhostNativeDriver:
    """A Driver (PF3 protocol) backed by the Sentinel Native Driver (SND) Swift Node."""

    def __init__(self, session_id: str):
        self.session_id = session_id
        self._is_closed = False
        self._retained_for_persona = False
        self._pending_window_id: Optional[str] = None
        self._h1_research_username: Optional[str] = None

    @classmethod
    async def launch(
        cls, *, headless: bool = False, default_timeout_ms: int = 15000,
        user_agent: Optional[str] = None,
    ) -> "GhostNativeDriver":
        """Request the Swift UI to open a new GhostBrowser window."""
        session_id = str(uuid.uuid4())
        logger.info("[snd-driver] Requesting new native session %s", session_id)
        
        payload = {
            "request_id": str(uuid.uuid4()),
            "command": "launch",
            "session_id": session_id,
            "args": {
                "headless": headless,
                "user_agent": user_agent
            }
        }
        driver = cls(session_id=session_id)
        try:
            await node_manager.send_command(payload, timeout=5.0)
        except BaseException:
            # A window can exist even when its launch reply was lost. The
            # native close command checks this exact session before acting.
            try:
                await asyncio.shield(driver.close())
            except BaseException:
                logger.warning("[snd-driver] failed launch cleanup was interrupted")
            raise
        return driver

    @classmethod
    async def from_pending_window(
        cls, session_id: str, pending_window_id: str,
    ) -> "GhostNativeDriver":
        """Continue one already retained native session without launching a window."""

        if (
            not isinstance(session_id, str) or not session_id
            or not isinstance(pending_window_id, str)
            or re.fullmatch(r"[0-9a-f]{32}", pending_window_id) is None
        ):
            raise ValueError("pending native session binding is invalid")
        driver = cls(session_id)
        driver._pending_window_id = pending_window_id
        driver._retained_for_persona = True
        await driver._check_pending_session()
        return driver

    async def _check_pending_session(self) -> None:
        pending_window_id = self._pending_window_id
        if pending_window_id is None:
            raise RuntimeError("pending native window is unavailable")
        binding = await node_manager.send_command({
            "request_id": str(uuid.uuid4()),
            "command": "persona_session_binding",
            "session_id": self.session_id,
            "args": {"persona": pending_window_id},
        }, timeout=5.0)
        if (
            not isinstance(binding, dict)
            or binding.get("persona_id") != pending_window_id
            or binding.get("session_id") != self.session_id
        ):
            raise RuntimeError("retained native session binding changed")

    async def _send(self, command: str, args: Optional[Dict[str, Any]] = None, timeout: float = 30.0) -> Any:
        if self._is_closed:
            raise RuntimeError("Driver is closed")

        command_args = dict(args or {})
        if self._pending_window_id is not None and command in _RETAINED_REPLAY_COMMANDS:
            # Retention removes Swift's default browser pointer. Keep the
            # remaining reviewed recipe steps on this exact native session.
            await self._check_pending_session()
            command_args["persona"] = self._pending_window_id

        payload = {
            "request_id": str(uuid.uuid4()),
            "command": command,
            "session_id": self.session_id,
            "args": command_args,
        }
        return await node_manager.send_command(payload, timeout=timeout)

    # ── Driver protocol ──

    def set_h1_research_username(self, username: str) -> None:
        """Attach the reviewed researcher handle to main-frame navigations."""

        if not isinstance(username, str) or _H1_RESEARCH_USERNAME.fullmatch(username) is None:
            raise ValueError("HackerOne research username is invalid")
        self._h1_research_username = username

    async def navigate(self, url: str) -> None:
        args = {"url": url}
        if self._h1_research_username is not None:
            args["h1_research_username"] = self._h1_research_username
        await self._send("navigate", args, timeout=60.0)

    async def fill(self, selector: Dict[str, str], value: str) -> None:
        await self._send("fill", {"selector": selector, "value": value})

    async def click(self, selector: Dict[str, str]) -> None:
        await self._send("click", {"selector": selector})

    async def scroll_into_view(self, selector: Dict[str, str]) -> None:
        """Bring one reviewed button into view in the exact retained session."""

        if self._pending_window_id is None:
            raise RuntimeError("background scroll requires a retained native session")
        if (
            not isinstance(selector, dict)
            or set(selector) != {"by", "value"}
            or selector["by"] != "css"
            or not isinstance(selector["value"], str)
            or not 1 <= len(selector["value"].encode("utf-8")) <= 2048
            or any(ord(character) < 32 or ord(character) == 127
                   for character in selector["value"])
        ):
            raise ValueError("background scroll selector is invalid")
        result = await self._send(
            "scroll_into_view", {"selector": selector}, timeout=5.0,
        )
        if result != "ok":
            raise RuntimeError("background scroll was not confirmed")

    async def wait_for(self, selector: Dict[str, str], timeout_s: float) -> None:
        # We enforce the wait on the Swift side
        await self._send("wait_for", {"selector": selector, "timeout_s": timeout_s}, timeout=timeout_s + 5.0)

    async def extract(self, selector: Dict[str, str], mode: str) -> str:
        return await self._send("extract", {"selector": selector, "mode": mode})

    async def eval(self, js: str) -> Any:
        return await self._send("eval", {"js": js})

    async def screenshot(self) -> bytes:
        try:
            # Swift node should return base64 encoded png
            import base64
            b64 = await self._send("screenshot")
            return base64.b64decode(b64) if b64 else b64
        except Exception as e:
            logger.warning("[snd-driver] screenshot failed: %s", e)
            return b""

    async def current_url(self) -> str:
        return await self._send("current_url")

    async def h1_signup_readiness_snapshot(
        self, expected_page_url: str,
    ) -> Dict[str, Any]:
        """Read bounded page state from this exact native signup session."""

        result = await self._send(
            "h1_signup_readiness_snapshot", {"page_url": expected_page_url},
            timeout=5.0,
        )
        if not isinstance(result, dict):
            raise RuntimeError("native H1 signup readiness result unavailable")
        return result

    async def h1_page_resource_snapshot(
        self, expected_page_url: str,
    ) -> Dict[str, Any]:
        """Read bounded resource declarations from this exact native page."""

        result = await self._send(
            "h1_page_resource_snapshot", {"page_url": expected_page_url},
            timeout=10.0,
        )
        if not isinstance(result, dict):
            raise RuntimeError("native H1 page resource snapshot unavailable")
        return result

    async def h1_page_render_diagnostics(
        self, expected_page_url: str,
    ) -> Dict[str, Any]:
        """Read bounded load events and error categories, without page values."""

        result = await self._send(
            "h1_page_render_diagnostics", {"page_url": expected_page_url},
            timeout=10.0,
        )
        if not isinstance(result, dict):
            raise RuntimeError("native H1 page render diagnostics unavailable")
        return result

    async def start_krisp_signup_wire_diagnostic(self) -> None:
        result = await self._send("start_krisp_signup_wire_diagnostic", timeout=5.0)
        if result != {"hook_ready": True}:
            raise RuntimeError("Krisp signup wire diagnostic was not installed")

    async def krisp_signup_wire_snapshot(self) -> Dict[str, Any]:
        result = await self._send("krisp_signup_wire_snapshot", timeout=5.0)
        if not isinstance(result, dict):
            raise RuntimeError("Krisp signup wire snapshot is unavailable")
        return result

    # ── Recording ──
    
    async def start_recording(self) -> None:
        """Instructs the node to inject the recording hooks and stream events back."""
        await self._send("start_recording", timeout=10.0)

    async def restrict_to_origins(
        self, origins: list[str], *, lockdown_mode: bool = False,
        challenge_resource_profile: str | None = None,
        challenge_page_url: str | None = None,
        native_resource_manifest: dict[str, Any] | None = None,
        native_resource_manifest_digest: str | None = None,
    ) -> None:
        """Install WebKit resource rules before browser navigation."""
        if not origins:
            raise ValueError("at least one authorized origin is required")
        args = {"origins": origins, "lockdown_mode": lockdown_mode}
        if native_resource_manifest is not None or native_resource_manifest_digest is not None:
            from core.bounty.h1_native_resources import (
                native_resource_manifest_digest as manifest_digest,
                validate_native_resource_manifest,
            )
            if not lockdown_mode or len(origins) != 1:
                raise ValueError("native resources require single-origin lockdown")
            manifest = validate_native_resource_manifest(
                native_resource_manifest, target_origin=origins[0],
            )
            if manifest_digest(manifest) != native_resource_manifest_digest:
                raise ValueError("native resource manifest digest mismatch")
            args["native_resource_manifest"] = manifest
            args["native_resource_manifest_digest"] = native_resource_manifest_digest
        if challenge_resource_profile is not None:
            from core.foundry.h1_recaptcha_profile import (
                RECAPTCHA_V3_SIGNUP_PROFILE,
                valid_recaptcha_v3_page_url,
            )
            from core.foundry.krisp_stage_recipe import (
                AUTHORIZED_ORIGINS as KRISP_STAGE_AUTHORIZED_ORIGINS,
                CHALLENGE_RESOURCE_PROFILE,
            )
            if challenge_resource_profile == CHALLENGE_RESOURCE_PROFILE:
                if (
                    origins != list(KRISP_STAGE_AUTHORIZED_ORIGINS)
                    or not lockdown_mode
                    or challenge_page_url is not None
                ):
                    raise ValueError(
                        "challenge resource profile requires Krisp staging lockdown"
                    )
            elif challenge_resource_profile == RECAPTCHA_V3_SIGNUP_PROFILE:
                if (
                    not lockdown_mode
                    or len(origins) != 1
                    or not valid_recaptcha_v3_page_url(
                        challenge_page_url, origins[0],
                    )
                ):
                    raise ValueError(
                        "reCAPTCHA v3 signup profile requires one exact HTTPS page"
                    )
                args["challenge_page_url"] = challenge_page_url
            else:
                raise ValueError("unsupported challenge resource profile")
            args["challenge_resource_profile"] = challenge_resource_profile
        elif challenge_page_url is not None:
            raise ValueError("challenge page requires a resource profile")
        await self._send(
            "restrict_origins",
            args,
            timeout=10.0,
        )

    async def wait_for_close(self) -> None:
        """Wait until the node reports that the window has been closed."""
        # Wait indefinitely for the window to close
        await self._send("wait_for_close", timeout=86400.0)

    async def retain_for_persona(
        self, persona_id: str, *, pending_verification: bool = False,
    ) -> None:
        """Transfer a completed native window to the persona registry.

        The Swift execution node becomes the owner of the visible authenticated
        window.  The replay driver must not send a subsequent close command.
        """
        if not persona_id:
            raise ValueError("persona_id is required")
        if type(pending_verification) is not bool:
            raise ValueError("pending_verification must be a bool")
        args = {"persona_id": persona_id}
        if pending_verification:
            args["pending_verification"] = True
        await self._send(
            "retain_for_persona", args, timeout=3.0,
        )
        self._retained_for_persona = True
        if pending_verification:
            self._pending_window_id = persona_id

    # ── lifecycle ──

    async def close(self) -> None:
        if self._is_closed or self._retained_for_persona:
            return
        try:
            await self._send("close", timeout=3.0)
        except Exception as e:
            logger.warning("[snd-driver] close failed: %s", e)
        finally:
            self._is_closed = True
