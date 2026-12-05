"""Shared pacing for one reviewed HackerOne native experiment.

All persona sessions in an experiment use the same pacer. The interval is
measured between request starts, including identity and cleanup requests.
"""

from __future__ import annotations

import asyncio


class H1RequestPacer:
    def __init__(self, *, minimum_interval_seconds: float) -> None:
        if (
            type(minimum_interval_seconds) not in (int, float)
            or not 0.25 <= minimum_interval_seconds <= 10.0
        ):
            raise ValueError("HackerOne request interval is invalid")
        self._interval = float(minimum_interval_seconds)
        self._lock = asyncio.Lock()
        self._last_start: float | None = None

    async def before_request(self) -> None:
        """Reserve the next send slot across all personas in this experiment."""

        async with self._lock:
            loop = asyncio.get_running_loop()
            now = loop.time()
            if self._last_start is not None:
                remaining = self._last_start + self._interval - now
                if remaining > 0:
                    await asyncio.sleep(remaining)
            self._last_start = loop.time()


__all__ = ["H1RequestPacer"]
