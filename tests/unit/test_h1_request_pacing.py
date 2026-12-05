"""The native H1 experiment shares one request clock across both accounts."""

from __future__ import annotations

import asyncio

import pytest

from core.bounty.h1_request_pacing import H1RequestPacer


def test_two_personas_share_the_same_request_interval():
    async def exercise():
        pacer = H1RequestPacer(minimum_interval_seconds=0.25)
        loop = asyncio.get_running_loop()

        async def send():
            await pacer.before_request()
            return loop.time()

        started = sorted(await asyncio.gather(send(), send(), send()))
        assert started[1] - started[0] >= 0.24
        assert started[2] - started[1] >= 0.24

    asyncio.run(exercise())


@pytest.mark.parametrize("invalid", [0, 0.199, 10.01, True, "0.25"])
def test_unreviewable_or_overfast_interval_is_refused(invalid):
    with pytest.raises(ValueError, match="interval is invalid"):
        H1RequestPacer(minimum_interval_seconds=invalid)
