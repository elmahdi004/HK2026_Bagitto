"""PoW sliding window: 6 bits normally, 8 bits above 20 000 events/second."""

from __future__ import annotations

import asyncio
import time

from app.ingest import PowWindow
from app.config import POW_HIGH_BITS, POW_LOW_BITS


def test_thresholds():
    assert POW_LOW_BITS == 6
    assert POW_HIGH_BITS == 8
    assert PowWindow.required_for(0) == 6
    assert PowWindow.required_for(20_000) == 6
    assert PowWindow.required_for(20_001) == 8
    assert PowWindow.required_for(500_000) == 8


def test_window_accumulates_and_escalates():
    async def scenario():
        window = PowWindow()
        first = await window.register(15_000)
        second = await window.register(6_000)
        return window, first, second

    window, first, second = asyncio.run(scenario())
    assert first == 6
    assert second == 8
    assert window.total == 21_000


def test_window_decays_after_one_second():
    async def scenario():
        window = PowWindow()
        await window.register(25_000)
        high = await window.decay() or window.total
        time.sleep(1.1)
        await window.decay()
        return window.total, high

    total, high = asyncio.run(scenario())
    assert high == 25_000
    assert total == 0


def test_zero_count_registration_does_not_escalate():
    async def scenario():
        window = PowWindow()
        required = await window.register(0)
        return window.total, required

    total, required = asyncio.run(scenario())
    assert total == 0
    assert required == 6
