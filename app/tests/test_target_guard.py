import asyncio
import time
import unittest
from unittest import mock

import httpx

from footprint.engine import net
from footprint.engine.net import TargetBlocked, TargetGuard


class Body(httpx.AsyncByteStream):
    """Corpo em streaming, como o do transporte real (o httpx fecha-o depois de o ler)."""

    async def __aiter__(self):
        yield b"ok"


class Inner(httpx.AsyncBaseTransport):
    """Transporte falso: regista quando cada pedido começa e quantos estão abertos ao mesmo tempo."""

    def __init__(self, fail_after: int | None = None, delay: float = 0.02) -> None:
        self.calls: list[tuple[str, float]] = []
        self.open = self.peak = 0
        self.fail_after = fail_after
        self.delay = delay

    async def handle_async_request(self, request):
        self.calls.append((request.url.host, time.monotonic()))
        self.open += 1
        self.peak = max(self.peak, self.open)
        try:
            await asyncio.sleep(self.delay)
            if self.fail_after is not None and len(self.calls) > self.fail_after:
                raise httpx.ReadTimeout("sem resposta", request=request)
            return httpx.Response(200, stream=Body())
        finally:
            self.open -= 1


def run(coro):
    return asyncio.run(coro)


class TargetGuardTest(unittest.TestCase):
    def test_paces_and_limits_target_requests(self):
        inner = Inner(delay=0.05)
        guard = TargetGuard("exemplo.pt", pace=True, inner=inner)

        async def go():
            async with httpx.AsyncClient(transport=guard) as c:
                await asyncio.gather(*(c.get(f"https://www.exemplo.pt/{i}") for i in range(5)))

        with mock.patch.object(net, "TARGET_MIN_INTERVAL", 0.05):
            run(go())
        starts = [t for _h, t in inner.calls]
        gaps = [b - a for a, b in zip(starts, starts[1:])]
        self.assertTrue(all(g >= 0.045 for g in gaps), gaps)
        self.assertLessEqual(inner.peak, net.TARGET_MAX_CONNECTIONS)

    def test_other_hosts_are_not_paced(self):
        inner = Inner(delay=0.05)
        guard = TargetGuard("exemplo.pt", pace=True, inner=inner)

        async def go():
            async with httpx.AsyncClient(transport=guard) as c:
                await asyncio.gather(*(c.get(f"https://rdap.org/{i}") for i in range(5)))

        run(go())
        self.assertEqual(inner.peak, 5)

    def test_rajada_does_not_pace(self):
        inner = Inner(delay=0.05)
        guard = TargetGuard("exemplo.pt", pace=False, inner=inner)

        async def go():
            async with httpx.AsyncClient(transport=guard) as c:
                await asyncio.gather(*(c.get(f"https://exemplo.pt/{i}") for i in range(4)))

        run(go())
        self.assertEqual(inner.peak, 4)

    def test_detects_block_and_stops_touching_the_site(self):
        inner = Inner(fail_after=1, delay=0)
        guard = TargetGuard("exemplo.pt", pace=False, inner=inner)

        async def go():
            async with httpx.AsyncClient(transport=guard) as c:
                await c.get("https://exemplo.pt/")                       # respondeu
                for _ in range(2):
                    with self.assertRaises(httpx.ReadTimeout):
                        await c.get("https://exemplo.pt/x")
                with self.assertRaises(TargetBlocked):
                    await c.get("https://exemplo.pt/y")
                self.assertIsInstance(TargetBlocked("x"), httpx.HTTPError)   # os módulos já apanham HTTPError

        run(go())
        self.assertIsNotNone(guard.blocked_at)
        self.assertEqual(len(inner.calls), 3)                                # o último pedido não saiu

    def test_site_down_from_the_start_is_not_a_block(self):
        inner = Inner(fail_after=0, delay=0)
        guard = TargetGuard("exemplo.pt", pace=False, inner=inner)

        async def go():
            async with httpx.AsyncClient(transport=guard) as c:
                for _ in range(3):
                    with self.assertRaises(httpx.ReadTimeout):
                        await c.get("https://exemplo.pt/")

        run(go())
        self.assertIsNone(guard.blocked_at)


if __name__ == "__main__":
    unittest.main()
