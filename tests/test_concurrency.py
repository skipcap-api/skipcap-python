"""Parallel calls: no cap, and every call gets the answer of its own task."""

import asyncio
import json
import re
import threading
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor

import httpx2
import pytest

from skipcap import AsyncSkipCap, SkipCap, Solution

from .conftest import API_KEY

HOLD = 10.0


class EchoAPI:
    """Mocked API: the answer of each task is made from its question.

    POST /api/solve is held until ``expected`` solve requests are in flight at
    once, so the test proves that the calls run in parallel. Questions with an
    even number get 504 first and are answered by GET /api/result?wait.
    """

    def __init__(self, expected: int) -> None:
        self.expected = expected
        self.lock = threading.Lock()
        self.keys: list[str] = []
        self.results: list[str] = []
        self.arrived = threading.Barrier(expected, timeout=HOLD)
        self.async_arrived: asyncio.Event | None = None

    def _record(self, request: httpx2.Request) -> tuple[str, int]:
        text = json.loads(request.content)["text"]
        with self.lock:
            self.keys.append(request.headers["Idempotency-Key"])
            count = len(self.keys)
        return text, count

    @staticmethod
    def _answer(request: httpx2.Request, text: str) -> httpx2.Response:
        task_id = f"task_{text}"
        if int(text.removeprefix("q")) % 2 == 0:
            return httpx2.Response(
                504,
                json={
                    "task_id": task_id,
                    "error": {"code": "solve_timeout", "message": "not yet"},
                },
            )
        return httpx2.Response(
            200, json={"task_id": task_id, "status": "completed", "answer": f"a:{text}"}
        )

    def _result(self, request: httpx2.Request) -> httpx2.Response:
        task_id = request.url.params["task_id"]
        assert request.url.params["wait"]
        with self.lock:
            self.results.append(task_id)
        text = task_id.removeprefix("task_")
        return httpx2.Response(
            200, json={"task_id": task_id, "status": "completed", "answer": f"a:{text}"}
        )

    def sync(self, request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/api/result":
            return self._result(request)
        text, _ = self._record(request)
        self.arrived.wait()
        return self._answer(request, text)

    async def asynchronous(self, request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/api/result":
            return self._result(request)
        if self.async_arrived is None:
            self.async_arrived = asyncio.Event()
        text, count = self._record(request)
        if count == self.expected:
            self.async_arrived.set()
        await asyncio.wait_for(self.async_arrived.wait(), HOLD)
        return self._answer(request, text)

    def check(self, solutions: Sequence[object]) -> None:
        answers = [s.answer for s in solutions if isinstance(s, Solution)]
        assert answers == [f"a:q{i}" for i in range(self.expected)]
        ids = [s.task_id for s in solutions if isinstance(s, Solution)]
        assert ids == [f"task_q{i}" for i in range(self.expected)]
        assert len(self.keys) == self.expected
        assert len(set(self.keys)) == self.expected
        assert sorted(self.results) == sorted(
            f"task_q{i}" for i in range(0, self.expected, 2)
        )


@pytest.mark.parametrize("key", [API_KEY, "k"], ids=["key", "short-key"])
@pytest.mark.parametrize("count", [100, 200])
def test_async_calls_run_in_parallel(count: int, key: str) -> None:
    api = EchoAPI(count)

    async def main() -> list[object]:
        http = httpx2.AsyncClient(transport=httpx2.MockTransport(api.asynchronous))
        async with AsyncSkipCap(key, http_client=http) as client:
            calls = [client.text(f"q{i}") for i in range(count)]
            return list(await asyncio.gather(*calls))

    api.check(asyncio.run(main()))


@pytest.mark.parametrize("key", [API_KEY, "k"], ids=["key", "short-key"])
@pytest.mark.parametrize("count", [100, 200])
def test_threads_share_one_client(count: int, key: str) -> None:
    api = EchoAPI(count)
    http = httpx2.Client(transport=httpx2.MockTransport(api.sync))
    with SkipCap(key, http_client=http) as client:
        with ThreadPoolExecutor(count) as pool:
            solutions = list(pool.map(lambda i: client.text(f"q{i}"), range(count)))
    api.check(solutions)


class HoldingServer:
    """A real HTTP server on 127.0.0.1 that answers only when ``expected``
    requests are open at once, so a client with a connection cap below that
    number fails instead of passing."""

    def __init__(self, expected: int) -> None:
        self.expected = expected
        self.open = 0
        self.peak = 0
        self.loop = asyncio.new_event_loop()
        self.ready = threading.Event()
        self.port = 0
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.all_open = asyncio.Event()
        server = self.loop.run_until_complete(
            asyncio.start_server(self._handle, "127.0.0.1", 0, backlog=1024)
        )
        self.port = server.sockets[0].getsockname()[1]
        self.ready.set()
        self.loop.run_forever()
        server.close()

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        length = re.search(rb"(?i)content-length: *(\d+)", head)
        body = json.loads(
            await reader.readexactly(int(length.group(1)) if length else 0)
        )
        self.open += 1
        self.peak = max(self.peak, self.open)
        if self.open >= self.expected:
            self.all_open.set()
        try:
            await asyncio.wait_for(self.all_open.wait(), HOLD)
        except TimeoutError:
            writer.close()
            return
        text = body["text"]
        payload = json.dumps(
            {"task_id": f"task_{text}", "status": "completed", "answer": f"a:{text}"}
        ).encode()
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n%s"
            % (len(payload), payload)
        )
        await writer.drain()
        writer.close()

    def __enter__(self) -> "HoldingServer":
        self.thread.start()
        self.ready.wait(HOLD)
        return self

    def __exit__(self, *_: object) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(HOLD)


@pytest.fixture
def no_proxy_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    yield


COUNT = 200


@pytest.mark.usefixtures("no_proxy_env")
def test_own_async_pool_has_no_cap() -> None:
    with HoldingServer(COUNT) as server:

        async def main() -> list[object]:
            base_url = f"http://127.0.0.1:{server.port}"
            async with AsyncSkipCap(API_KEY, base_url=base_url, attempts=1) as client:
                calls = [client.text(f"q{i}") for i in range(COUNT)]
                return list(await asyncio.gather(*calls))

        solutions = asyncio.run(main())
    assert server.peak == COUNT
    assert [s.answer for s in solutions if isinstance(s, Solution)] == [
        f"a:q{i}" for i in range(COUNT)
    ]


@pytest.mark.usefixtures("no_proxy_env")
def test_own_sync_pool_has_no_cap() -> None:
    with HoldingServer(COUNT) as server:
        base_url = f"http://127.0.0.1:{server.port}"
        with SkipCap(API_KEY, base_url=base_url, attempts=1) as client:
            with ThreadPoolExecutor(COUNT) as pool:
                solutions = list(pool.map(lambda i: client.text(f"q{i}"), range(COUNT)))
    assert server.peak == COUNT
    assert [s.answer for s in solutions] == [f"a:q{i}" for i in range(COUNT)]
