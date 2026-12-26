import asyncio
import inspect
import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import TypedDict, Unpack

import httpx2
import pytest

from skipcap import AsyncSkipCap, SkipCap, Timeouts

API_KEY = "sk_test_9f8e7d6c5b4a_secret"


class Site(TypedDict):
    site_key: str
    page_url: str


RECAPTCHA_SITE: Site = {
    "site_key": "6Le-test-key",
    "page_url": "https://example.com/login",
}
TURNSTILE_SITE: Site = {
    "site_key": "0x4AAAAAAAtest",
    "page_url": "https://example.com/",
}
TASK_ID = "task_01HTESTTASK"

Handler = Callable[[httpx2.Request], httpx2.Response]
Item = httpx2.Response | Exception | Handler


def reply(
    status: int = 200,
    body: object = None,
    *,
    text: str | None = None,
    headers: dict[str, str] | None = None,
) -> httpx2.Response:
    headers = {
        "X-Request-ID": "req_0123456789abcdef0123456789abcdef",
        **(headers or {}),
    }
    if text is not None:
        return httpx2.Response(status, text=text, headers=headers)
    return httpx2.Response(status, json=body, headers=headers)


def completed(answer: str = "ANSWER", **metadata: object) -> httpx2.Response:
    body: dict[str, object] = {
        "task_id": TASK_ID,
        "status": "completed",
        "answer": answer,
        "metadata": {"solve_time_ms": 210, **metadata},
        "billing": {"charged": True},
    }
    return reply(200, body)


def failed(reason: str, task_id: str = TASK_ID) -> httpx2.Response:
    return reply(
        200,
        {
            "task_id": task_id,
            "status": "failed",
            "error": {"code": "solver_error", "message": reason},
        },
    )


def processing() -> httpx2.Response:
    return reply(200, {"task_id": TASK_ID, "status": "processing"})


def error(status: int, code: str, **extra: object) -> httpx2.Response:
    return reply(
        status, {"error": {"code": code, "message": f"{code} message"}, **extra}
    )


def solve_timeout() -> httpx2.Response:
    return error(504, "solve_timeout", task_id=TASK_ID)


def _server_wait(request: httpx2.Request, response: httpx2.Response) -> float:
    """Seconds the real API would have spent before this answer."""
    if response.status_code == 504 and request.url.path == "/api/solve":
        return 60.0
    wait = request.url.params.get("wait")
    if wait and b'"processing"' in response.content:
        return float(wait)
    return 0.0


@dataclass
class Server:
    """Answers the requests in order with the given items."""

    items: list[Item]
    requests: list[httpx2.Request] = field(default_factory=list)
    clock: "FakeClock | None" = None

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        if not self.items:
            raise AssertionError(f"unexpected request {request.method} {request.url}")
        item = self.items.pop(0)
        if isinstance(item, httpx2.Response):
            response = item
        elif isinstance(item, Exception):
            raise item
        else:
            response = item(request)
        if self.clock is not None:
            self.clock.now += _server_wait(request, response)
        return response

    def paths(self) -> list[str]:
        return [f"{r.method} {r.url.path}" for r in self.requests]

    def bodies(self) -> list[dict[str, object]]:
        return [json.loads(r.content) for r in self.requests if r.content]


def serve(*items: Item) -> Server:
    return Server(list(items))


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds

    async def async_sleep(self, seconds: float) -> None:
        self.sleep(seconds)


Client = SkipCap | AsyncSkipCap
Action = Callable[[Client], object]


class Options(TypedDict, total=False):
    timeouts: Timeouts
    attempts: int
    idempotency: bool


class Runner:
    """Runs the same action on SkipCap or on AsyncSkipCap."""

    def __init__(self, mode: str, clock: FakeClock) -> None:
        self.mode = mode
        self.clock = clock

    def __call__(
        self, server: Server, action: Action, **options: Unpack[Options]
    ) -> object:
        server.clock = self.clock
        transport = httpx2.MockTransport(server)
        if self.mode == "sync":
            http = httpx2.Client(transport=transport)
            with SkipCap(API_KEY, http_client=http, **options) as client:
                client._clock = self.clock
                client._sleep = self.clock.sleep
                return action(client)

        async def run() -> object:
            http = httpx2.AsyncClient(transport=transport)
            async with AsyncSkipCap(API_KEY, http_client=http, **options) as client:
                client._clock = self.clock
                client._sleep = self.clock.async_sleep
                value = action(client)
                return await value if inspect.isawaitable(value) else value

        return asyncio.run(run())


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture(params=["sync", "async"])
def run(request: pytest.FixtureRequest, clock: FakeClock) -> Iterator[Runner]:
    yield Runner(request.param, clock)
