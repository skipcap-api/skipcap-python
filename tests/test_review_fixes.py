"""Rules fixed after the review of the SDKs (C1-C15, P1-P3)."""

import asyncio
import math
import time
from collections.abc import Callable
from pathlib import Path

import anyio
import httpx2
import pytest

import skipcap._client
from skipcap import (
    APIError,
    AsyncSkipCap,
    DeadlineExceededError,
    GridTask,
    ImageTask,
    InvalidRequestError,
    QuotaExceededError,
    RateLimitError,
    ServerError,
    SkipCap,
    Solution,
    TaskFailedError,
    TaskProxy,
    TextTask,
    Timeouts,
    TurnstileTask,
    codes,
    errors,
)

from .conftest import (
    API_KEY,
    TASK_ID,
    FakeClock,
    Runner,
    completed,
    error,
    failed,
    processing,
    reply,
    serve,
)
from .conftest import (
    TURNSTILE_SITE as SITE,
)

PROXY = TaskProxy(
    type="http",
    host="203.0.113.7",
    port=8080,
    login="login-user",
    password="hunter2-pass",
)
PROXY_URL = "http://login-user:hunter2-pass@203.0.113.7:8080"


def limited(
    retry_after: str | None = None, code: str = codes.ERROR_RATE_LIMIT
) -> httpx2.Response:
    response = error(429, code)
    if retry_after is not None:
        response.headers["Retry-After"] = retry_after
    return response


def late(
    clock: FakeClock, seconds: float, answer: httpx2.Response
) -> Callable[[httpx2.Request], httpx2.Response]:
    """An answer that comes ``seconds`` after the request."""

    def handler(request: httpx2.Request) -> httpx2.Response:
        clock.now += seconds
        return answer

    return handler


def timeout_of(request: httpx2.Request) -> float:
    return float(request.extensions["timeout"]["read"])


# C1
@pytest.mark.parametrize(
    ("answer", "interval", "sleeps"),
    [
        (lambda: limited("20"), 5, [20.0, 20.0, 20.0]),
        (lambda: limited(), 5, [15.0, 15.0, 15.0]),
        (lambda: limited("3"), 30, [3.0, 3.0, 30.0]),
    ],
    ids=["retry-after", "rate-limit", "interval-longer"],
)
def test_poll_after_exhausted_retries_waits_for_the_longer_pause(
    run: Runner,
    answer: Callable[[], httpx2.Response],
    interval: float,
    sleeps: list[float],
) -> None:
    server = serve(answer(), answer(), answer(), completed("tok"))
    solution = run(server, lambda c: c.wait(TASK_ID, interval=interval))
    assert isinstance(solution, Solution)
    assert run.clock.sleeps == sleeps


def test_poll_pause_past_the_deadline(run: Runner) -> None:
    server = serve(limited("20"), limited("20"), limited("20"))
    with pytest.raises(DeadlineExceededError) as info:
        run(server, lambda c: c.wait(TASK_ID, interval=5, deadline=50))
    assert isinstance(info.value.__cause__, RateLimitError)
    assert run.clock.sleeps == [20.0, 20.0]


# C2 is pinned by test_long_wait.py::test_resend_pause_past_the_deadline.


# C3
@pytest.mark.parametrize(
    ("answer", "kind"),
    [
        (lambda: error(429, "some_other_limit"), APIError),
        (lambda: reply(429, text="<html>Too Many</html>"), APIError),
        (lambda: error(429, codes.QUOTA_EXCEEDED), QuotaExceededError),
        (lambda: error(503, codes.IDEMPOTENCY_CONFLICT), ServerError),
        (lambda: error(500, codes.INVALID_JSON), ServerError),
        (lambda: error(409, codes.IDEMPOTENCY_CONFLICT), InvalidRequestError),
        (lambda: error(409, "other_conflict"), APIError),
    ],
    ids=[
        "429-other",
        "429-no-code",
        "429-quota",
        "503-conflict",
        "500-coded",
        "409-conflict",
        "409-other",
    ],
)
def test_error_type_needs_status_and_code(
    run: Runner, answer: Callable[[], httpx2.Response], kind: type[APIError]
) -> None:
    server = serve(answer())
    with pytest.raises(APIError) as info:
        run(server, lambda c: c.text("2 + 2"), idempotency=False)
    assert type(info.value) is kind
    assert len(server.requests) == 1


# C4
def test_idempotency_unavailable_needs_a_key(run: Runner) -> None:
    server = serve(error(503, codes.IDEMPOTENCY_UNAVAILABLE))
    with pytest.raises(ServerError):
        run(server, lambda c: c.text("2 + 2"), idempotency=False)
    assert len(server.requests) == 1


# C5
def test_wait_fits_the_request_timeout_on_every_request(run: Runner) -> None:
    server = serve(error(500, codes.INTERNAL_ERROR), processing(), completed("tok"))
    run(server, lambda c: c.wait(TASK_ID), timeouts=Timeouts(long_request=20))
    assert [r.url.params["wait"] for r in server.requests] == ["15", "15", "15"]
    assert {timeout_of(r) for r in server.requests} == {20.0}


def test_wait_fits_the_remaining_deadline(run: Runner) -> None:
    server = serve(completed("tok"))
    run(server, lambda c: c.wait(TASK_ID, deadline=30.4))
    assert server.requests[0].url.params["wait"] == "30"
    assert timeout_of(server.requests[0]) == pytest.approx(35.4)


def test_no_request_with_less_than_a_second_left(run: Runner) -> None:
    server = serve()
    with pytest.raises(DeadlineExceededError):
        run(server, lambda c: c.wait(TASK_ID, deadline=0.5))
    assert server.requests == []


# C6
@pytest.mark.parametrize("interval", [None, 5.0], ids=["long", "interval"])
def test_429_without_code_keeps_waiting(run: Runner, interval: float | None) -> None:
    gateway = [reply(429, text="<html>Too Many</html>") for _ in range(3)]
    server = serve(*gateway, completed("tok"))
    solution = run(server, lambda c: c.wait(TASK_ID, interval=interval))
    assert isinstance(solution, Solution)


# C7, C14
@pytest.mark.parametrize(
    "fields",
    [
        {"long_request": 9.9},
        {"connect": math.nan},
        {"request": math.inf},
        {"request": 0},
        {"image_deadline": -1},
        {"token_deadline": math.inf},
    ],
)
def test_timeouts_are_checked(fields: dict[str, float]) -> None:
    with pytest.raises(ValueError):
        Timeouts(**fields)


def test_timeouts_limits_that_are_allowed() -> None:
    Timeouts(long_request=10, image_deadline=0)


@pytest.mark.parametrize(
    "action",
    [
        lambda c: c.text("2 + 2", deadline=math.nan),
        lambda c: c.text("2 + 2", deadline=math.inf),
        lambda c: c.text("2 + 2", deadline=-1),
        lambda c: c.wait(TASK_ID, interval=math.inf),
        lambda c: c.wait(TASK_ID, interval=0),
        lambda c: c.wait(TASK_ID, deadline=math.nan),
        lambda c: c.with_options(attempts=0),
    ],
)
def test_bad_durations_fail_before_any_request(
    run: Runner, action: Callable[[object], object]
) -> None:
    server = serve()
    with pytest.raises(ValueError):
        run(server, action)
    assert server.requests == []


# C8, P3
@pytest.mark.parametrize(
    ("answer", "pause"),
    [
        (lambda: limited("-3"), 0.0),
        (lambda: limited("soon"), 15.0),
        (lambda: limited("nan"), 15.0),
        (lambda: limited("Wed, 21 Oct 2015 07:28:00 GMT"), 15.0),
    ],
    ids=["negative", "word", "nan", "date"],
)
def test_retry_after_values(
    run: Runner, answer: Callable[[], httpx2.Response], pause: float
) -> None:
    run(serve(answer(), completed("tok")), lambda c: c.result(TASK_ID))
    assert run.clock.sleeps == [pause]


def test_negative_retry_after_on_5xx(run: Runner) -> None:
    busy = error(503, codes.NO_SLOT_AVAILABLE)
    busy.headers["Retry-After"] = "-1"
    run(serve(busy, completed("tok")), lambda c: c.text("2 + 2"))
    assert run.clock.sleeps == [0.0]


# C9
def chain(error: BaseException | None) -> list[BaseException]:
    found = []
    while error is not None:
        found.append(error)
        error = error.__cause__ or error.__context__
    return found


def test_echoed_secrets_are_redacted(run: Runner) -> None:
    echo = reply(
        422,
        {
            "error": {"code": codes.INVALID_PROXY, "message": f"bad proxy {PROXY_URL}"},
            "detail": [f"Bearer {API_KEY}"],
            "proxy": {"login": "login-user", "password": "hunter2-pass"},
        },
    )
    with pytest.raises(InvalidRequestError) as info:
        run(serve(echo), lambda c: c.turnstile(**SITE, task_proxy=PROXY))
    text = f"{info.value} {info.value!r} {info.value.message} {info.value.body}"
    assert "hunter2" not in text and "login-user" not in text and API_KEY not in text
    assert "[redacted]" in info.value.message
    assert info.value.body == {
        "error": {
            "code": codes.INVALID_PROXY,
            "message": "bad proxy http://[redacted]@203.0.113.7:8080",
        },
        "detail": ["Bearer [redacted]"],
        "proxy": {"login": "[redacted]", "password": "[redacted]"},
    }


def test_proxy_unreachable_hides_the_proxy_and_is_not_sent_again(run: Runner) -> None:
    unreachable = reply(
        200,
        {
            "task_id": TASK_ID,
            "status": "failed",
            "error": {
                "code": codes.PROXY_UNREACHABLE,
                "message": f"ERROR_BAD_PROXY {PROXY_URL}",
            },
        },
    )
    server = serve(unreachable, completed("token"))
    with pytest.raises(TaskFailedError) as info:
        run(
            server,
            lambda c: c.recaptcha_v2(
                site_key="6Le-test", page_url="https://example.com/", task_proxy=PROXY
            ),
        )
    assert info.value.code == codes.PROXY_UNREACHABLE
    text = f"{info.value} {info.value!r}"
    assert "hunter2" not in text and "login-user" not in text
    assert len(server.requests) == 1


@pytest.mark.parametrize(
    ("password", "hidden"), [("пароль12", True), ("пароль1", False)]
)
def test_secrets_are_counted_in_code_points(
    run: Runner, password: str, hidden: bool
) -> None:
    # "пароль1" is 7 code points but 13 bytes in UTF-8: too short to hide.
    echo = reply(
        422,
        {"error": {"code": codes.INVALID_PROXY, "message": "bad пароль12 and пароль1"}},
    )
    proxy = TaskProxy(
        type="http", host="203.0.113.7", port=8080, login="логин", password=password
    )
    with pytest.raises(InvalidRequestError) as info:
        run(serve(echo), lambda c: c.turnstile(**SITE, task_proxy=proxy))
    assert ("пароль12 " not in info.value.message) is hidden


def test_unexpected_success_drops_the_answer(run: Runner) -> None:
    odd = reply(200, {"task_id": TASK_ID, "status": "strange", "answer": "03AF-token"})
    with pytest.raises(APIError) as info:
        run(serve(odd), lambda c: c.text("2 + 2"))
    assert info.value.message == "unexpected response"
    assert info.value.body == {"task_id": TASK_ID, "status": "strange"}


@pytest.mark.parametrize(
    "transport_error",
    [lambda: httpx2.ConnectError("refused"), lambda: httpx2.ReadTimeout("slow")],
    ids=["connect", "timeout"],
)
def test_transport_errors_are_not_attached(
    run: Runner, transport_error: Callable[[], Exception]
) -> None:
    server = serve(*[transport_error() for _ in range(3)])
    with pytest.raises(errors.ConnectionError) as info:
        run(server, lambda c: c.result(TASK_ID))
    assert not any(isinstance(e, httpx2.HTTPError) for e in chain(info.value))


def test_reprs_hold_no_secrets(run: Runner) -> None:
    client = SkipCap(
        API_KEY, http_client=httpx2.Client(transport=httpx2.MockTransport(serve()))
    )
    view = client.with_options(attempts=1)
    task = TurnstileTask(**SITE, task_proxy=PROXY)
    image = ImageTask(image=b"\x89PNG-bytes")
    text = " ".join(repr(x) for x in (client, view, vars(client), task, image))
    assert API_KEY not in text and "hunter2" not in text and "PNG-bytes" not in text
    with pytest.raises(APIError) as info:
        run(
            serve(reply(500, text="raw body text")),
            lambda c: c.text("2 + 2"),
            idempotency=False,
        )
    assert "raw body text" not in f"{info.value} {info.value!r}"


# C10
def test_deadline_covers_reading_the_image(
    run: Runner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "captcha.png"
    path.write_bytes(b"\x89PNG")
    read = Path.read_bytes

    def slow_read(self: Path) -> bytes:
        run.clock.now += 100
        return read(self)

    monkeypatch.setattr(Path, "read_bytes", slow_read)
    server = serve()
    with pytest.raises(DeadlineExceededError):
        run(server, lambda c: c.image(image_path=path))
    assert server.requests == []


def test_async_image_read_is_cancelled_at_the_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "captcha.png"
    path.write_bytes(b"\x89PNG")

    def stuck(self: Path) -> bytes:
        time.sleep(0.5)
        return b""

    monkeypatch.setattr(Path, "read_bytes", stuck)
    server = serve()

    async def main() -> None:
        http = httpx2.AsyncClient(transport=httpx2.MockTransport(server))
        async with AsyncSkipCap(API_KEY, http_client=http) as client:
            await client.image(image_path=path, deadline=0.1)

    started = time.monotonic()
    with pytest.raises(DeadlineExceededError):
        asyncio.run(main())
    assert time.monotonic() - started < 0.45
    assert server.requests == []


# C11
def test_message_without_code_is_kept(run: Runner) -> None:
    server = serve(reply(400, {"error": {"message": "the request is not valid"}}))
    with pytest.raises(InvalidRequestError) as info:
        run(server, lambda c: c.text("2 + 2"))
    assert info.value.code is None
    assert info.value.message == "the request is not valid"


# C12
def test_answer_at_the_deadline_is_returned(run: Runner) -> None:
    server = serve(late(run.clock, 40, completed("tok")))
    solution = run(server, lambda c: c.wait(TASK_ID, deadline=30))
    assert isinstance(solution, Solution)


def test_temporary_failure_after_the_deadline(run: Runner) -> None:
    server = serve(late(run.clock, 40, error(500, codes.INTERNAL_ERROR)))
    with pytest.raises(DeadlineExceededError) as info:
        run(server, lambda c: c.wait(TASK_ID, deadline=30))
    assert isinstance(info.value.__cause__, ServerError)


@pytest.mark.parametrize(
    ("answer", "kind"),
    [
        (lambda: error(401, codes.INVALID_API_KEY), errors.AuthenticationError),
        (lambda: error(403, "forbidden"), APIError),
        (lambda: error(404, codes.TASK_NOT_FOUND), errors.NotFoundError),
        (lambda: error(422, codes.INVALID_IMAGE), InvalidRequestError),
        (lambda: error(409, codes.IDEMPOTENCY_CONFLICT), InvalidRequestError),
        (lambda: error(429, codes.QUOTA_EXCEEDED), QuotaExceededError),
        (lambda: failed(codes.ERROR_BAD_PROXY), TaskFailedError),
    ],
    ids=["401", "403", "404", "422", "409", "quota", "failed"],
)
@pytest.mark.parametrize("where", ["solve", "wait"])
def test_final_error_after_the_deadline_keeps_its_type(
    run: Runner,
    answer: Callable[[], httpx2.Response],
    kind: type[Exception],
    where: str,
) -> None:
    server = serve(late(run.clock, 100, answer()))
    with pytest.raises(kind) as info:
        if where == "solve":
            run(server, lambda c: c.text("2 + 2", deadline=30))
        else:
            run(server, lambda c: c.wait(TASK_ID, deadline=30))
    assert not isinstance(info.value, DeadlineExceededError)


def test_timeout_of_the_last_retry_is_deadline(run: Runner) -> None:
    def slow(request: httpx2.Request) -> httpx2.Response:
        run.clock.now += 80
        raise httpx2.ReadTimeout("slow")

    server = serve(slow)
    with pytest.raises(DeadlineExceededError) as info:
        run(server, lambda c: c.text("2 + 2"))
    assert isinstance(info.value.__cause__, errors.TimeoutError)


# C13
def test_own_clients_do_not_follow_redirects() -> None:
    assert skipcap._client._new_http_client().follow_redirects is False
    assert skipcap._client._new_async_http_client().follow_redirects is False


def test_redirect_is_an_error(run: Runner) -> None:
    moved = reply(302, text="", headers={"Location": "https://example.com/"})
    server = serve(moved)
    with pytest.raises(APIError) as info:
        run(server, lambda c: c.text("2 + 2"))
    assert info.value.status == 302
    assert len(server.requests) == 1


# C15
@pytest.mark.parametrize("interval", [None, 5.0], ids=["long", "interval"])
def test_processing_without_task_id(run: Runner, interval: float | None) -> None:
    server = serve(reply(200, {"status": "processing"}), completed("tok"))
    solution = run(server, lambda c: c.wait(TASK_ID, interval=interval))
    assert isinstance(solution, Solution)
    assert (
        run(serve(reply(200, {"status": "processing"})), lambda c: c.result(TASK_ID))
        is None
    )


def test_completed_without_task_id_is_unexpected(run: Runner) -> None:
    server = serve(reply(200, {"status": "completed", "answer": "tok"}))
    with pytest.raises(APIError) as info:
        run(server, lambda c: c.result(TASK_ID))
    assert info.value.message == "unexpected response"
    server = serve(reply(200, {"status": "failed", "error": {"code": "solver_error"}}))
    with pytest.raises(APIError):
        run(server, lambda c: c.result(TASK_ID))


# P1
class CountingClient(httpx2.Client):
    closes = 0

    def close(self) -> None:
        CountingClient.closes += 1
        super().close()


class CountingAsyncClient(httpx2.AsyncClient):
    closes = 0

    async def aclose(self) -> None:
        CountingAsyncClient.closes += 1
        await super().aclose()


def test_view_of_an_owner_closes_the_pool_once(monkeypatch: pytest.MonkeyPatch) -> None:
    CountingClient.closes = 0
    monkeypatch.setattr(skipcap._client, "_new_http_client", CountingClient)
    with SkipCap(API_KEY).with_options(attempts=1) as view:
        http = view._connection.http
    assert http.is_closed and CountingClient.closes == 1
    parent = SkipCap(API_KEY)
    child = parent.with_options(attempts=1)
    grandchild = child.with_options(attempts=3)
    for client in (child, parent, grandchild, parent):
        client.close()
    assert CountingClient.closes == 2


def test_async_view_of_an_owner_closes_the_pool_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    CountingAsyncClient.closes = 0
    monkeypatch.setattr(skipcap._client, "_new_async_http_client", CountingAsyncClient)

    async def main() -> None:
        async with AsyncSkipCap(API_KEY).with_options(attempts=1) as view:
            http = view._connection.http
        assert http.is_closed
        parent = AsyncSkipCap(API_KEY)
        view = parent.with_options(attempts=1)
        await view.aclose()
        await parent.aclose()

    asyncio.run(main())
    assert CountingAsyncClient.closes == 2


def test_user_client_is_never_closed() -> None:
    http = httpx2.Client(transport=httpx2.MockTransport(serve()))
    parent = SkipCap(API_KEY, http_client=http)
    with parent.with_options(attempts=1):
        pass
    parent.close()
    assert not http.is_closed


# P2
def async_submit(
    handler: Callable[[httpx2.Request], object], timeouts: Timeouts
) -> object:
    async def main() -> object:
        http = httpx2.AsyncClient(transport=httpx2.MockTransport(handler))  # type: ignore[arg-type]
        async with AsyncSkipCap(
            API_KEY, http_client=http, idempotency=False, timeouts=timeouts
        ) as client:
            client._sleep = lambda seconds: asyncio.sleep(0)
            return await client.submit(TextTask(text="2 + 2"))

    return asyncio.run(main())


def test_async_connect_timeout_is_not_sent() -> None:
    answers: list[object] = [
        httpx2.ConnectTimeout("connect"),
        reply(200, {"task_id": TASK_ID, "status": "processing"}),
    ]
    calls = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(request)
        item = answers.pop(0)
        if isinstance(item, Exception):
            raise item
        assert isinstance(item, httpx2.Response)
        return item

    assert async_submit(handler, Timeouts()) == TASK_ID
    assert len(calls) == 2


def test_async_whole_request_timeout_counts_as_sent() -> None:
    calls = []

    async def hang(request: httpx2.Request) -> httpx2.Response:
        calls.append(request)
        await asyncio.sleep(10)
        raise AssertionError("not reached")

    with pytest.raises(errors.TimeoutError):
        async_submit(hang, Timeouts(request=0.05))
    assert len(calls) == 1
    assert skipcap._client._ASYNC_GRACE > 0


def test_async_slow_connect_is_classified_by_httpx2() -> None:
    calls: list[httpx2.Request] = []

    async def slow_connect(request: httpx2.Request) -> httpx2.Response:
        calls.append(request)
        if len(calls) == 1:
            # httpx2 gives up connecting at its connect timeout, which equals
            # the request budget here; the outer bound must not win the race.
            await asyncio.sleep(float(request.extensions["timeout"]["connect"]))
            raise httpx2.ConnectTimeout("connect")
        return reply(200, {"task_id": TASK_ID, "status": "processing"})

    assert async_submit(slow_connect, Timeouts(request=0.2, connect=5)) == TASK_ID
    assert len(calls) == 2


def test_short_api_key_does_not_touch_the_task(
    clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    task_id = "task_k_kkk"
    server = serve(
        error(504, codes.SOLVE_TIMEOUT, task_id=task_id),
        reply(
            500,
            {"task_id": task_id, "error": {"code": "internal_error", "message": "k"}},
        ),
        reply(200, {"task_id": task_id, "status": "processing"}),
        reply(200, {"task_id": task_id, "status": "completed", "answer": "kk-token"}),
    )
    http = httpx2.Client(transport=httpx2.MockTransport(server))
    with SkipCap("k", http_client=http) as client:
        client._clock, client._sleep = clock, clock.sleep
        solution = client.recaptcha_v2(site_key="key", page_url="https://example.com/")
    assert solution.answer == "kk-token" and solution.task_id == task_id
    assert {r.url.params["task_id"] for r in server.requests[1:]} == {task_id}


def test_short_api_key_keeps_the_error_body() -> None:
    body = {"task_id": "task_k", "error": {"code": "invalid_proxy", "message": "k k"}}
    server = serve(reply(422, body))
    http = httpx2.Client(transport=httpx2.MockTransport(server))
    with (
        SkipCap("k", http_client=http) as client,
        pytest.raises(InvalidRequestError) as info,
    ):
        client.text("2 + 2")
    assert info.value.body == body and info.value.message == "k k"


def test_task_id_is_never_redacted(run: Runner) -> None:
    body = {
        "task_id": f"task_{API_KEY}",
        "error": {"code": "invalid_proxy", "message": API_KEY},
    }
    with pytest.raises(InvalidRequestError) as info:
        run(serve(reply(422, body)), lambda c: c.text("2 + 2"))
    assert info.value.body == {
        "task_id": f"task_{API_KEY}",
        "error": {"code": "invalid_proxy", "message": "[redacted]"},
    }


def test_async_aclose_is_shielded_on_cancellation() -> None:
    started = anyio.Event()

    class CancellingResponse(httpx2.Response):
        def __init__(self) -> None:
            super().__init__(200, json={"task_id": TASK_ID, "status": "processing"})
            self.closed = False

        async def aread(self) -> bytes:
            started.set()
            await anyio.sleep_forever()
            return b""

        async def aclose(self) -> None:
            await anyio.sleep(0)
            self.closed = True

    response = CancellingResponse()
    server = serve(response)

    async def main() -> None:
        http = httpx2.AsyncClient(transport=httpx2.MockTransport(server))
        async with AsyncSkipCap(API_KEY, http_client=http) as client:
            async with anyio.create_task_group() as tg:

                async def call_result() -> None:
                    await client.result(TASK_ID)

                tg.start_soon(call_result)
                await started.wait()
                tg.cancel_scope.cancel()

    anyio.run(main)
    assert response.closed


def test_bool_rejected_where_int_expected(run: Runner) -> None:
    for value in (True, False):
        with pytest.raises(TypeError, match="numeric"):
            ImageTask(image=b"\x89PNG", numeric=value)
        with pytest.raises(TypeError, match="numeric"):
            TextTask(text="2 + 2", numeric=value)
        with pytest.raises(TypeError, match="rows"):
            GridTask(image=b"\x89PNG", instructions="cars", rows=value)
        with pytest.raises(TypeError, match="cols"):
            GridTask(image=b"\x89PNG", instructions="cars", cols=value)
        server = serve()
        with pytest.raises(TypeError, match="wait"):
            run(server, lambda c, v=value: c.result(TASK_ID, wait=v))  # type: ignore[misc]
        assert server.requests == []

    odd_metadata = reply(
        200,
        {
            "task_id": TASK_ID,
            "status": "completed",
            "answer": "tok",
            "metadata": {"solve_time_ms": True},
        },
    )
    solution = run(serve(odd_metadata), lambda c: c.text("2 + 2"))
    assert isinstance(solution, Solution)
    assert solution.solve_time_ms is None
