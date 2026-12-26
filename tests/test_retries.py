from collections.abc import Callable

import httpx2
import pytest

from skipcap import (
    QuotaExceededError,
    RateLimitError,
    ServerError,
    Solution,
    TextTask,
    codes,
    errors,
)

from .conftest import (
    RECAPTCHA_SITE as SITE,
)
from .conftest import (
    TASK_ID,
    Client,
    Runner,
    completed,
    error,
    processing,
    reply,
    serve,
    solve_timeout,
)

RATE_LIMIT_JSON = {"status": 0, "request": "ERROR_RATE_LIMIT"}


def image(client: Client) -> object:
    return client.image(image=b"\x89PNG")


def test_500_on_solve_without_idempotency_is_not_retried(run: Runner) -> None:
    server = serve(error(500, codes.INTERNAL_ERROR))
    with pytest.raises(ServerError) as info:
        run(server, image, idempotency=False)
    assert info.value.code == codes.INTERNAL_ERROR
    assert len(server.requests) == 1
    assert "Idempotency-Key" not in server.requests[0].headers


def test_500_on_solve_with_idempotency_is_retried_with_same_key(run: Runner) -> None:
    server = serve(error(500, codes.UNKNOWN_STATUS), completed("abc"))
    solution = run(server, image)
    assert isinstance(solution, Solution)
    keys = [r.headers["Idempotency-Key"] for r in server.requests]
    assert len(keys) == 2 and keys[0] == keys[1]
    assert len(run.clock.sleeps) == 1 and 0.375 <= run.clock.sleeps[0] <= 0.5


@pytest.mark.parametrize(
    "limited",
    [
        lambda: reply(429, text="ERROR_RATE_LIMIT"),
        lambda: reply(429, RATE_LIMIT_JSON),
        lambda: error(429, codes.ERROR_RATE_LIMIT),
    ],
    ids=["text", "json", "error-json"],
)
def test_429_rate_limit_is_retried_after_15_s(
    run: Runner, limited: Callable[[], httpx2.Response]
) -> None:
    server = serve(limited(), completed("abc"))
    solution = run(server, image, idempotency=False)
    assert isinstance(solution, Solution)
    assert run.clock.sleeps == [15.0]


@pytest.mark.parametrize(
    "body",
    [{"text": "ERROR_RATE_LIMIT"}, {"body": RATE_LIMIT_JSON}],
    ids=["text", "json"],
)
def test_429_rate_limit_raises_after_two_retries(
    run: Runner, body: dict[str, object]
) -> None:
    def limited() -> httpx2.Response:
        if "text" in body:
            return reply(429, text=str(body["text"]))
        return reply(429, body["body"])

    server = serve(limited(), limited(), limited())
    with pytest.raises(RateLimitError) as info:
        run(server, image)
    assert info.value.code == codes.ERROR_RATE_LIMIT
    assert info.value.status == 429
    assert len(server.requests) == 3
    assert run.clock.sleeps == [15.0, 15.0]


def test_quota_exceeded_is_not_retried(run: Runner) -> None:
    server = serve(error(429, codes.QUOTA_EXCEEDED))
    with pytest.raises(QuotaExceededError) as info:
        run(server, image)
    assert not isinstance(info.value, RateLimitError)
    assert info.value.code == codes.QUOTA_EXCEEDED
    assert len(server.requests) == 1


def test_retry_after_is_respected(run: Runner) -> None:
    limited = error(429, codes.ERROR_RATE_LIMIT)
    limited.headers["Retry-After"] = "3"
    run(serve(limited, completed("abc")), image)
    assert run.clock.sleeps == [3.0]


def test_long_retry_after_is_not_waited_for(run: Runner) -> None:
    limited = error(429, codes.ERROR_RATE_LIMIT)
    limited.headers["Retry-After"] = "121"
    server = serve(limited)
    with pytest.raises(RateLimitError):
        run(server, image)
    assert len(server.requests) == 1


@pytest.mark.parametrize("code", [codes.NO_SLOT_AVAILABLE, codes.QUOTA_UNAVAILABLE])
def test_503_busy_is_retried_without_idempotency(run: Runner, code: str) -> None:
    server = serve(error(503, code), completed("abc"))
    run(server, image, idempotency=False)
    assert len(server.requests) == 2


@pytest.mark.parametrize(
    "code",
    [
        codes.SOLVER_NOT_CONFIGURED,
        codes.RECAPTCHA_NOT_CONFIGURED,
        codes.TURNSTILE_NOT_CONFIGURED,
    ],
)
def test_not_configured_is_never_retried(run: Runner, code: str) -> None:
    server = serve(error(503, code))
    with pytest.raises(ServerError):
        run(server, image)
    assert len(server.requests) == 1


def test_invalid_request_is_not_retried(run: Runner) -> None:
    server = serve(error(422, codes.INVALID_IMAGE))
    with pytest.raises(errors.InvalidRequestError):
        run(server, image)
    assert len(server.requests) == 1


def test_connect_error_is_retried_without_idempotency(run: Runner) -> None:
    server = serve(httpx2.ConnectError("refused"), completed("abc"))
    run(server, image, idempotency=False)
    assert len(server.requests) == 2


def test_error_after_send_is_not_retried_without_idempotency(run: Runner) -> None:
    server = serve(httpx2.ReadError("reset"))
    with pytest.raises(errors.ConnectionError) as info:
        run(server, image, idempotency=False)
    assert isinstance(info.value, ConnectionError)
    assert len(server.requests) == 1


def test_timeout_after_send_is_retried_with_idempotency(run: Runner) -> None:
    server = serve(httpx2.ReadTimeout("slow"), completed("abc"))
    run(server, image)
    keys = {r.headers["Idempotency-Key"] for r in server.requests}
    assert len(server.requests) == 2 and len(keys) == 1


def test_timeout_raises_timeout_error(run: Runner) -> None:
    server = serve(*[httpx2.ReadTimeout("slow") for _ in range(3)])
    with pytest.raises(errors.TimeoutError):
        run(server, lambda c: c.result(TASK_ID))
    assert len(server.requests) == 3


def test_result_retries_5xx_without_body(run: Runner) -> None:
    server = serve(
        solve_timeout(),
        reply(502, text="<html>Bad Gateway</html>"),
        processing(),
        completed("tok"),
    )
    solution = run(server, lambda c: c.recaptcha_v2(**SITE))
    assert isinstance(solution, Solution)
    assert server.paths().count("POST /api/solve") == 1


def test_5xx_without_body_on_solve_is_not_retried_without_idempotency(
    run: Runner,
) -> None:
    server = serve(reply(502, text="<html>Bad Gateway</html>"))
    with pytest.raises(ServerError) as info:
        run(server, image, idempotency=False)
    assert info.value.code is None
    assert info.value.body == "<html>Bad Gateway</html>"


def test_submit_retries_with_same_key(run: Runner) -> None:
    server = serve(
        error(500, codes.INTERNAL_ERROR),
        reply(200, {"task_id": TASK_ID, "status": "processing"}),
    )
    task_id = run(server, lambda c: c.submit(TextTask(text="2 + 2")))
    assert task_id == TASK_ID
    keys = [r.headers["Idempotency-Key"] for r in server.requests]
    assert keys[0] == keys[1]
