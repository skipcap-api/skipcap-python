"""The long wait for one task survives temporary failures until its deadline."""

from collections.abc import Callable

import httpx2
import pytest

from skipcap import (
    APIError,
    AuthenticationError,
    DeadlineExceededError,
    InvalidRequestError,
    NotFoundError,
    QuotaExceededError,
    ServerError,
    Solution,
    TaskFailedError,
    codes,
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
    failed,
    processing,
    reply,
    serve,
    solve_timeout,
)


def recaptcha(client: Client) -> object:
    return client.recaptcha_v2(**SITE)


def limited(retry_after: str) -> httpx2.Response:
    response = error(429, codes.ERROR_RATE_LIMIT)
    response.headers["Retry-After"] = retry_after
    return response


def test_solve_keeps_waiting_through_failures(run: Runner) -> None:
    server = serve(
        solve_timeout(),
        httpx2.ConnectError("refused"),
        reply(502, text="Bad Gateway"),
        error(500, codes.INTERNAL_ERROR),
        error(500, codes.UNKNOWN_STATUS),
        limited("5"),
        reply(429, text="ERROR_RATE_LIMIT"),
        httpx2.ReadTimeout("slow"),
        processing(),
        completed("03AFcWeA"),
    )
    solution = run(server, recaptcha)
    assert isinstance(solution, Solution) and solution.answer == "03AFcWeA"
    assert server.paths().count("POST /api/solve") == 1
    assert {r.url.params.get("task_id") for r in server.requests[1:]} == {TASK_ID}
    assert 5.0 in run.clock.sleeps and 15.0 in run.clock.sleeps


def test_wait_without_interval_keeps_waiting(run: Runner) -> None:
    server = serve(*[error(503, "something_new") for _ in range(6)], completed("tok"))
    solution = run(server, lambda c: c.wait(TASK_ID))
    assert isinstance(solution, Solution)
    assert len(server.requests) == 7
    assert max(run.clock.sleeps) <= 8.0


def test_retry_after_is_honored_and_capped(run: Runner) -> None:
    server = serve(limited("0"), limited("500"), completed("tok"))
    run(server, lambda c: c.wait(TASK_ID))
    assert run.clock.sleeps == [0.0, 120.0]


def test_deadline_keeps_the_last_error(run: Runner) -> None:
    server = serve(
        solve_timeout(), *[error(500, codes.INTERNAL_ERROR) for _ in range(80)]
    )
    with pytest.raises(DeadlineExceededError) as info:
        run(server, recaptcha)
    assert info.value.task_id == TASK_ID
    assert isinstance(info.value.__cause__, ServerError)
    assert server.paths().count("POST /api/solve") == 1
    assert run.clock.now <= 1000 + 300


@pytest.mark.parametrize(
    ("answer", "kind"),
    [
        (lambda: error(400, codes.INVALID_WAIT), InvalidRequestError),
        (lambda: error(401, codes.INVALID_API_KEY), AuthenticationError),
        (lambda: error(403, "forbidden"), APIError),
        (lambda: error(404, codes.TASK_NOT_FOUND), NotFoundError),
        (lambda: error(429, codes.QUOTA_EXCEEDED), QuotaExceededError),
        (lambda: failed(codes.ERROR_BAD_PROXY), TaskFailedError),
    ],
    ids=["400", "401", "403", "404", "quota", "failed"],
)
def test_wait_ends_early(
    run: Runner, answer: Callable[[], httpx2.Response], kind: type[Exception]
) -> None:
    server = serve(solve_timeout(), answer())
    with pytest.raises(kind):
        run(server, recaptcha)
    assert len(server.requests) == 2
    assert run.clock.sleeps == []


def test_result_honors_retry_after_of_its_rate_limit(run: Runner) -> None:
    server = serve(limited("7"), completed("tok"))
    solution = run(server, lambda c: c.result(TASK_ID))
    assert isinstance(solution, Solution)
    assert run.clock.sleeps == [7.0]


@pytest.mark.parametrize(
    "answer",
    [
        lambda: reply(429, text="ERROR_RATE_LIMIT"),
        lambda: reply(429, {"status": 0, "request": "ERROR_RATE_LIMIT"}),
        lambda: limited("3"),
    ],
    ids=["text", "legacy-json", "error-json"],
)
def test_result_rate_limit_shapes(
    run: Runner, answer: Callable[[], httpx2.Response]
) -> None:
    server = serve(answer(), completed("tok"))
    run(server, lambda c: c.wait(TASK_ID, interval=5))
    assert run.clock.sleeps[0] in (3.0, 15.0)
    assert len(server.requests) == 2


def test_idempotency_unavailable_is_retried_with_the_same_key(run: Runner) -> None:
    server = serve(error(503, codes.IDEMPOTENCY_UNAVAILABLE), completed("tok"))
    run(server, recaptcha)
    keys = [r.headers["Idempotency-Key"] for r in server.requests]
    assert len(keys) == 2 and keys[0] == keys[1]


@pytest.mark.parametrize(
    ("status", "code"),
    [(409, codes.IDEMPOTENCY_CONFLICT), (400, codes.INVALID_IDEMPOTENCY_KEY)],
)
def test_idempotency_errors_are_not_retried(
    run: Runner, status: int, code: str
) -> None:
    server = serve(error(status, code))
    with pytest.raises(InvalidRequestError) as info:
        run(server, lambda c: c.recaptcha_v2(**SITE, idempotency_key="order-42"))
    assert info.value.code == code
    assert len(server.requests) == 1


ANY_5XX = [
    lambda: error(503, codes.RECAPTCHA_NOT_CONFIGURED),
    lambda: error(500, "brand_new_code"),
    lambda: error(502, codes.INVALID_JSON),
    lambda: reply(504, text="Gateway Timeout"),
]


@pytest.mark.parametrize("answer", ANY_5XX, ids=["503", "500", "502", "504"])
def test_any_5xx_does_not_end_the_long_wait(
    run: Runner, answer: Callable[[], httpx2.Response]
) -> None:
    server = serve(answer(), answer(), answer(), completed("tok"))
    solution = run(server, lambda c: c.wait(TASK_ID))
    assert isinstance(solution, Solution)
    assert len(server.requests) == 4


@pytest.mark.parametrize("answer", ANY_5XX, ids=["503", "500", "502", "504"])
def test_any_5xx_does_not_end_interval_polling(
    run: Runner, answer: Callable[[], httpx2.Response]
) -> None:
    server = serve(*[answer() for _ in range(3)], completed("tok"))
    solution = run(server, lambda c: c.wait(TASK_ID, interval=5))
    assert isinstance(solution, Solution)
    assert 5 in run.clock.sleeps


@pytest.mark.parametrize(
    "answer",
    [lambda: error(422, codes.INVALID_JSON), lambda: error(409, "conflict")],
    ids=["422", "409"],
)
def test_other_4xx_ends_interval_polling(
    run: Runner, answer: Callable[[], httpx2.Response]
) -> None:
    server = serve(answer())
    with pytest.raises(APIError):
        run(server, lambda c: c.wait(TASK_ID, interval=5))
    assert len(server.requests) == 1


def test_resend_pause_past_the_deadline(run: Runner) -> None:
    server = serve(failed(codes.ERROR_CAPTCHA_UNSOLVABLE))
    with pytest.raises(DeadlineExceededError) as info:
        run(server, lambda c: c.text("2 + 2", deadline=5))
    assert info.value.task_id == TASK_ID
    assert isinstance(info.value.__cause__, TaskFailedError)
    assert len(server.requests) == 1
    assert run.clock.sleeps == []
