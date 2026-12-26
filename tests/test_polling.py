import pytest

from skipcap import (
    DeadlineExceededError,
    NotFoundError,
    Solution,
    TaskFailedError,
    TurnstileTask,
    codes,
)

from .conftest import (
    TASK_ID,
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


def test_submit_returns_task_id(run: Runner) -> None:
    server = serve(reply(200, {"task_id": TASK_ID, "status": "processing"}))
    task_id = run(server, lambda c: c.submit(TurnstileTask(**SITE)))
    assert task_id == TASK_ID
    assert server.paths() == ["POST /api/submit"]
    assert server.bodies() == [{"type": "turnstile", **SITE}]


def test_wait_with_interval_polls_every_5_s(run: Runner) -> None:
    server = serve(processing(), processing(), completed("tok"))
    solution = run(server, lambda c: c.wait(TASK_ID, interval=5))
    assert isinstance(solution, Solution)
    assert run.clock.sleeps == [5, 5]
    assert all("wait" not in r.url.params for r in server.requests)


def test_wait_with_interval_polls_again_on_temporary_errors(run: Runner) -> None:
    # Each poll retries twice itself; after that the next poll comes.
    busy = [error(500, codes.INTERNAL_ERROR) for _ in range(3)]
    server = serve(*busy, completed("tok"))
    solution = run(server, lambda c: c.wait(TASK_ID, interval=5))
    assert isinstance(solution, Solution)
    assert run.clock.sleeps[-1] == 5
    assert len(server.requests) == 4


def test_wait_with_interval_stops_on_other_errors(run: Runner) -> None:
    server = serve(error(404, codes.TASK_NOT_FOUND))
    with pytest.raises(NotFoundError):
        run(server, lambda c: c.wait(TASK_ID, interval=5))


def test_wait_with_interval_deadline_is_180_s(run: Runner) -> None:
    server = serve(*[processing() for _ in range(40)])
    with pytest.raises(DeadlineExceededError) as info:
        run(server, lambda c: c.wait(TASK_ID, interval=5))
    assert info.value.task_id == TASK_ID
    assert sum(run.clock.sleeps) < 180
    assert len(server.requests) == 36


def test_wait_with_interval_raises_task_failed(run: Runner) -> None:
    server = serve(processing(), failed(codes.ERROR_CAPTCHA_UNSOLVABLE))
    with pytest.raises(TaskFailedError) as info:
        run(server, lambda c: c.wait(TASK_ID, interval=5))
    assert info.value.code == codes.ERROR_CAPTCHA_UNSOLVABLE
    assert len(server.requests) == 2


def test_wait_without_interval_waits_on_the_server(run: Runner) -> None:
    server = serve(processing(), completed("tok"))
    solution = run(server, lambda c: c.wait(TASK_ID))
    assert isinstance(solution, Solution)
    assert [r.url.params["wait"] for r in server.requests] == ["60", "60"]
    assert run.clock.sleeps == []


def test_result_once(run: Runner) -> None:
    server = serve(processing(), completed("tok"))
    assert run(server, lambda c: c.result(TASK_ID)) is None
    solution = run(server, lambda c: c.result(TASK_ID, wait=30))
    assert isinstance(solution, Solution)
    assert "wait" not in server.requests[0].url.params
    assert server.requests[1].url.params["wait"] == "30"


def test_result_wait_out_of_range(run: Runner) -> None:
    with pytest.raises(ValueError):
        run(serve(), lambda c: c.result(TASK_ID, wait=61))
