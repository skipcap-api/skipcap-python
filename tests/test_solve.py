import pytest

from skipcap import (
    DeadlineExceededError,
    RecaptchaV2Task,
    ServerError,
    Solution,
    TaskFailedError,
    TaskProxy,
    TurnstileTask,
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
    failed,
    processing,
    serve,
    solve_timeout,
)


def recaptcha(client: Client) -> object:
    return client.recaptcha_v2(**SITE)


def test_completed_in_one_request(run: Runner) -> None:
    server = serve(completed("x7Kp2", solve_time_ms=212))
    solution = run(server, lambda c: c.image(image=b"\x89PNG"))
    assert isinstance(solution, Solution)
    assert solution.answer == "x7Kp2"
    assert solution.task_id == TASK_ID
    assert solution.solve_time_ms == 212
    assert solution.request_id == "req_0123456789abcdef0123456789abcdef"
    assert server.paths() == ["POST /api/solve"]


def test_turnstile_user_agent(run: Runner) -> None:
    server = serve(completed("0.token", user_agent="Mozilla/5.0 test"))
    solution = run(server, lambda c: c.turnstile(**SITE))
    assert isinstance(solution, Solution)
    assert solution.user_agent == "Mozilla/5.0 test"
    assert solution.metadata == {"solve_time_ms": 210, "user_agent": "Mozilla/5.0 test"}


def test_failed_raises_task_failed_with_reason(run: Runner) -> None:
    server = serve(failed(codes.ERROR_BAD_PROXY))
    with pytest.raises(TaskFailedError) as info:
        run(server, lambda c: c.turnstile(**SITE))
    assert info.value.code == codes.ERROR_BAD_PROXY
    assert info.value.task_id == TASK_ID
    assert len(server.requests) == 1


@pytest.mark.parametrize(
    "fields",
    [
        {"type": "ftp", "port": 21},
        {"type": "http", "port": 0},
        {"type": "http", "port": 65536},
        {"type": "http", "port": 80, "login": "user"},
        {"type": "http", "port": 80, "password": "secret-pass"},
        {"type": "http", "port": 80, "login": "user", "password": ""},
        {"type": "http", "port": 80, "login": "", "password": "secret-pass"},
    ],
    ids=[
        "type",
        "port-0",
        "port-65536",
        "login-only",
        "password-only",
        "empty-password",
        "empty-login",
    ],
)
def test_wrong_task_proxy_fails_before_any_request(fields: dict[str, object]) -> None:
    with pytest.raises(ValueError) as info:
        TaskProxy(host="203.0.113.7", **fields)  # type: ignore[arg-type]
    assert "secret-pass" not in str(info.value)


def test_a_port_that_is_not_an_int_is_a_type_error() -> None:
    with pytest.raises(TypeError):
        TaskProxy(type="http", host="203.0.113.7", port="8080")  # type: ignore[arg-type]


def test_an_empty_login_and_password_are_not_sent() -> None:
    proxy = TaskProxy(type="http", host="203.0.113.7", port=8080, login="", password="")
    assert proxy._body() == {"type": "http", "host": "203.0.113.7", "port": 8080}


@pytest.mark.parametrize("task", [RecaptchaV2Task, TurnstileTask])
def test_a_string_task_proxy_is_a_type_error(task: type[RecaptchaV2Task]) -> None:
    with pytest.raises(TypeError, match="task_proxy must be a TaskProxy"):
        task(
            site_key="k",
            page_url="https://example.com/",
            task_proxy="http://user:secret-pass@203.0.113.7:8080",  # type: ignore[arg-type]
        )


def test_504_waits_for_the_same_task(run: Runner) -> None:
    server = serve(solve_timeout(), processing(), completed("03AFcWeA"))
    solution = run(server, recaptcha)
    assert isinstance(solution, Solution)
    assert solution.answer == "03AFcWeA"
    assert server.paths() == [
        "POST /api/solve",
        "GET /api/result",
        "GET /api/result",
    ]
    first, second = server.requests[1:]
    assert first.url.params["task_id"] == second.url.params["task_id"] == TASK_ID
    # 300 s deadline, 60 s spent in solve, then 60 s per wait.
    assert first.url.params["wait"] == "60"
    assert second.url.params["wait"] == "60"
    assert run.clock.sleeps == []


def test_504_for_image_is_task_failed_solve_timeout(run: Runner) -> None:
    server = serve(solve_timeout(), failed(codes.SOLVE_TIMEOUT))
    with pytest.raises(TaskFailedError) as info:
        run(server, lambda c: c.image(image=b"\x89PNG"))
    assert info.value.code == codes.SOLVE_TIMEOUT
    # The 70 s deadline leaves 10 s after the 60 s the server waited.
    assert server.requests[1].url.params["wait"] == "10"
    assert server.paths().count("POST /api/solve") == 1


def test_deadline_exceeded(run: Runner) -> None:
    server = serve(solve_timeout(), *[processing() for _ in range(5)])
    with pytest.raises(DeadlineExceededError) as info:
        run(server, recaptcha)
    assert info.value.task_id == TASK_ID
    waits = [r.url.params["wait"] for r in server.requests[1:]]
    assert waits == ["60", "60", "60", "60"]
    assert server.paths().count("POST /api/solve") == 1


def test_deadline_per_call(run: Runner) -> None:
    server = serve(solve_timeout(), processing())
    with pytest.raises(DeadlineExceededError):
        run(server, lambda c: c.recaptcha_v2(**SITE, deadline=90))
    assert [r.url.params.get("wait") for r in server.requests] == [None, "30"]


def test_new_task_after_unsolvable(run: Runner) -> None:
    server = serve(failed(codes.ERROR_CAPTCHA_UNSOLVABLE), completed("abc"))
    solution = run(server, lambda c: c.text("What is 5 + 3?"))
    assert isinstance(solution, Solution)
    assert server.paths() == ["POST /api/solve", "POST /api/solve"]
    assert run.clock.sleeps == [10.0]
    keys = [r.headers["Idempotency-Key"] for r in server.requests]
    assert keys[0] != keys[1]


def test_attempts_limit_new_tasks(run: Runner) -> None:
    server = serve(*[failed(codes.ERROR_CAPTCHA_UNSOLVABLE) for _ in range(3)])
    with pytest.raises(TaskFailedError):
        run(server, lambda c: c.text("2 + 2", attempts=3))
    assert len(server.requests) == 3
    server = serve(failed(codes.ERROR_CAPTCHA_UNSOLVABLE))
    with pytest.raises(TaskFailedError):
        run(server, lambda c: c.text("2 + 2"), attempts=1)
    assert len(server.requests) == 1


def test_no_new_task_for_other_failures(run: Runner) -> None:
    server = serve(failed(codes.ERROR_TURNSTILE_CHALLENGE_PARAMS_REQUIRED))
    with pytest.raises(TaskFailedError):
        run(server, lambda c: c.turnstile(**SITE))
    assert len(server.requests) == 1


def test_challenge_page_is_not_sent_again(run: Runner) -> None:
    server = serve(failed(codes.ERROR_TURNSTILE_TIMEOUT))
    with pytest.raises(TaskFailedError):
        run(server, lambda c: c.turnstile(**SITE, page_data="chl", data="c"))
    assert len(server.requests) == 1


def test_own_idempotency_key_is_kept_and_not_resent(run: Runner) -> None:
    server = serve(failed(codes.ERROR_CAPTCHA_UNSOLVABLE))
    with pytest.raises(TaskFailedError):
        run(server, lambda c: c.recaptcha_v2(**SITE, idempotency_key="order-42"))
    assert [r.headers["Idempotency-Key"] for r in server.requests] == ["order-42"]


def test_solve_with_task_object(run: Runner) -> None:
    server = serve(completed("tok"))
    solution = run(server, lambda c: c.solve(RecaptchaV2Task(**SITE)))
    assert isinstance(solution, Solution)
    assert server.bodies() == [{"type": "recaptcha_v2", **SITE}]


def test_turnstile_empty_page_data_is_widget(run: Runner) -> None:
    task = TurnstileTask(**SITE, page_data="")
    assert task._resendable
    server = serve(failed(codes.ERROR_TURNSTILE_TIMEOUT), completed("0.tok"))
    solution = run(server, lambda c: c.solve(task))
    assert isinstance(solution, Solution)
    assert solution.answer == "0.tok"
    assert len(server.requests) == 2
    assert server.bodies()[0] == {"type": "turnstile", **SITE}


def test_504_without_task_id_raises_server_error(run: Runner) -> None:
    from .conftest import reply

    server = serve(
        reply(
            504,
            {"error": {"code": codes.SOLVE_TIMEOUT, "message": "solve_timeout"}},
        )
    )
    with pytest.raises(ServerError) as info:
        run(server, recaptcha)
    assert info.value.status == 504
    assert info.value.code == codes.SOLVE_TIMEOUT
    assert server.paths() == ["POST /api/solve"]
