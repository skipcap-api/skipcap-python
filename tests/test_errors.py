import base64
from collections.abc import Callable

import httpx2
import pytest

import skipcap
from skipcap import (
    APIError,
    AuthenticationError,
    DeadlineExceededError,
    ImageTask,
    QuotaExceededError,
    RateLimitError,
    RecaptchaV2Task,
    SkipCapError,
    Solution,
    TaskFailedError,
    TaskProxy,
    TurnstileTask,
    codes,
    errors,
)

from .conftest import API_KEY, Runner, completed, error, reply, serve, solve_timeout

PROXY = TaskProxy(
    type="http",
    host="203.0.113.7",
    port=8080,
    login="login-user",
    password="hunter2-pass",
)
PROXY_URL = "http://login-user:hunter2-pass@203.0.113.7:8080"
IMAGE = b"\x89PNG secret image bytes"


def texts(error: BaseException) -> str:
    parts = [str(error), repr(error)]
    for value in vars(error).values():
        parts.append(repr(value))
    return "\n".join(parts)


def test_hierarchy() -> None:
    assert issubclass(errors.TimeoutError, errors.ConnectionError)
    assert issubclass(errors.ConnectionError, SkipCapError)
    assert issubclass(errors.ConnectionError, ConnectionError)
    assert issubclass(errors.TimeoutError, TimeoutError)
    for kind in (
        AuthenticationError,
        RateLimitError,
        QuotaExceededError,
        errors.InvalidRequestError,
        errors.NotFoundError,
        errors.ServerError,
    ):
        assert issubclass(kind, APIError)
    assert not issubclass(QuotaExceededError, RateLimitError)
    assert not issubclass(TaskFailedError, APIError)
    assert not issubclass(DeadlineExceededError, APIError)
    assert skipcap.ConnectionError is errors.ConnectionError
    assert "ConnectionError" not in skipcap.__all__


@pytest.mark.parametrize(
    "answer",
    [
        lambda: error(401, codes.INVALID_API_KEY),
        lambda: error(422, codes.INVALID_PROXY),
        lambda: error(500, codes.INTERNAL_ERROR),
        lambda: reply(502, text="Bad Gateway"),
        lambda: httpx2.ConnectError(f"cannot connect through {PROXY_URL}"),
        lambda: httpx2.ReadTimeout("slow"),
    ],
    ids=["401", "422", "500", "502", "connect", "timeout"],
)
def test_errors_never_contain_secrets(
    run: Runner, answer: Callable[[], httpx2.Response | Exception]
) -> None:
    server = serve(*[answer() for _ in range(3)])
    with pytest.raises(SkipCapError) as info:
        run(
            server,
            lambda c: c.turnstile(
                site_key="0x4AAAAAAAtest",
                page_url="https://example.com/",
                task_proxy=PROXY,
            ),
            idempotency=False,
        )
    text = texts(info.value)
    assert API_KEY not in text
    assert "hunter2" not in text
    assert "login-user" not in text
    assert server.requests[0].headers["Authorization"] == f"Bearer {API_KEY}"


def test_deadline_error_has_no_secrets(run: Runner) -> None:
    server = serve(solve_timeout())
    with pytest.raises(DeadlineExceededError) as info:
        run(server, lambda c: c.image(image=IMAGE, deadline=60.5))
    text = texts(info.value)
    assert API_KEY not in text
    assert base64.b64encode(IMAGE).decode() not in text


def test_authentication_error(run: Runner) -> None:
    server = serve(error(401, codes.INVALID_API_KEY))
    with pytest.raises(AuthenticationError) as info:
        run(server, lambda c: c.text("2 + 2"))
    assert info.value.code == codes.INVALID_API_KEY
    assert info.value.request_id == "req_0123456789abcdef0123456789abcdef"
    assert str(info.value) == (
        "HTTP 401 invalid_api_key: invalid_api_key message "
        "(request ID req_0123456789abcdef0123456789abcdef)"
    )


def test_unknown_code_is_a_plain_string(run: Runner) -> None:
    server = serve(error(422, "brand_new_code"))
    with pytest.raises(errors.InvalidRequestError) as info:
        run(server, lambda c: c.text("2 + 2"))
    assert info.value.code == "brand_new_code"


def test_reprs_hide_image_proxy_and_answer(run: Runner) -> None:
    assert base64.b64encode(IMAGE).decode() not in repr(
        ImageTask(image_base64=base64.b64encode(IMAGE).decode())
    )
    assert "secret" not in repr(ImageTask(image=IMAGE))
    for value in (
        TurnstileTask(site_key="k", page_url="https://example.com/", task_proxy=PROXY),
        RecaptchaV2Task(
            site_key="k", page_url="https://example.com/", task_proxy=PROXY
        ),
        PROXY,
    ):
        shown = f"{value!r} {value}"
        assert "hunter2" not in shown and "login-user" not in shown
        assert "203.0.113.7" in shown
    solution = run(serve(completed("03AFcWeA-token")), lambda c: c.text("2 + 2"))
    assert isinstance(solution, Solution)
    assert "03AFcWeA-token" not in repr(solution)
