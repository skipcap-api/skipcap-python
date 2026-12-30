import pytest

from skipcap import (
    AwsWafTask,
    DeadlineExceededError,
    InvalidRequestError,
    ServerError,
    Solution,
    TaskFailedError,
    TaskProxy,
    codes,
)

from .conftest import (
    API_KEY,
    Runner,
    completed,
    failed,
    processing,
    reply,
    serve,
    solve_timeout,
)

PROXY = TaskProxy(
    type="http",
    host="203.0.113.7",
    port=8080,
    login="aws-login",
    password="aws-password-1",
)
PROXY_URL = "http://aws-login:aws-password-1@203.0.113.7:8080"


def test_aws_waf_url_only_and_user_agent(run: Runner) -> None:
    server = serve(
        completed("aws-token", solve_time_ms=350, user_agent="Mozilla/5.0 Effective")
    )
    solution = run(
        server,
        lambda c: c.aws_waf(
            website_url="  https://example.com/app  ",
            task_proxy=PROXY,
            key="   ",
            iv="\t",
            context="",
            challenge_script="  ",
            captcha_script="",
            user_agent=" ",
        ),
    )
    assert isinstance(solution, Solution)
    assert solution.answer == "aws-token"
    assert solution.solve_time_ms == 350
    assert solution.user_agent == "Mozilla/5.0 Effective"
    assert server.bodies() == [
        {
            "type": "aws_waf",
            "website_url": "https://example.com/app",
            "options": {
                "proxy": {
                    "type": "http",
                    "host": "203.0.113.7",
                    "port": 8080,
                    "login": "aws-login",
                    "password": "aws-password-1",
                }
            },
        }
    ]


def test_aws_waf_full_params_trimmed(run: Runner) -> None:
    server = serve(completed("aws-token", user_agent="Mozilla/5.0 Requested"))
    proxy = TaskProxy(type="socks5", host="203.0.113.7", port=1080)
    solution = run(
        server,
        lambda c: c.solve(
            AwsWafTask(
                website_url=" https://example.com/challenge ",
                task_proxy=proxy,
                key=" key-val ",
                iv=" iv-val ",
                context=" ctx-val ",
                challenge_script=" https://cdn.example/challenge.js ",
                captcha_script=" https://cdn.example/captcha.js ",
                user_agent=" Mozilla/5.0 Requested ",
            )
        ),
    )
    assert isinstance(solution, Solution)
    assert solution.user_agent == "Mozilla/5.0 Requested"
    assert server.bodies() == [
        {
            "type": "aws_waf",
            "website_url": "https://example.com/challenge",
            "options": {
                "proxy": {"type": "socks5", "host": "203.0.113.7", "port": 1080},
                "key": "key-val",
                "iv": "iv-val",
                "context": "ctx-val",
                "challenge_script": "https://cdn.example/challenge.js",
                "captcha_script": "https://cdn.example/captcha.js",
                "user_agent": "Mozilla/5.0 Requested",
            },
        }
    ]


@pytest.mark.parametrize(
    ("kwargs", "exc"),
    [
        ({"website_url": "", "task_proxy": PROXY}, ValueError),
        ({"website_url": "   \t\n", "task_proxy": PROXY}, ValueError),
        ({"website_url": 123, "task_proxy": PROXY}, TypeError),
        ({"website_url": "https://example.com/", "task_proxy": None}, ValueError),
        (
            {
                "website_url": "https://example.com/",
                "task_proxy": "http://aws-login:aws-password-1@203.0.113.7:8080",
            },
            TypeError,
        ),
        (
            {"website_url": "https://example.com/", "task_proxy": PROXY, "key": "k"},
            ValueError,
        ),
        (
            {"website_url": "https://example.com/", "task_proxy": PROXY, "iv": "i"},
            ValueError,
        ),
        (
            {
                "website_url": "https://example.com/",
                "task_proxy": PROXY,
                "context": "c",
            },
            ValueError,
        ),
        (
            {
                "website_url": "https://example.com/",
                "task_proxy": PROXY,
                "key": "k",
                "iv": "i",
            },
            ValueError,
        ),
        (
            {
                "website_url": "https://example.com/",
                "task_proxy": PROXY,
                "key": "k",
                "context": "c",
            },
            ValueError,
        ),
        (
            {
                "website_url": "https://example.com/",
                "task_proxy": PROXY,
                "iv": "i",
                "context": "c",
            },
            ValueError,
        ),
        (
            {
                "website_url": "https://example.com/",
                "task_proxy": PROXY,
                "key": "k",
                "iv": "   ",
                "context": "c",
            },
            ValueError,
        ),
    ],
)
def test_aws_waf_validation_before_request(
    run: Runner, kwargs: dict[str, object], exc: type[Exception]
) -> None:
    server = serve()
    with pytest.raises(exc):
        run(server, lambda c: c.aws_waf(**kwargs))  # type: ignore[arg-type]
    assert server.requests == []


def test_aws_waf_token_deadline_and_resendability(run: Runner) -> None:
    # Uses token_deadline (300 s), not image_deadline (70 s).
    deadline_server = serve(solve_timeout(), *[processing() for _ in range(5)])
    with pytest.raises(DeadlineExceededError):
        run(
            deadline_server,
            lambda c: c.aws_waf(website_url="https://example.com/", task_proxy=PROXY),
        )
    assert [r.url.params["wait"] for r in deadline_server.requests[1:]] == [
        "60",
        "60",
        "60",
        "60",
    ]

    # URL-only (and whitespace-only challenge fields) is resendable.
    url_only = AwsWafTask(
        website_url="https://example.com/",
        task_proxy=PROXY,
        key="   ",
        iv=" ",
        context="",
    )
    assert url_only._resendable
    resend_server = serve(failed(codes.ERROR_CAPTCHA_UNSOLVABLE), completed("ok"))
    solution = run(resend_server, lambda c: c.solve(url_only))
    assert isinstance(solution, Solution)
    assert solution.answer == "ok"
    assert len(resend_server.requests) == 2

    # Challenge params (key, iv, context) are single-use and never resent.
    challenge = AwsWafTask(
        website_url="https://example.com/",
        task_proxy=PROXY,
        key="k",
        iv="i",
        context="c",
    )
    assert not challenge._resendable
    single_server = serve(failed(codes.ERROR_CAPTCHA_UNSOLVABLE), completed("ok"))
    with pytest.raises(TaskFailedError):
        run(single_server, lambda c: c.solve(challenge))
    assert len(single_server.requests) == 1


def test_aws_waf_redaction_and_error_codes(run: Runner) -> None:
    task = AwsWafTask(
        website_url="https://example.com/",
        task_proxy=PROXY,
        key="key-secret-value",
        iv="iv-secret-value",
        context="ctx-secret-value",
    )
    shown = f"{task!r} {task}"
    for secret in (
        "aws-login",
        "aws-password-1",
        "key-secret-value",
        "iv-secret-value",
        "ctx-secret-value",
    ):
        assert secret not in shown

    echo = reply(
        422,
        {
            "error": {
                "code": codes.INVALID_PARAMS,
                "message": f"bad {PROXY_URL} and {API_KEY}",
            }
        },
    )
    with pytest.raises(InvalidRequestError) as info:
        run(serve(echo), lambda c: c.solve(task))
    assert info.value.code == codes.INVALID_PARAMS
    text = f"{info.value} {info.value!r} {info.value.message} {info.value.body}"
    assert "aws-login" not in text
    assert "aws-password-1" not in text
    assert API_KEY not in text
    assert "[redacted]" in info.value.message

    unconfigured = serve(
        reply(
            503,
            {
                "error": {
                    "code": codes.AWS_WAF_NOT_CONFIGURED,
                    "message": "not configured",
                }
            },
        )
    )
    with pytest.raises(ServerError) as server_info:
        run(unconfigured, lambda c: c.solve(task))
    assert server_info.value.code == codes.AWS_WAF_NOT_CONFIGURED
    assert len(unconfigured.requests) == 1

    wait_server = serve(
        solve_timeout(),
        reply(
            503,
            {
                "error": {
                    "code": codes.AWS_WAF_NOT_CONFIGURED,
                    "message": "not configured",
                }
            },
        ),
        completed("aws-token"),
    )
    solution = run(wait_server, lambda c: c.solve(task))
    assert isinstance(solution, Solution)
    assert solution.answer == "aws-token"

    # Short proxy credentials (< 8 chars) in explicit JSON fields are redacted.
    short_proxy = TaskProxy(
        type="http", host="203.0.113.7", port=8080, login="usr", password="pass"
    )
    short_echo = serve(
        reply(
            422,
            {
                "error": {
                    "code": codes.INVALID_PROXY,
                    "message": "bad proxy",
                    "proxy": {"login": "usr", "password": "pass"},
                }
            },
        )
    )
    with pytest.raises(InvalidRequestError) as short_info:
        run(
            short_echo,
            lambda c: c.aws_waf(
                website_url="https://example.com/", task_proxy=short_proxy
            ),
        )
    assert short_info.value.body == {
        "error": {
            "code": codes.INVALID_PROXY,
            "message": "bad proxy",
            "proxy": {"login": "[redacted]", "password": "[redacted]"},
        }
    }
