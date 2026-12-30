import pytest

from skipcap import (
    DeadlineExceededError,
    HCaptchaEnterprisePayload,
    HCaptchaTask,
    InvalidRequestError,
    ServerError,
    Solution,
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

SITE_KEY = "10000000-ffff-ffff-ffff-000000000001"
PROXY = TaskProxy(
    type="http",
    host="203.0.113.7",
    port=8080,
    login="hc-login",
    password="hc-password-1",
)
PROXY_URL = "http://hc-login:hc-password-1@203.0.113.7:8080"


def test_hcaptcha_proxyless_and_metadata(run: Runner) -> None:
    server = serve(
        completed(
            "P1_hcaptcha-token",
            solve_time_ms=420,
            user_agent="Mozilla/5.0 Effective",
            resp_key="E0_resp",
        )
    )
    solution = run(
        server,
        lambda c: c.hcaptcha(
            site_key=f"  {SITE_KEY}  ",
            website_url="  https://example.com/register#/step-1  ",
            domain="   ",
            user_agent="\t",
        ),
    )
    assert isinstance(solution, Solution)
    assert solution.answer == "P1_hcaptcha-token"
    assert solution.solve_time_ms == 420
    assert solution.user_agent == "Mozilla/5.0 Effective"
    assert solution.resp_key == "E0_resp"
    assert server.bodies() == [
        {
            "type": "hcaptcha",
            "site_key": SITE_KEY,
            "website_url": "https://example.com/register#/step-1",
        }
    ]


def test_hcaptcha_enterprise_empty_and_full_options(run: Runner) -> None:
    server = serve(
        completed("P1_hcaptcha-token-1", user_agent="Mozilla/5.0 Requested"),
        completed("P1_hcaptcha-token-2"),
    )
    empty_sol = run(
        server,
        lambda c: c.solve(
            HCaptchaTask(
                site_key=SITE_KEY,
                website_url="https://example.com/enterprise",
                enterprise_payload=HCaptchaEnterprisePayload(rqdata="   "),
            )
        ),
    )
    assert isinstance(empty_sol, Solution)
    assert empty_sol.resp_key is None

    full_sol = run(
        server,
        lambda c: c.hcaptcha(
            site_key=f" {SITE_KEY} ",
            website_url=" https://example.com/full ",
            task_proxy=PROXY,
            is_invisible=True,
            enterprise_payload=HCaptchaEnterprisePayload(rqdata=" rqdata-value "),
            domain=" hcaptcha.com ",
            user_agent=" Mozilla/5.0 Requested ",
            fallback_to_actual_ua=False,
        ),
    )
    assert isinstance(full_sol, Solution)
    assert full_sol.resp_key is None
    assert server.bodies() == [
        {
            "type": "hcaptcha",
            "site_key": SITE_KEY,
            "website_url": "https://example.com/enterprise",
            "options": {"enterprise_payload": {}},
        },
        {
            "type": "hcaptcha",
            "site_key": SITE_KEY,
            "website_url": "https://example.com/full",
            "options": {
                "proxy": {
                    "type": "http",
                    "host": "203.0.113.7",
                    "port": 8080,
                    "login": "hc-login",
                    "password": "hc-password-1",
                },
                "is_invisible": True,
                "enterprise_payload": {"rqdata": "rqdata-value"},
                "domain": "hcaptcha.com",
                "user_agent": "Mozilla/5.0 Requested",
                "fallback_to_actual_ua": False,
            },
        },
    ]


@pytest.mark.parametrize(
    ("kwargs", "exc"),
    [
        ({"site_key": "", "website_url": "https://example.com/"}, ValueError),
        ({"site_key": "   \t\n", "website_url": "https://example.com/"}, ValueError),
        ({"site_key": 123, "website_url": "https://example.com/"}, TypeError),
        ({"site_key": SITE_KEY, "website_url": ""}, ValueError),
        ({"site_key": SITE_KEY, "website_url": "   \t\n"}, ValueError),
        ({"site_key": SITE_KEY, "website_url": 123}, TypeError),
        (
            {
                "site_key": SITE_KEY,
                "website_url": "https://example.com/",
                "task_proxy": "http://hc-login:hc-password-1@203.0.113.7:8080",
            },
            TypeError,
        ),
        (
            {
                "site_key": SITE_KEY,
                "website_url": "https://example.com/",
                "is_invisible": "true",
            },
            TypeError,
        ),
        (
            {
                "site_key": SITE_KEY,
                "website_url": "https://example.com/",
                "enterprise_payload": {"rqdata": "x"},
            },
            TypeError,
        ),
        (
            {
                "site_key": SITE_KEY,
                "website_url": "https://example.com/",
                "fallback_to_actual_ua": 0,
            },
            TypeError,
        ),
    ],
)
def test_hcaptcha_validation_before_request(
    run: Runner, kwargs: dict[str, object], exc: type[Exception]
) -> None:
    server = serve()
    with pytest.raises(exc):
        run(server, lambda c: c.hcaptcha(**kwargs))  # type: ignore[arg-type]
    assert server.requests == []


def test_hcaptcha_enterprise_payload_validation() -> None:
    with pytest.raises(TypeError, match="rqdata"):
        HCaptchaEnterprisePayload(rqdata=123)  # type: ignore[arg-type]


def test_hcaptcha_token_deadline_and_resendability(run: Runner) -> None:
    # Uses token_deadline (300 s), not image_deadline (70 s).
    deadline_server = serve(solve_timeout(), *[processing() for _ in range(5)])
    with pytest.raises(DeadlineExceededError):
        run(
            deadline_server,
            lambda c: c.hcaptcha(
                site_key=SITE_KEY, website_url="https://example.com/"
            ),
        )
    assert [r.url.params["wait"] for r in deadline_server.requests[1:]] == [
        "60",
        "60",
        "60",
        "60",
    ]

    # Resendable after transient failure.
    task = HCaptchaTask(site_key=SITE_KEY, website_url="https://example.com/")
    assert task._resendable
    resend_server = serve(failed(codes.ERROR_CAPTCHA_UNSOLVABLE), completed("P1_ok"))
    solution = run(resend_server, lambda c: c.solve(task))
    assert isinstance(solution, Solution)
    assert solution.answer == "P1_ok"
    assert len(resend_server.requests) == 2


def test_hcaptcha_redaction_and_error_codes(run: Runner) -> None:
    payload = HCaptchaEnterprisePayload(rqdata="secret-rqdata-value")
    task = HCaptchaTask(
        site_key=SITE_KEY,
        website_url="https://example.com/",
        task_proxy=PROXY,
        enterprise_payload=payload,
    )
    shown = f"{task!r} {task} {payload!r} {payload}"
    for secret in ("hc-login", "hc-password-1", "secret-rqdata-value"):
        assert secret not in shown

    sol = Solution(
        task_id="task_1",
        answer="P1_secret",
        solve_time_ms=100,
        user_agent="Mozilla/5.0",
        request_id="req_1",
        metadata={},
        resp_key="E0_secret_resp",
    )
    assert "E0_secret_resp" not in repr(sol)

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
    assert "hc-login" not in text
    assert "hc-password-1" not in text
    assert API_KEY not in text
    assert "[redacted]" in info.value.message

    unconfigured = serve(
        reply(
            503,
            {
                "error": {
                    "code": codes.HCAPTCHA_NOT_CONFIGURED,
                    "message": "not configured",
                }
            },
        )
    )
    with pytest.raises(ServerError) as server_info:
        run(unconfigured, lambda c: c.solve(task))
    assert server_info.value.code == codes.HCAPTCHA_NOT_CONFIGURED
    assert len(unconfigured.requests) == 1

    wait_server = serve(
        solve_timeout(),
        reply(
            503,
            {
                "error": {
                    "code": codes.HCAPTCHA_NOT_CONFIGURED,
                    "message": "not configured",
                }
            },
        ),
        completed("P1_token"),
    )
    solution = run(wait_server, lambda c: c.solve(task))
    assert isinstance(solution, Solution)
    assert solution.answer == "P1_token"
