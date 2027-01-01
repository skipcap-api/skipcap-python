import asyncio

import httpx2
import pytest

from skipcap import (
    AkamaiFailure,
    AkamaiMaterial,
    AkamaiScriptUnit,
    AkamaiSecCptChallenge,
    AkamaiWebTask,
    AkamaiXhrOverride,
    AsyncSkipCap,
    DeadlineExceededError,
    InvalidRequestError,
    NotFoundError,
    ServerError,
    SkipCap,
    Solution,
    TaskFailedError,
    Timeouts,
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


def test_akamai_web_sensor_and_overrides_encoding(run: Runner) -> None:
    server = serve(completed('{"payload":"v1_ok"}', solve_time_ms=410))
    solution = run(
        server,
        lambda c: c.akamai_web(
            page_url="  https://example.com/checkout  ",
            user_agent=" Mozilla/5.0 Chrome/136.0 ",
            accept_language=" en-US,en;q=0.9 ",
            cookies={"ak_bmsc": "secret-ak-bmsc", " ": "ignored"},
            material=AkamaiMaterial(
                family=" sensor_v3 ",
                profile=" mac154 ",
                script_url=" https://example.com/sensor.js ",
                client_ip=" 203.0.113.10 ",
                abck="",
                bmsz="secret-bmsz",
                script="window._secret=1;",
                script_hash=" " + "a" * 64 + " ",
                script_units=[
                    AkamaiScriptUnit(
                        src=" https://example.com/sensor.js ",
                        code="window._unit=1;",
                    ),
                    AkamaiScriptUnit(
                        src="   ",
                        code="window._inline=1;",
                    ),
                ],
                xhr_overrides=[
                    AkamaiXhrOverride(
                        url_contains=" /aux/config ", status=200, body=""
                    ),
                    AkamaiXhrOverride(
                        url_contains="/aux/token",
                        status=201,
                        body="secret-body",
                        content_type=" text/plain ",
                    ),
                ],
                timer_ticks=0,
                mouse_rounds=0,
                emit_judge_probe=False,
            ),
        ),
    )
    assert isinstance(solution, Solution)
    assert solution.answer == '{"payload":"v1_ok"}'
    assert solution.solve_time_ms == 410
    assert server.bodies() == [
        {
            "type": "akamai_web",
            "page_url": "https://example.com/checkout",
            "user_agent": "Mozilla/5.0 Chrome/136.0",
            "accept_language": "en-US,en;q=0.9",
            "cookies": {"ak_bmsc": "secret-ak-bmsc"},
            "material": {
                "family": "sensor_v3",
                "profile": "mac154",
                "script_url": "https://example.com/sensor.js",
                "client_ip": "203.0.113.10",
                "abck": "",
                "bmsz": "secret-bmsz",
                "script": "window._secret=1;",
                "script_hash": "a" * 64,
                "script_units": [
                    {"src": "https://example.com/sensor.js", "code": "window._unit=1;"},
                    {"src": "", "code": "window._inline=1;"},
                ],
                "xhr_overrides": [
                    {"url_contains": "/aux/config", "status": 200, "body": ""},
                    {
                        "url_contains": "/aux/token",
                        "status": 201,
                        "body": "secret-body",
                        "content_type": "text/plain",
                    },
                ],
                "timer_ticks": 0,
                "mouse_rounds": 0,
                "emit_judge_probe": False,
            },
        }
    ]


def test_akamai_web_validation_before_request(run: Runner) -> None:
    server = serve(completed("ok"))
    with pytest.raises(ValueError):
        AkamaiWebTask(material=AkamaiMaterial(family="sensor_v3"), page_url="  ")
    with pytest.raises(ValueError):
        AkamaiMaterial(family=" ")
    with pytest.raises(ValueError):
        AkamaiMaterial(family="sec_cpt", sec_cpt_cookie=" ")
    with pytest.raises(ValueError):
        AkamaiScriptUnit(src="", code="  ")
    with pytest.raises(TypeError):
        AkamaiXhrOverride(url_contains="/x", status=True, body="")
    with pytest.raises(ValueError):
        AkamaiXhrOverride(url_contains="/x", status=99, body="")
    with pytest.raises(TypeError):
        AkamaiMaterial(family="sensor_v3", timer_ticks=False)
    assert server.requests == []


def test_akamai_web_deadline_resendability_and_errors(run: Runner) -> None:
    deadline_server = serve(solve_timeout(), *[processing() for _ in range(5)])
    with pytest.raises(DeadlineExceededError):
        run(
            deadline_server,
            lambda c: c.akamai_web(
                page_url="https://example.com/",
                material=AkamaiMaterial(family="sensor_v3"),
            ),
        )

    sec_cpt = AkamaiWebTask(
        material=AkamaiMaterial(
            family="sec_cpt",
            sec_cpt_cookie="seed~token",
            sec_cpt_challenge=AkamaiSecCptChallenge(
                token="secret-pow-token",
                timestamp=100,
                nonce="secret-nonce",
                difficulty=10,
                count=1,
            ),
        )
    )
    sec_server = serve(failed("runtime_failed"), completed("ok"))
    with pytest.raises(TaskFailedError) as sec_exc:
        run(sec_server, lambda c: c.solve(sec_cpt))
    assert sec_exc.value.code == codes.RUNTIME_FAILED
    assert len(sec_server.requests) == 1

    resend_server = serve(failed("runtime_failed"), completed("ok2"))
    sol = run(
        resend_server,
        lambda c: c.akamai_web(
            page_url="https://example.com/",
            material=AkamaiMaterial(family="sensor_v3"),
        ),
    )
    assert isinstance(sol, Solution)
    assert sol.answer == "ok2"
    assert len(resend_server.requests) == 2

    stop_server = serve(
        reply(
            200,
            {
                "task_id": "task_1",
                "status": "failed",
                "error": {
                    "code": "akamai_error",
                    "message": "rejected",
                    "akamai_failure": {
                        "code": "akamai_error",
                        "disposition": "evidence_only",
                        "retryable": False,
                    },
                },
                "billing": {"charged": False},
            },
        ),
        completed("ok3"),
    )
    with pytest.raises(TaskFailedError) as err_info:
        run(
            stop_server,
            lambda c: c.akamai_web(
                page_url="https://example.com/",
                material=AkamaiMaterial(family="sensor_v3"),
            ),
        )
    assert err_info.value.code == codes.AKAMAI_ERROR
    assert err_info.value.akamai_failure == AkamaiFailure(
        code="akamai_error", disposition="evidence_only", retryable=False
    )
    assert len(stop_server.requests) == 1

    for code in (
        codes.AKAMAI_CONTEXT_EXPIRED,
        codes.AKAMAI_CONTEXT_INVALID,
        codes.AKAMAI_SCRIPT_UNAVAILABLE,
    ):
        term_server = serve(
            reply(
                200,
                {
                    "task_id": "task_1",
                    "status": "failed",
                    "error": {
                        "code": code,
                        "message": "terminal",
                        "akamai_failure": {
                            "code": code,
                            "disposition": "terminal",
                            "retryable": False,
                        },
                    },
                    "billing": {"charged": False},
                },
            ),
            completed("ok-never"),
        )
        with pytest.raises(TaskFailedError) as term_err:
            run(
                term_server,
                lambda c: c.akamai_web(
                    page_url="https://example.com/",
                    material=AkamaiMaterial(family="sensor_v3"),
                ),
            )
        assert term_err.value.code == code
        assert term_err.value.akamai_failure == AkamaiFailure(
            code=code, disposition="terminal", retryable=False
        )
        assert len(term_server.requests) == 1

    unconfigured = serve(
        reply(
            503,
            {
                "error": {
                    "code": "akamai_not_configured",
                    "message": "disabled",
                }
            },
        )
    )
    with pytest.raises(ServerError) as srv_err:
        run(
            unconfigured,
            lambda c: c.akamai_web(
                page_url="https://example.com/",
                material=AkamaiMaterial(family="sensor_v3"),
            ),
        )
    assert srv_err.value.code == codes.AKAMAI_NOT_CONFIGURED


def test_akamai_web_redaction(run: Runner) -> None:
    task = AkamaiWebTask(
        page_url="https://example.com/",
        cookies={"_abck": "secret-cookie-val"},
        material=AkamaiMaterial(
            family="sec_cpt",
            abck="secret-abck-val",
            script="secret-inline-script",
            context="secret-next-context",
            sec_cpt_cookie="secret-sec-cpt-cookie~1",
            script_units=[
                AkamaiScriptUnit(
                    src="https://example.com/a.js", code="secret-unit-code"
                )
            ],
            xhr_overrides=[
                AkamaiXhrOverride(
                    url_contains="secret-url-needle", status=200, body="secret-xhr-body"
                )
            ],
            sec_cpt_challenge=AkamaiSecCptChallenge(
                token="secret-challenge-token",
                timestamp=100,
                nonce="secret-challenge-nonce",
                difficulty=5,
                count=1,
            ),
        ),
    )
    for secret in (
        "secret-cookie-val",
        "secret-abck-val",
        "secret-inline-script",
        "secret-next-context",
        "secret-sec-cpt-cookie",
        "secret-unit-code",
        "secret-url-needle",
        "secret-xhr-body",
        "secret-challenge-token",
        "secret-challenge-nonce",
    ):
        assert secret not in repr(task)
        assert secret not in repr(task.material)

    echo = serve(
        reply(
            422,
            {
                "error": {
                    "code": f"invalid_params:{API_KEY}",
                    "message": (
                        "bad secret-sec-cpt-cookie~1 and secret-url-needle and "
                        f"{API_KEY}"
                    ),
                    "akamai_failure": {
                        "code": "err:secret-url-needle",
                        "disposition": f"disp:{API_KEY}",
                        "retryable": False,
                    },
                }
            },
            headers={"X-Request-ID": f"req-{API_KEY}"},
        )
    )
    with pytest.raises(InvalidRequestError) as err_info:
        run(echo, lambda c: c.solve(task))
    assert err_info.value.akamai_failure is not None
    for text in (
        err_info.value.code or "",
        err_info.value.message,
        err_info.value.request_id or "",
        repr(err_info.value.body),
        err_info.value.akamai_failure.code,
        err_info.value.akamai_failure.disposition,
    ):
        assert "secret-sec-cpt-cookie" not in text
        assert "secret-url-needle" not in text
        assert API_KEY not in text
        assert "[redacted]" in text

    task_fail = serve(
        reply(
            200,
            {
                "task_id": "task_1",
                "status": "failed",
                "billing": {"charged": False, "reason": f"why:{API_KEY}"},
                "error": {
                    "code": "akamai_error:secret-url-needle",
                    "message": "rejected",
                    "akamai_failure": {
                        "code": "code:secret-url-needle",
                        "disposition": "disp:secret-sec-cpt-cookie~1",
                        "retryable": False,
                    },
                },
            },
        )
    )
    with pytest.raises(TaskFailedError) as fail_info:
        run(task_fail, lambda c: c.solve(task))
    assert fail_info.value.akamai_failure is not None
    assert fail_info.value.billing is not None
    for text in (
        fail_info.value.code,
        fail_info.value.billing.reason or "",
        fail_info.value.akamai_failure.code,
        fail_info.value.akamai_failure.disposition,
    ):
        assert "secret-sec-cpt-cookie" not in text
        assert "secret-url-needle" not in text
        assert API_KEY not in text
        assert "[redacted]" in text


def _make_secret_akamai_task(tag: str) -> AkamaiWebTask:
    return AkamaiWebTask(
        page_url="https://example.com/",
        cookies={"_abck": f"secret-cookie-{tag}"},
        material=AkamaiMaterial(
            family="sec_cpt",
            sec_cpt_cookie=f"secret-seccpt-{tag}~1",
            xhr_overrides=[
                AkamaiXhrOverride(
                    url_contains=f"secret-url-{tag}", status=200, body="ok"
                )
            ],
            sec_cpt_challenge=AkamaiSecCptChallenge(
                token=f"tok-{tag}",
                timestamp=100,
                nonce=f"nonce-{tag}",
                difficulty=1,
                count=1,
            ),
        ),
    )


def _echo_error_reply(status: int, code: str, tag: str) -> httpx2.Response:
    return reply(
        status,
        {
            "error": {
                "code": f"{code}:{API_KEY}",
                "message": (
                    f"bad secret-cookie-{tag} secret-seccpt-{tag}~1 "
                    f"secret-url-{tag} {API_KEY}"
                ),
            }
        },
    )


def _echo_task_failed_reply(tag: str) -> httpx2.Response:
    return reply(
        200,
        {
            "task_id": "task_1",
            "status": "failed",
            "error": {
                "code": f"akamai_error:{API_KEY}",
                "message": f"secret-cookie-{tag}",
                "akamai_failure": {
                    "code": f"code:secret-url-{tag}",
                    "disposition": f"disp:secret-seccpt-{tag}~1",
                    "retryable": False,
                },
            },
        },
    )


def test_submit_poll_and_report_redact_task_secrets_sync_and_async() -> None:
    task = _make_secret_akamai_task("sub")

    def make_items() -> list[httpx2.Response]:
        return [
            reply(200, {"task_id": "task_1"}),
            _echo_error_reply(404, "task_not_found", "sub"),
            _echo_task_failed_reply("sub"),
            _echo_error_reply(400, "invalid_params", "sub"),
        ]

    sync_server = serve(*make_items())
    sync_http = httpx2.Client(transport=httpx2.MockTransport(sync_server))
    with SkipCap(API_KEY, http_client=sync_http) as client:
        task_id = client.submit(task)
        assert task_id == "task_1"
        view = client.with_options(attempts=1)
        with pytest.raises(NotFoundError) as res_err:
            view.result(task_id)
        with pytest.raises(TaskFailedError) as wait_err:
            view.wait(task_id)
        with pytest.raises(InvalidRequestError) as rep_err:
            view.report(task_id, "bad")
        for secret in (
            "secret-cookie-sub",
            "secret-seccpt-sub",
            "secret-url-sub",
            API_KEY,
        ):
            assert secret not in res_err.value.message
            assert wait_err.value.akamai_failure is not None
            assert secret not in wait_err.value.akamai_failure.disposition
            assert secret not in wait_err.value.akamai_failure.code
            assert secret not in rep_err.value.message

    async def run_async() -> None:
        async_server = serve(*make_items())
        async_http = httpx2.AsyncClient(transport=httpx2.MockTransport(async_server))
        async with AsyncSkipCap(API_KEY, http_client=async_http) as client:
            task_id = await client.submit(task)
            view = client.with_options(attempts=1)
            with pytest.raises(NotFoundError) as res_err:
                await view.result(task_id)
            with pytest.raises(TaskFailedError) as wait_err:
                await view.wait(task_id)
            with pytest.raises(InvalidRequestError) as rep_err:
                await view.report(task_id, "bad")
            for secret in (
                "secret-cookie-sub",
                "secret-seccpt-sub",
                "secret-url-sub",
                API_KEY,
            ):
                assert secret not in res_err.value.message
                assert wait_err.value.akamai_failure is not None
                assert secret not in wait_err.value.akamai_failure.disposition
                assert secret not in rep_err.value.message

    asyncio.run(run_async())


def test_solve_timeout_then_result_redacts_task_secrets() -> None:
    task = _make_secret_akamai_task("timeout")
    server = serve(solve_timeout(), _echo_task_failed_reply("timeout"))
    http = httpx2.Client(transport=httpx2.MockTransport(server))
    with SkipCap(API_KEY, http_client=http) as client:
        with pytest.raises(DeadlineExceededError) as exc_info:
            client.solve(task, deadline=0.5)
        assert exc_info.value.task_id is not None
        with pytest.raises(TaskFailedError) as res_err:
            client.result(exc_info.value.task_id)
        assert res_err.value.akamai_failure is not None
        assert "secret-seccpt-timeout" not in res_err.value.akamai_failure.disposition
        assert "[redacted]" in res_err.value.akamai_failure.disposition


def test_secret_cache_bounds_at_1024_tasks() -> None:
    server = serve(
        _echo_error_reply(404, "task_not_found", "0"),
        _echo_error_reply(404, "task_not_found", "1024"),
    )
    http = httpx2.Client(transport=httpx2.MockTransport(server))
    with SkipCap(
        API_KEY, http_client=http, timeouts=Timeouts(request=5.0)
    ) as client:
        client._config._secret_cache.remember("task-0", ("secret-cookie-0",))
        for i in range(1, 1025):
            client._config._secret_cache.remember(f"task-{i}", (f"secret-cookie-{i}",))
        with pytest.raises(NotFoundError) as old_err:
            client.result("task-0")
        assert "secret-cookie-0" in old_err.value.message
        with pytest.raises(NotFoundError) as new_err:
            client.result("task-1024")
        assert "secret-cookie-1024" not in new_err.value.message
        assert "[redacted]" in new_err.value.message


def test_secret_redaction_prefix_overlap_lru_refresh_byte_cap_and_snapshot() -> None:
    longer_cookie = f"{API_KEY}_longer_suffix_999"
    cookies_dict = {"_abck": "secret-snapshot-cookie"}
    task = AkamaiWebTask(
        page_url="https://example.com/",
        cookies=cookies_dict,
        material=AkamaiMaterial(
            family="sensor_v3",
            script_url="https://example.com/s.js",
            script="var x=1;",
        ),
    )

    server = serve(
        reply(
            404,
            {"error": {"code": "task_not_found", "message": f"leaked {longer_cookie}"}},
        ),
        _echo_error_reply(404, "task_not_found", "0"),
        _echo_error_reply(404, "task_not_found", "0"),
        _echo_error_reply(404, "task_not_found", "1"),
        reply(200, {"task_id": "snap-task"}),
        reply(
            404,
            {
                "error": {
                    "code": "task_not_found",
                    "message": "bad secret-snapshot-cookie",
                }
            },
        ),
    )
    http = httpx2.Client(transport=httpx2.MockTransport(server))
    with SkipCap(
        API_KEY, http_client=http, timeouts=Timeouts(request=5.0)
    ) as client:
        # 1. Longer cookie secret sharing prefix with API_KEY is redacted in full.
        overlap_task = AkamaiWebTask(
            page_url="https://example.com/",
            cookies={"_abck": longer_cookie},
            material=AkamaiMaterial(
                family="sensor_v3",
                script_url="https://example.com/s.js",
                script="var x=1;",
            ),
        )
        with pytest.raises(NotFoundError) as overlap_err:
            client.solve(overlap_task)
        assert "_longer_suffix_999" not in overlap_err.value.message
        assert "[redacted]" in overlap_err.value.message

        # 2. result() refreshes LRU position so task-1 is evicted instead of task-0.
        client._config._secret_cache.remember("task-0", ("secret-cookie-0",))
        client._config._secret_cache.remember("task-1", ("secret-cookie-1",))
        for i in range(2, 1024):
            client._config._secret_cache.remember(f"task-{i}", (f"secret-cookie-{i}",))
        with pytest.raises(NotFoundError) as refresh_err:
            client.result("task-0")
        assert "secret-cookie-0" not in refresh_err.value.message
        client._config._secret_cache.remember("task-1024", ("secret-cookie-1024",))
        with pytest.raises(NotFoundError) as kept_err:
            client.result("task-0")
        assert "secret-cookie-0" not in kept_err.value.message
        with pytest.raises(NotFoundError) as ev_err:
            client.result("task-1")
        assert "secret-cookie-1" in ev_err.value.message

        # 3. Byte cap skips single >4 MiB entries and bounds total cached secret bytes.
        huge = "z" * (4 * 1024 * 1024 + 64)
        client._config._secret_cache.remember("task-huge", (huge,))
        assert client._config._secret_cache.for_task("task-huge") == ()
        chunk = "y" * (1500 * 1024)
        client._config._secret_cache.remember("b1", (chunk,))
        client._config._secret_cache.remember("b2", (chunk,))
        client._config._secret_cache.remember("b3", (chunk,))
        assert client._config._secret_cache.for_task("b1") == ()
        assert client._config._secret_cache.for_task("b3") == (chunk,)

        # 4. Synchronous snapshot before _body() protects against prepare-time mutation.
        def mutating_body() -> dict[str, object]:
            built = AkamaiWebTask._body(task)
            cookies_dict["_abck"] = "mutated-during-prepare"
            return built

        object.__setattr__(task, "_body", mutating_body)
        snap_id = client.submit(task)
        with pytest.raises(NotFoundError) as snap_err:
            client.result(snap_id)
        assert "secret-snapshot-cookie" not in snap_err.value.message
        assert "[redacted]" in snap_err.value.message

    # 5. Normalized whitespace-trimmed secrets redact across solve() and result().
    norm_task = AkamaiWebTask(
        material=AkamaiMaterial(
            family="sec_cpt",
            context=" DEMO_sample_context ",
            sec_cpt_cookie=" DEMO_sample_seccpt ",
            sec_cpt_challenge=AkamaiSecCptChallenge(
                token=" DEMO_sample_tok ",
                timestamp=1700000000,
                nonce=" DEMO_sample_nonce ",
                difficulty=1,
                count=1,
            ),
            xhr_overrides=[
                AkamaiXhrOverride(
                    url_contains=" DEMO_sample_url ", status=200, body="ok"
                )
            ],
        )
    )
    norm_server = serve(
        reply(200, {"task_id": "norm-1"}),
        reply(
            404,
            {
                "error": {
                    "code": "task_not_found",
                    "message": (
                        "DEMO_sample_context DEMO_sample_seccpt "
                        "DEMO_sample_tok DEMO_sample_nonce DEMO_sample_url"
                    ),
                }
            },
        ),
    )
    with SkipCap(
        API_KEY,
        http_client=httpx2.Client(transport=httpx2.MockTransport(norm_server)),
    ) as norm_client:
        nid = norm_client.submit(norm_task)
        with pytest.raises(NotFoundError) as n_err:
            norm_client.result(nid)
        for needle in (
            "DEMO_sample_context",
            "DEMO_sample_seccpt",
            "DEMO_sample_tok",
            "DEMO_sample_nonce",
            "DEMO_sample_url",
        ):
            assert needle not in n_err.value.message
