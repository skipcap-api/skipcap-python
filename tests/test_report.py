import contextlib

import pytest

from skipcap import APIError, SkipCapError, codes

from .conftest import (
    RECAPTCHA_SITE as SITE,
)
from .conftest import (
    TASK_ID,
    Runner,
    completed,
    error,
    failed,
    reply,
    serve,
    solve_timeout,
)


@pytest.mark.parametrize("result", ["good", "bad"])
def test_report(run: Runner, result: str) -> None:
    server = serve(
        reply(200, {"task_id": TASK_ID, "result": result, "status": "recorded"})
    )
    assert run(server, lambda c: c.report(TASK_ID, result)) is None  # type: ignore[arg-type]
    assert server.paths() == ["POST /api/report"]
    assert server.bodies() == [{"task_id": TASK_ID, "result": result}]


def test_report_rejects_other_values(run: Runner) -> None:
    with pytest.raises(ValueError):
        run(serve(), lambda c: c.report(TASK_ID, "ok"))  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "code", [codes.TASK_NOT_COMPLETED, codes.REPORT_WINDOW_EXPIRED]
)
def test_report_409_is_not_retried(run: Runner, code: str) -> None:
    server = serve(error(409, code))
    with pytest.raises(APIError) as info:
        run(server, lambda c: c.report(TASK_ID, "bad"))
    assert info.value.status == 409 and info.value.code == code
    assert len(server.requests) == 1


def test_report_is_retried_on_5xx(run: Runner) -> None:
    server = serve(error(500, codes.INTERNAL_ERROR), reply(200, {"status": "recorded"}))
    run(server, lambda c: c.report(TASK_ID, "good"))
    assert len(server.requests) == 2


def test_report_is_never_sent_automatically(run: Runner) -> None:
    flows = [
        serve(completed("tok")),
        serve(
            failed(codes.ERROR_CAPTCHA_UNSOLVABLE),
            failed(codes.ERROR_CAPTCHA_UNSOLVABLE),
        ),
        serve(solve_timeout(), failed(codes.SOLVE_TIMEOUT)),
    ]
    for server in flows:
        with contextlib.suppress(SkipCapError):
            run(server, lambda c: c.recaptcha_v2(**SITE))
        assert "POST /api/report" not in server.paths()
