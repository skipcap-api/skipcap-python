import httpx2
import pytest

from skipcap import Billing, Solution, TaskFailedError, codes

from .conftest import RECAPTCHA_SITE as SITE
from .conftest import TASK_ID, Runner, reply, serve


def completed_with(billing: object) -> httpx2.Response:
    return reply(
        200,
        {
            "task_id": TASK_ID,
            "status": "completed",
            "answer": "03AF-token",
            "billing": billing,
        },
    )


def proxy_failed(billing: object) -> httpx2.Response:
    return reply(
        200,
        {
            "task_id": TASK_ID,
            "status": "failed",
            "error": {"code": "proxy_unreachable", "message": "ERROR_BAD_PROXY"},
            "billing": billing,
        },
    )


def solve(run: Runner, response: httpx2.Response) -> object:
    return run(serve(response), lambda c: c.recaptcha_v2(**SITE))


def failure(run: Runner, response: httpx2.Response) -> TaskFailedError:
    with pytest.raises(TaskFailedError) as info:
        solve(run, response)
    return info.value


def test_completed_with_billing(run: Runner) -> None:
    solution = solve(run, completed_with({"charged": True}))
    assert isinstance(solution, Solution)
    assert solution.billing == Billing(charged=True)
    assert solution.billing.reason is None


def test_failed_proxy_task_is_free(run: Runner) -> None:
    error = failure(
        run, proxy_failed({"charged": False, "reason": "client_proxy_failure"})
    )
    assert error.code == codes.PROXY_UNREACHABLE
    assert error.billing == Billing(charged=False, reason="client_proxy_failure")


def test_failed_proxy_task_over_the_limit_is_charged(run: Runner) -> None:
    error = failure(
        run, proxy_failed({"charged": True, "reason": "client_proxy_failure_limit"})
    )
    assert error.billing == Billing(charged=True, reason="client_proxy_failure_limit")


def page_failed(billing: object) -> httpx2.Response:
    return reply(
        200,
        {
            "task_id": TASK_ID,
            "status": "failed",
            "error": {"code": "solver_error", "message": codes.ERROR_RECAPTCHA_PARAMS},
            "billing": billing,
        },
    )


def test_failed_page_task_is_free(run: Runner) -> None:
    error = failure(
        run, page_failed({"charged": False, "reason": "client_page_failure"})
    )
    assert error.code == codes.ERROR_RECAPTCHA_PARAMS
    assert error.billing == Billing(charged=False, reason="client_page_failure")


def test_failed_page_task_over_the_limit_is_charged(run: Runner) -> None:
    error = failure(
        run, page_failed({"charged": True, "reason": "client_page_failure_limit"})
    )
    assert error.code == codes.ERROR_RECAPTCHA_PARAMS
    assert error.billing == Billing(charged=True, reason="client_page_failure_limit")


def test_unknown_reason_is_kept(run: Runner) -> None:
    solution = solve(run, completed_with({"charged": False, "reason": "promo"}))
    assert isinstance(solution, Solution)
    assert solution.billing == Billing(charged=False, reason="promo")


def test_billing_absent(run: Runner) -> None:
    server = serve(
        reply(200, {"task_id": TASK_ID, "status": "completed", "answer": "tok"})
    )
    solution = run(server, lambda c: c.recaptcha_v2(**SITE))
    assert isinstance(solution, Solution)
    assert solution.billing is None
    error = failure(
        run,
        reply(
            200,
            {
                "task_id": TASK_ID,
                "status": "failed",
                "error": {"code": "proxy_unreachable", "message": "ERROR_BAD_PROXY"},
            },
        ),
    )
    assert error.billing is None


@pytest.mark.parametrize(
    "billing",
    [None, "charged", [True], {}, {"charged": "true"}, {"charged": 1}],
    ids=["null", "string", "list", "empty", "charged-string", "charged-number"],
)
def test_malformed_billing_is_none(run: Runner, billing: object) -> None:
    solution = solve(run, completed_with(billing))
    assert isinstance(solution, Solution)
    assert solution.billing is None
    assert failure(run, proxy_failed(billing)).billing is None


def test_malformed_reason_is_dropped(run: Runner) -> None:
    solution = solve(run, completed_with({"charged": True, "reason": 7}))
    assert isinstance(solution, Solution)
    assert solution.billing == Billing(charged=True)
