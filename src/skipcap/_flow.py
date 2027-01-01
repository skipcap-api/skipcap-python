"""What the clients do, without doing any I/O.

Each flow is a generator: it yields a Request or a Sleep, and the client sends
back the Reply or Failure of every Request. So retries, deadlines and parsing
are written once for SkipCap and AsyncSkipCap.
"""

import re
import uuid
from collections.abc import Callable, Generator, Mapping
from dataclasses import replace
from typing import Literal, TypeAlias, TypeVar, cast

from . import _wire as wire
from . import codes, errors
from ._models import Balance, Solution, check_seconds
from ._tasks import Body, Task
from ._wire import Failure, Reply, Request, Settings, Sleep

MAX_RETRIES = 2
RESEND_PAUSE = 10.0
MAX_WAIT = 60
# Room left in a waiting request after the time the API is asked to wait.
WAIT_MARGIN = 5

# GET /api/result is asked again for the same task after these codes.
POLL_AGAIN_CODES = frozenset(
    {codes.ERROR_RATE_LIMIT, codes.INTERNAL_ERROR, codes.UNKNOWN_STATUS}
)
# A new task is sent after a task failed with one of these codes.
RESEND_CODES = frozenset(
    {
        codes.ERROR_CAPTCHA_UNSOLVABLE,
        codes.ERROR_TURNSTILE_TIMEOUT,
        codes.ERROR_INTERNAL_ERROR,
        codes.ERROR_NO_SLOT_AVAILABLE,
        codes.RUNTIME_FAILED,
        codes.SOLVER_DEADLINE_EXCEEDED,
    }
)

# The format of every sum in GET /api/balance.
SUM = re.compile(r"[0-9]+\.[0-9]{4}")
# The shape and the ranges of an RFC 3339 time, the same rule in every SDK: no
# calendar check (2027-02-30 passes) and no local time zone.
TIME = re.compile(
    r"[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?"
    r"(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])"
)

ReportResult: TypeAlias = Literal["good", "bad"]


_T = TypeVar("_T")
Flow: TypeAlias = Generator[Request | Sleep, Reply | Failure | None, _T]


def _exchange(request: Request) -> Flow[Reply | Failure]:
    outcome = yield request
    if outcome is None:
        raise RuntimeError("the client sent no outcome for a request")
    return outcome


def _out_of_time(deadline: float | None, settings: Settings) -> bool:
    return deadline is not None and settings.now() >= deadline


def call(
    request: Request,
    settings: Settings,
    *,
    safe: bool,
    deadline: float | None = None,
    task_id: str | None = None,
    accept_solve_timeout: bool = False,
) -> Flow[Reply]:
    """One HTTP call with its retries; returns a 2xx Reply or raises."""
    retry = 0
    while True:
        budget = request.timeout
        if deadline is not None:
            budget = min(budget, deadline - settings.now())
            if budget <= 0:
                raise errors.DeadlineExceededError(task_id)
        attempt = replace(request, timeout=budget)
        outcome = yield from _exchange(attempt)
        if isinstance(outcome, Reply):
            # An answer that arrives right at the deadline is still used.
            if 200 <= outcome.status < 300:
                return outcome
            if accept_solve_timeout and wire.solve_timeout_task(outcome):
                return outcome
        error = wire.error_of(attempt, outcome, settings)
        # Only a temporary failure turns into the deadline; a final error such
        # as a wrong API token keeps its own type.
        if wire.keeps_waiting(outcome) and _out_of_time(deadline, settings):
            raise errors.DeadlineExceededError(task_id) from error
        pause = None
        if retry < MAX_RETRIES and wire.retryable(outcome, request, safe):
            pause = wire.pause(outcome, retry)
        if pause is None or _balance_limited(request, outcome):
            raise error
        if deadline is not None and settings.now() + pause >= deadline:
            raise errors.DeadlineExceededError(task_id) from error
        yield Sleep(pause)
        retry += 1


def _balance_limited(request: Request, outcome: Reply | Failure) -> bool:
    """The balance limit is counted per minute, so a repeat without a
    Retry-After of the API would only be refused again."""
    return (
        request.path == "/api/balance"
        and isinstance(outcome, Reply)
        and outcome.status == 429
        and wire.retry_after(outcome) is None
    )


def _task_state(
    reply: Reply, settings: Settings, requested: str | None = None
) -> tuple[str, Solution | None]:
    """The task_id and the Solution of a task result; None while processing."""
    body = wire.fields(wire.decode(reply.content))
    task_id = body.get("task_id")
    status = body.get("status")
    if status == "processing" and task_id is None and requested is not None:
        return requested, None
    if not isinstance(task_id, str):
        raise wire.unexpected(reply, settings)
    if status == "processing":
        return task_id, None
    metadata = wire.fields(body.get("metadata"))
    if status == "completed" and isinstance(body.get("answer"), str):
        solve_time_ms = metadata.get("solve_time_ms")
        user_agent = metadata.get("user_agent")
        resp_key = metadata.get("resp_key")
        return task_id, Solution(
            task_id=task_id,
            answer=cast(str, body["answer"]),
            solve_time_ms=(
                solve_time_ms
                if isinstance(solve_time_ms, int)
                and not isinstance(solve_time_ms, bool)
                else None
            ),
            user_agent=user_agent if isinstance(user_agent, str) else None,
            request_id=reply.headers.get("x-request-id"),
            metadata=metadata,
            billing=wire.billing(body.get("billing")),
            resp_key=resp_key if isinstance(resp_key, str) else None,
        )
    secrets = wire.secret_tokens(settings)
    exact_field_secrets = wire.exact_secret_tokens(settings)
    redacted_body = wire.fields(wire.redact(body, secrets, exact_field_secrets))
    redacted_error = wire.fields(redacted_body.get("error"))
    error = wire.fields(body.get("error"))
    code = error.get("code")
    message = error.get("message")
    if status == "failed" and isinstance(code, str):
        # Every CAPTCHA task fails with solver_error; message names the reason.
        if code == "solver_error" and isinstance(message, str) and message:
            code = message
        raise errors.TaskFailedError(
            task_id,
            wire.redact_text(code, secrets),
            billing=wire.billing(redacted_body.get("billing"), secrets),
            akamai_failure=wire.akamai_failure(
                redacted_error.get("akamai_failure"), secrets
            ),
        )
    raise wire.unexpected(reply, settings)


def _new_key(given: str | None, settings: Settings) -> str | None:
    if given is not None:
        return given
    return str(uuid.uuid4()) if settings.idempotency else None


def _create(
    path: str,
    timeout: float,
    body: Body,
    key: str | None,
    settings: Settings,
    deadline: float | None = None,
) -> Flow[Reply]:
    return call(
        Request("POST", path, timeout, json=body, idempotency_key=key),
        settings,
        safe=key is not None,
        deadline=deadline,
        accept_solve_timeout=path == "/api/solve",
    )


def _result_request(
    task_id: str, deadline: float, interval: float | None, settings: Settings
) -> Request | None:
    """The next GET /api/result, or None when no time is left for it."""
    remaining = deadline - settings.now()
    if interval is not None:
        if remaining <= 0:
            return None
        timeout = min(settings.timeouts.request, remaining)
        return Request("GET", "/api/result", timeout, {"task_id": task_id})
    if remaining < 1:
        return None
    timeout = min(settings.timeouts.long_request, remaining + WAIT_MARGIN)
    wait = min(MAX_WAIT, int(remaining), int(timeout - WAIT_MARGIN))
    params = {"task_id": task_id, "wait": str(wait)}
    return Request("GET", "/api/result", timeout, params)


def wait_for(
    task_id: str, deadline: float, settings: Settings, interval: float | None
) -> Flow[Solution]:
    """Wait for the task until it finishes or the deadline passes.

    Without ``interval`` the API holds each request until the task finishes;
    with it the task is asked for every ``interval`` seconds. Temporary
    failures do not end the wait; the deadline does.
    """
    retry = 0
    last_error: errors.SkipCapError | None = None
    while True:
        request = _result_request(task_id, deadline, interval, settings)
        if request is None:
            raise errors.DeadlineExceededError(task_id) from last_error
        outcome = yield from _exchange(request)
        if isinstance(outcome, Reply) and 200 <= outcome.status < 300:
            _, solution = _task_state(outcome, settings, task_id)
            if solution is not None:
                return solution
            retry, last_error = 0, None
            if interval is None:
                continue
            pause = interval
        else:
            last_error = wire.error_of(request, outcome, settings)
            if not wire.keeps_waiting(outcome):
                raise last_error
            server = wire.server_pause(outcome)
            if interval is not None and retry >= MAX_RETRIES:
                # This request is out of retries; the next poll comes on time,
                # or later if the API asked for a longer pause.
                pause = max(interval, server or 0.0)
                retry = 0
            else:
                pause = wire.backoff(retry) if server is None else server
                retry += 1
        if settings.now() + pause >= deadline:
            raise errors.DeadlineExceededError(task_id) from last_error
        yield Sleep(pause)


def _solve_once(
    body: Body,
    key: str | None,
    deadline: float,
    settings: Settings,
    *,
    on_task_id: Callable[[str], None] | None = None,
) -> Flow[Solution]:
    reply = yield from _create(
        "/api/solve", settings.timeouts.long_request, body, key, settings, deadline
    )
    task_id = wire.solve_timeout_task(reply)
    if task_id is None:
        try:
            task_id, solution = _task_state(reply, settings)
        except errors.TaskFailedError as failure:
            if on_task_id is not None and failure.task_id:
                on_task_id(failure.task_id)
            raise
        if on_task_id is not None and task_id:
            on_task_id(task_id)
        if solution is not None:
            return solution
    elif on_task_id is not None:
        on_task_id(task_id)
    # The server stopped waiting; the same task is waited for, not a new one.
    return (yield from wait_for(task_id, deadline, settings, None))


def solve_deadline(task: Task, settings: Settings, deadline: float | None) -> float:
    """Seconds the whole solve() call may take."""
    if deadline is None:
        timeouts = settings.timeouts
        return timeouts.image_deadline if task._quick else timeouts.token_deadline
    check_seconds("deadline", deadline)
    return deadline


def solve_attempts(settings: Settings, attempts: int | None) -> int:
    resolved = settings.attempts if attempts is None else attempts
    if isinstance(resolved, bool) or not isinstance(resolved, int):
        raise TypeError("attempts must be an int")
    if resolved < 1:
        raise ValueError("attempts must be at least 1")
    return resolved


def solve(
    task: Task,
    body: Body,
    settings: Settings,
    *,
    end: float,
    attempts: int | None,
    idempotency_key: str | None,
    on_task_id: Callable[[str], None] | None = None,
) -> Flow[Solution]:
    attempts = solve_attempts(settings, attempts)
    # A new task needs a new key, and a key given by the caller is never replaced.
    if idempotency_key is not None or not task._resendable:
        attempts = 1
    attempt = 1
    while True:
        key = _new_key(idempotency_key, settings)
        try:
            return (
                yield from _solve_once(
                    body, key, end, settings, on_task_id=on_task_id
                )
            )
        except errors.TaskFailedError as failure:
            if attempt >= attempts or failure.code not in RESEND_CODES:
                raise
            if settings.now() + RESEND_PAUSE >= end:
                raise errors.DeadlineExceededError(failure.task_id) from failure
        yield Sleep(RESEND_PAUSE)
        attempt += 1


def submit(body: Body, settings: Settings, *, idempotency_key: str | None) -> Flow[str]:
    key = _new_key(idempotency_key, settings)
    reply = yield from _create(
        "/api/submit", settings.timeouts.request, body, key, settings
    )
    task_id = wire.fields(wire.decode(reply.content)).get("task_id")
    if not isinstance(task_id, str):
        raise wire.unexpected(reply, settings)
    return task_id


def result(task_id: str, settings: Settings, *, wait: int) -> Flow[Solution | None]:
    if isinstance(wait, bool) or not isinstance(wait, int):
        raise TypeError("wait must be an int")
    if not 0 <= wait <= MAX_WAIT:
        raise ValueError(f"wait must be from 0 to {MAX_WAIT} seconds")
    params = {"task_id": task_id}
    timeout = settings.timeouts.request
    if wait:
        params["wait"] = str(wait)
        timeout = settings.timeouts.long_request
    reply = yield from call(
        Request("GET", "/api/result", timeout, params),
        settings,
        safe=True,
        task_id=task_id,
    )
    return _task_state(reply, settings, task_id)[1]


def wait(
    task_id: str,
    settings: Settings,
    *,
    started: float,
    interval: float | None,
    deadline: float | None,
) -> Flow[Solution]:
    timeouts = settings.timeouts
    if interval is not None:
        check_seconds("interval", interval, positive=True)
    if deadline is None:
        deadline = (
            timeouts.token_deadline if interval is None else timeouts.poll_deadline
        )
    check_seconds("deadline", deadline)
    return (yield from wait_for(task_id, started + deadline, settings, interval))


def report(task_id: str, settings: Settings, *, result: ReportResult) -> Flow[None]:
    if result not in ("good", "bad"):
        raise ValueError('result must be "good" or "bad"')
    yield from call(
        Request(
            "POST",
            "/api/report",
            settings.timeouts.request,
            json={"task_id": task_id, "result": result},
        ),
        settings,
        safe=True,
        task_id=task_id,
    )


def balance(settings: Settings) -> Flow[Balance]:
    reply = yield from call(
        Request("GET", "/api/balance", settings.timeouts.request),
        settings,
        safe=True,
    )
    found = _balance_of(wire.fields(wire.decode(reply.content)))
    if found is None:
        raise wire.unexpected(reply, settings)
    return found


def _sum(value: object) -> str | None:
    return value if isinstance(value, str) and SUM.fullmatch(value) else None


def _time(value: object) -> bool:
    return isinstance(value, str) and TIME.fullmatch(value) is not None


def _balance_of(body: Mapping[str, object]) -> Balance | None:
    """The Balance of an answer of GET /api/balance; None when it is not one."""
    limited = body.get("limited")
    # Sums in another currency would be misread as dollars.
    if body.get("currency") != "USD" or not isinstance(limited, bool):
        return None
    if not limited:
        return Balance(limited=False)
    real, bonus, frozen, available = (
        _sum(body.get(name)) for name in ("real", "bonus", "frozen", "available")
    )
    expires_at = body.get("bonus_expires_at")
    expiring = body.get("bonus_expiring")
    if real is None or bonus is None or frozen is None or available is None:
        return None
    # The expiry and its sum come together, or neither does.
    if (expires_at is None) != (expiring is None):
        return None
    if expires_at is not None and (not _time(expires_at) or _sum(expiring) is None):
        return None
    return Balance(
        limited=True,
        real=real,
        bonus=bonus,
        frozen=frozen,
        available=available,
        bonus_expires_at=cast("str | None", expires_at),
        bonus_expiring=_sum(expiring),
    )
