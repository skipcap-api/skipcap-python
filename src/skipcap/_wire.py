"""The wire format: requests, answers, errors and the retry matrix."""

import json
import math
import random
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import cast

from . import codes, errors
from ._models import AkamaiFailure, Billing, Timeouts
from ._tasks import Body

MAX_RETRY_AFTER = 120.0
RATE_LIMIT_PAUSE = 15.0
REDACTED = "[redacted]"
# In Unicode code points, as in every SDK.
MIN_SECRET_LENGTH = 8
UNEXPECTED = "unexpected response"
# 503 answers that mean no task was created, so a retry cannot make a second one.
NOT_CREATED = frozenset({codes.NO_SLOT_AVAILABLE, codes.QUOTA_UNAVAILABLE})
# Waiting for a task ends early only on these answers: the task keeps being
# solved on the server whatever else happens to one request.
ENDS_WAIT = frozenset({400, 401, 403, 404})
RETRY_ON_5XX = frozenset(
    {None, codes.INTERNAL_ERROR, codes.UNKNOWN_STATUS, codes.BALANCE_UNAVAILABLE}
)


@dataclass(frozen=True)
class Request:
    method: str
    path: str
    timeout: float
    params: Mapping[str, str] | None = None
    json: Body | None = None
    idempotency_key: str | None = None


@dataclass(frozen=True)
class Sleep:
    seconds: float


@dataclass(frozen=True)
class Reply:
    status: int
    headers: Mapping[str, str]
    content: bytes


@dataclass(frozen=True)
class Failure:
    """A request that got no HTTP answer.

    Only the kind of the transport error is kept: the error itself may hold
    the request with its Authorization header.
    """

    sent: bool
    """The request may have reached the API."""
    timeout: bool
    kind: str


@dataclass(frozen=True)
class Settings:
    timeouts: Timeouts
    attempts: int
    idempotency: bool
    now: Callable[[], float]
    secrets: tuple[str, ...]
    """Values replaced with [redacted] in every error."""


def decode(content: bytes) -> object:
    try:
        return cast(object, json.loads(content))
    except ValueError:
        return None


def fields(value: object) -> Mapping[str, object]:
    return cast("dict[str, object]", value) if isinstance(value, dict) else {}


def billing(value: object, secrets: tuple[str, ...] = ()) -> Billing | None:
    """Billing of a finished task; None when missing or malformed."""
    data = fields(value)
    charged = data.get("charged")
    if not isinstance(charged, bool):
        return None
    reason = data.get("reason")
    return Billing(
        charged=charged,
        reason=redact_text(reason, secrets) if isinstance(reason, str) else None,
    )


def _ordered_secrets(secrets: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(sorted(dict.fromkeys(secrets), key=lambda s: (-len(s), s)))


def secret_tokens(settings: Settings) -> tuple[str, ...]:
    """Free-text secret substrings filtered by MIN_SECRET_LENGTH, longest first."""
    return _ordered_secrets(
        tuple(s for s in settings.secrets if len(s) >= MIN_SECRET_LENGTH)
    )


def exact_secret_tokens(settings: Settings) -> frozenset[str]:
    """Non-empty credential values redacted under explicit credential JSON keys."""
    return frozenset(s for s in settings.secrets if s)


def redact_text(value: str, secrets: tuple[str, ...]) -> str:
    for secret in _ordered_secrets(secrets):
        value = value.replace(secret, REDACTED)
    return value


def akamai_failure(
    value: object, secrets: tuple[str, ...] = ()
) -> AkamaiFailure | None:
    """Structured failure details for Akamai tasks; None when absent or malformed."""
    data = fields(value)
    code = data.get("code")
    disposition = data.get("disposition")
    retryable = data.get("retryable")
    if (
        not isinstance(code, str)
        or not isinstance(disposition, str)
        or not isinstance(retryable, bool)
    ):
        return None
    return AkamaiFailure(
        code=redact_text(code, secrets),
        disposition=redact_text(disposition, secrets),
        retryable=retryable,
    )


def error_code(body: object, content: bytes) -> tuple[str | None, str]:
    error = fields(fields(body).get("error"))
    code = error.get("code")
    message = error.get("message")
    text = message if isinstance(message, str) else ""
    if isinstance(code, str) or text:
        return (code if isinstance(code, str) else None), text
    # Too many requests comes as plain text or as {"status":0,"request":...}.
    request = fields(body).get("request")
    if isinstance(request, str) and fields(body).get("status") == 0:
        return request, ""
    if body is None and content.strip() == codes.ERROR_RATE_LIMIT.encode():
        return codes.ERROR_RATE_LIMIT, ""
    return None, ""


def code_of(reply: Reply) -> str | None:
    return error_code(decode(reply.content), reply.content)[0]


SENSITIVE_CREDENTIAL_FIELDS = frozenset(
    {
        "password",
        "proxy_password",
        "proxypassword",
        "login",
        "proxy_login",
        "proxylogin",
    }
)


def _redact_ordered(
    value: object,
    secrets: tuple[str, ...],
    exact_field_secrets: frozenset[str],
) -> object:
    if isinstance(value, str):
        for secret in secrets:
            value = value.replace(secret, REDACTED)
        return value
    if isinstance(value, dict):
        return {
            key: (
                item
                if key == "task_id"
                else (
                    REDACTED
                    if isinstance(key, str)
                    and key.lower() in SENSITIVE_CREDENTIAL_FIELDS
                    and isinstance(item, str)
                    and item in exact_field_secrets
                    else _redact_ordered(item, secrets, exact_field_secrets)
                )
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_ordered(item, secrets, exact_field_secrets) for item in value]
    return value


def redact(
    value: object,
    secrets: tuple[str, ...],
    exact_field_secrets: frozenset[str] = frozenset(),
) -> object:
    """A display copy of ``value`` without the secrets; task_id is kept as is."""
    return _redact_ordered(value, _ordered_secrets(secrets), exact_field_secrets)


def error_kind(status: int, code: str | None) -> type[errors.APIError]:
    if status >= 500:
        return errors.ServerError
    if status == 401:
        return errors.AuthenticationError
    if status == 429:
        if code == codes.QUOTA_EXCEEDED:
            return errors.QuotaExceededError
        if code == codes.ERROR_RATE_LIMIT:
            return errors.RateLimitError
        return errors.APIError
    if status == 402 and code in (codes.INSUFFICIENT_BALANCE, None):
        return errors.InsufficientBalanceError
    if status in (400, 422) or (status == 409 and code == codes.IDEMPOTENCY_CONFLICT):
        return errors.InvalidRequestError
    if status == 404:
        return errors.NotFoundError
    return errors.APIError


def api_error(
    reply: Reply, settings: Settings, message: str | None = None
) -> errors.APIError:
    body = decode(reply.content)
    code, server_message = error_code(body, reply.content)
    if code is None and reply.status == 402:
        code = codes.INSUFFICIENT_BALANCE
    stored: object = body
    if body is None:
        stored = reply.content.decode("utf-8", "replace")
    elif message == UNEXPECTED and 200 <= reply.status < 300 and isinstance(body, dict):
        stored = {key: value for key, value in body.items() if key != "answer"}
    # Free-text replacement keeps MIN_SECRET_LENGTH so short words never garble prose,
    # while explicit JSON credential fields redact exact matches of any length.
    secrets = secret_tokens(settings)
    exact_field_secrets = exact_secret_tokens(settings)
    redacted_body = redact(stored, secrets, exact_field_secrets)
    error_obj = fields(fields(redacted_body).get("error"))
    req_id = reply.headers.get("x-request-id")
    return error_kind(reply.status, code)(
        redact_text(message or server_message or "the API returned an error", secrets),
        status=reply.status,
        code=redact_text(code, secrets) if code is not None else None,
        request_id=redact_text(req_id, secrets) if req_id is not None else None,
        body=redacted_body,
        akamai_failure=akamai_failure(error_obj.get("akamai_failure"), secrets),
    )


def unexpected(reply: Reply, settings: Settings) -> errors.APIError:
    return api_error(reply, settings, UNEXPECTED)


def connection_error(request: Request, failure: Failure) -> errors.ConnectionError:
    target = f"{request.method} {request.path}"
    if failure.timeout:
        return errors.TimeoutError(f"{target} timed out after {request.timeout:g} s")
    return errors.ConnectionError(f"{target} failed: {failure.kind}")


def error_of(
    request: Request, outcome: Reply | Failure, settings: Settings
) -> errors.SkipCapError:
    if isinstance(outcome, Reply):
        return api_error(outcome, settings)
    return connection_error(request, outcome)


def retryable(outcome: Reply | Failure, request: Request, safe: bool) -> bool:
    """Retry matrix: ``safe`` requests cannot create a second task."""
    if isinstance(outcome, Failure):
        return safe or not outcome.sent
    code = code_of(outcome)
    if outcome.status == 429:
        # A balance 429 whose body broke off is still the limit; its
        # Retry-After, if any, decides the repeat.
        cut = not outcome.content and request.path == "/api/balance"
        return code == codes.ERROR_RATE_LIMIT or cut
    if outcome.status == 503:
        if code in NOT_CREATED:
            return True
        # No task was created; the retry carries the same key.
        if code == codes.IDEMPOTENCY_UNAVAILABLE:
            return request.idempotency_key is not None
    return safe and outcome.status >= 500 and code in RETRY_ON_5XX


def retry_after(reply: Reply) -> float | None:
    """Seconds of a Retry-After header; a value that is not a number is ignored."""
    try:
        seconds = float(reply.headers.get("retry-after", ""))
    except ValueError:
        return None
    return None if math.isnan(seconds) else max(seconds, 0.0)


def server_pause(outcome: Reply | Failure) -> float | None:
    """The pause the API asked for, capped at MAX_RETRY_AFTER."""
    if not isinstance(outcome, Reply):
        return None
    seconds = retry_after(outcome)
    if seconds is not None:
        return min(seconds, MAX_RETRY_AFTER)
    if outcome.status == 429 and code_of(outcome) == codes.ERROR_RATE_LIMIT:
        return RATE_LIMIT_PAUSE
    return None


def backoff(retry: int) -> float:
    return min(0.5 * 2.0 ** min(retry, 4), 8.0) * (1 - random.uniform(0, 0.25))


def pause(outcome: Reply | Failure, retry: int) -> float | None:
    """Seconds before the next retry, or None when the API says not to retry."""
    if isinstance(outcome, Reply):
        seconds = retry_after(outcome)
        if seconds is not None and seconds > MAX_RETRY_AFTER:
            return None
    server = server_pause(outcome)
    return backoff(retry) if server is None else server


def solve_timeout_task(reply: Reply) -> str | None:
    """The task_id of a 504 ``solve_timeout`` answer of POST /api/solve."""
    if reply.status != 504:
        return None
    body = decode(reply.content)
    task_id = fields(body).get("task_id")
    code, _ = error_code(body, reply.content)
    return task_id if code == codes.SOLVE_TIMEOUT and isinstance(task_id, str) else None


def keeps_waiting(outcome: Reply | Failure) -> bool:
    """Whether waiting for a task goes on after this failed request."""
    if isinstance(outcome, Failure):
        return True
    if code_of(outcome) == codes.QUOTA_EXCEEDED or outcome.status in ENDS_WAIT:
        return False
    # Covers POLL_AGAIN_CODES: ERROR_RATE_LIMIT comes with 429, the others with
    # 500. A 429 without a code, such as a gateway page, is waited out too.
    return outcome.status == 429 or outcome.status >= 500
