"""Exceptions raised by the SkipCap client.

::

    SkipCapError
    ├── ConnectionError               the request did not reach the API
    │   └── TimeoutError
    ├── APIError                      the API answered with an error
    │   ├── AuthenticationError       401
    │   ├── RateLimitError            429 ERROR_RATE_LIMIT
    │   ├── QuotaExceededError        429 quota_exceeded
    │   ├── InsufficientBalanceError  402 insufficient_balance
    │   ├── InvalidRequestError       400, 422, 409 idempotency_conflict
    │   ├── NotFoundError             404
    │   └── ServerError               5xx
    ├── TaskFailedError               the task was not solved
    └── DeadlineExceededError         the task did not finish in time

No message carries the API token, the image, the task proxy or the answer.
"""

import builtins

from ._models import AkamaiFailure, Billing


class SkipCapError(Exception):
    """Base class of every error raised by this package."""


# Also subclasses of the built-in exceptions, so ``except ConnectionError``
# catches them whichever of the two names is in scope.
class ConnectionError(SkipCapError, builtins.ConnectionError):
    """The request did not reach the API, or its answer did not come back."""


class TimeoutError(ConnectionError, builtins.TimeoutError):
    """The request took longer than its timeout."""


class APIError(SkipCapError):
    """The API answered with an error.

    ``code`` is the error code from :mod:`skipcap.codes`, a code unknown to this
    version as a plain string, or ``None`` when the answer had no code.
    ``body`` is the decoded JSON body, or the raw text when it was not JSON.
    """

    def __init__(
        self,
        message: str,
        *,
        status: int,
        code: str | None,
        request_id: str | None,
        body: object,
        akamai_failure: AkamaiFailure | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code
        self.request_id = request_id
        self.body = body
        self.akamai_failure = akamai_failure

    def __str__(self) -> str:
        text = f"HTTP {self.status}"
        if self.code:
            text += f" {self.code}"
        text += f": {self.message}"
        if self.request_id:
            text += f" (request ID {self.request_id})"
        return text


class AuthenticationError(APIError):
    """HTTP 401: the API token is missing or not valid."""


class RateLimitError(APIError):
    """HTTP 429 ``ERROR_RATE_LIMIT``: too many requests, slow down."""


class QuotaExceededError(APIError):
    """HTTP 429 ``quota_exceeded``: the quota of the API token is used up."""


class InsufficientBalanceError(APIError):
    """HTTP 402 ``insufficient_balance``: the balance is too low for this task.

    Top up the balance in the dashboard; :meth:`SkipCap.balance` shows it.
    """


class InvalidRequestError(APIError):
    """HTTP 400 or 422, or 409 ``idempotency_conflict``: fix the request.

    ``idempotency_conflict`` means one ``Idempotency-Key`` was sent with two
    different tasks.
    """


class NotFoundError(APIError):
    """HTTP 404: no such task for this API token."""


class ServerError(APIError):
    """HTTP 5xx."""


class TaskFailedError(SkipCapError):
    """The task finished without an answer; ``code`` says why.

    ``billing`` says whether the task was charged; it is ``None`` when the API
    did not say.
    """

    def __init__(
        self,
        task_id: str,
        code: str,
        *,
        billing: Billing | None = None,
        akamai_failure: AkamaiFailure | None = None,
    ) -> None:
        super().__init__(f"task {task_id} failed: {code}")
        self.task_id = task_id
        self.code = code
        self.billing = billing
        self.akamai_failure = akamai_failure


class DeadlineExceededError(SkipCapError):
    """The task did not finish before the deadline of the call.

    ``task_id`` is ``None`` when the deadline passed before the API returned
    one. The task may still finish later; ``result(task_id)`` shows it.
    """

    def __init__(self, task_id: str | None) -> None:
        subject = f"task {task_id}" if task_id else "the task"
        super().__init__(f"{subject} did not finish before the deadline")
        self.task_id = task_id
