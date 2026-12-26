import copy
import os
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from types import TracebackType
from typing import Generic, Self, TypeVar

import anyio
import anyio.to_thread
import httpx2

from . import _flow, errors
from ._flow import Flow, ReportResult
from ._methods import _TaskMethods
from ._models import Balance, Solution, Timeouts
from ._tasks import Body, Task
from ._version import __version__
from ._wire import Failure, Reply, Request, Settings, Sleep

DEFAULT_BASE_URL = "https://api.skipcap.io"
USER_AGENT = f"skipcap-python/{__version__}"

_T = TypeVar("_T")
_H = TypeVar("_H", httpx2.Client, httpx2.AsyncClient)
# The async client bounds a whole request by its timeout plus this grace, so
# that httpx2's own timeouts, which tell the connect phase apart, fire first.
_ASYNC_GRACE = 1.0


@dataclass(frozen=True)
class _Config:
    api_key: str = field(repr=False)
    base_url: str
    timeouts: Timeouts
    attempts: int
    idempotency: bool

    @classmethod
    def create(
        cls,
        api_key: str | None,
        base_url: str | None,
        timeouts: Timeouts | None,
        attempts: int,
        idempotency: bool,
    ) -> "_Config":
        api_key = api_key or os.environ.get("SKIPCAP_API_KEY")
        if not api_key:
            raise errors.SkipCapError(
                "no API token: pass api_key or set SKIPCAP_API_KEY"
            )
        if isinstance(attempts, bool) or not isinstance(attempts, int):
            raise TypeError("attempts must be an int")
        if attempts < 1:
            raise ValueError("attempts must be at least 1")
        base_url = base_url or os.environ.get("SKIPCAP_BASE_URL") or DEFAULT_BASE_URL
        return cls(
            api_key=api_key,
            base_url=base_url.rstrip("/"),
            timeouts=timeouts or Timeouts(),
            attempts=attempts,
            idempotency=idempotency,
        )

    def headers(self, request: Request) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
        }
        if request.idempotency_key is not None:
            headers["Idempotency-Key"] = request.idempotency_key
        return headers

    def build(
        self, http: httpx2.Client | httpx2.AsyncClient, request: Request
    ) -> httpx2.Request:
        return http.build_request(
            request.method,
            self.base_url + request.path,
            params=request.params,
            json=request.json,
            headers=self.headers(request),
            timeout=self.timeout(request),
        )

    def timeout(self, request: Request) -> httpx2.Timeout:
        # Waiting for a free connection must not fail before the request would.
        return httpx2.Timeout(
            request.timeout,
            connect=min(self.timeouts.connect, request.timeout),
            pool=request.timeout,
        )


def _failure(error: httpx2.RequestError) -> Failure:
    before_send = isinstance(
        error,
        (
            httpx2.ConnectError,
            httpx2.ConnectTimeout,
            httpx2.PoolTimeout,
            httpx2.ProxyError,
        ),
    )
    return Failure(
        sent=not before_send,
        timeout=isinstance(error, httpx2.TimeoutException),
        kind=type(error).__name__,
    )


def _reply(response: httpx2.Response) -> Reply:
    return Reply(response.status_code, response.headers, response.content)


# A 402 or 429 is acted on by its status and headers even without its body: a
# repeat after a 402 could create a paid task once money is there, and a repeat
# inside the limit window only meets the same limit.
_BY_STATUS = frozenset({402, 429})


def _unread(response: httpx2.Response, error: httpx2.RequestError) -> Reply | Failure:
    """A response whose body broke off."""
    if response.status_code in _BY_STATUS:
        return Reply(response.status_code, response.headers, b"")
    return _failure(error)


# No cap on parallel requests: as many calls may run at once as the caller starts.
_LIMITS = httpx2.Limits(max_connections=None, max_keepalive_connections=100)


def _new_http_client() -> httpx2.Client:
    return httpx2.Client(limits=_LIMITS, follow_redirects=False)


def _new_async_http_client() -> httpx2.AsyncClient:
    return httpx2.AsyncClient(limits=_LIMITS, follow_redirects=False)


class _Connection(Generic[_H]):
    """The HTTP client shared by a client and its with_options() views."""

    def __init__(self, http: _H, owned: bool) -> None:
        self.http: _H = http
        self._owned = owned
        self._lock = threading.Lock()

    def release(self) -> bool:
        """True exactly once, for an owned client: then it is to be closed."""
        with self._lock:
            owned, self._owned = self._owned, False
        return owned


class _Base:
    _config: _Config
    _clock: Callable[[], float]

    def _settings(self, task: Task | None = None) -> Settings:
        return Settings(
            timeouts=self._config.timeouts,
            attempts=self._config.attempts,
            idempotency=self._config.idempotency,
            now=self._clock,
            secrets=(self._config.api_key, *(task._secrets if task else ())),
        )

    def with_options(
        self,
        *,
        timeouts: Timeouts | None = None,
        attempts: int | None = None,
        idempotency: bool | None = None,
    ) -> Self:
        """A client with other settings that shares this client's connection.

        Closing either of them closes the connection, once.
        """
        if attempts is not None:
            if isinstance(attempts, bool) or not isinstance(attempts, int):
                raise TypeError("attempts must be an int")
            if attempts < 1:
                raise ValueError("attempts must be at least 1")
        clone = copy.copy(self)
        clone._config = replace(
            self._config,
            timeouts=timeouts or self._config.timeouts,
            attempts=self._config.attempts if attempts is None else attempts,
            idempotency=self._config.idempotency
            if idempotency is None
            else idempotency,
        )
        return clone


class SkipCap(_Base, _TaskMethods[Solution]):
    """Client of the SkipCap API.

    ``api_key`` defaults to ``SKIPCAP_API_KEY`` and ``base_url`` to
    ``SKIPCAP_BASE_URL``, then to ``https://api.skipcap.io``. ``attempts`` is how
    many tasks ``solve()`` may send when a task fails for a reason that a new
    task can fix; ``1`` sends one. With ``idempotency`` every new task carries an
    ``Idempotency-Key``, so a repeated request cannot create a second task.
    Pass ``http_client`` to set your own proxy, TLS or connection limits; its
    limits are kept as they are, and the client does not close it. Without it
    the number of parallel requests has no cap.

    One client can be shared by any number of threads; each call keeps its own
    state.
    """

    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        timeouts: Timeouts | None = None,
        attempts: int = 2,
        idempotency: bool = True,
        http_client: httpx2.Client | None = None,
    ) -> None:
        self._config = _Config.create(
            api_key, base_url, timeouts, attempts, idempotency
        )
        self._connection = _Connection(
            http_client or _new_http_client(), owned=http_client is None
        )
        self._clock = time.monotonic
        self._sleep: Callable[[float], None] = time.sleep

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        if self._connection.release():
            self._connection.http.close()

    def _exchange(self, request: Request) -> Reply | Failure:
        http = self._connection.http
        try:
            response = http.send(self._config.build(http, request), stream=True)
        except httpx2.RequestError as error:
            return _failure(error)
        try:
            response.read()
        except httpx2.RequestError as error:
            return _unread(response, error)
        finally:
            response.close()
        return _reply(response)

    def _run(self, flow: Flow[_T]) -> _T:
        outcome: Reply | Failure | None = None
        while True:
            try:
                step = flow.send(outcome)
            except StopIteration as stop:
                value: _T = stop.value
                return value
            if isinstance(step, Sleep):
                self._sleep(step.seconds)
                outcome = None
            else:
                outcome = self._exchange(step)

    def solve(
        self,
        task: Task,
        *,
        deadline: float | None = None,
        attempts: int | None = None,
        idempotency_key: str | None = None,
    ) -> Solution:
        """Solve ``task`` in one call and return its Solution.

        If the answer is not ready within the request, the client keeps waiting
        for the same task. Raises TaskFailedError when the task is not solved
        and DeadlineExceededError when ``deadline`` seconds pass first; the
        deadline also covers reading an image file.
        """
        started = self._clock()
        settings = self._settings(task)
        seconds = _flow.solve_deadline(task, settings, deadline)
        resolved_attempts = _flow.solve_attempts(settings, attempts)
        body = task._body()
        return self._run(
            _flow.solve(
                task,
                body,
                settings,
                end=started + seconds,
                attempts=resolved_attempts,
                idempotency_key=idempotency_key,
            )
        )

    def submit(self, task: Task, *, idempotency_key: str | None = None) -> str:
        """Create a task and return its ``task_id`` at once."""
        settings = self._settings(task)
        return self._run(
            _flow.submit(task._body(), settings, idempotency_key=idempotency_key)
        )

    def result(self, task_id: str, *, wait: int = 0) -> Solution | None:
        """The Solution of the task, or None while it is processing.

        With ``wait`` (up to 60 seconds) the API answers as soon as the task
        finishes, or after ``wait`` seconds if it is still processing.
        """
        return self._run(_flow.result(task_id, self._settings(), wait=wait))

    def wait(
        self,
        task_id: str,
        *,
        interval: float | None = None,
        deadline: float | None = None,
    ) -> Solution:
        """Wait until the task finishes and return its Solution.

        Without ``interval`` the API answers as soon as the task finishes. With
        ``interval`` the client asks every ``interval`` seconds instead.
        """
        started = self._clock()
        return self._run(
            _flow.wait(
                task_id,
                self._settings(),
                started=started,
                interval=interval,
                deadline=deadline,
            )
        )

    def report(self, task_id: str, result: ReportResult) -> None:
        """Tell whether the answer worked: ``"good"`` or ``"bad"``.

        Send it within 5 minutes after the task is solved. The client never
        sends a report by itself.
        """
        self._run(_flow.report(task_id, self._settings(), result=result))

    def balance(self) -> Balance:
        """The balance of the account. Free: it creates no task.

        When the balance is too low for a task, ``solve()`` and ``submit()``
        raise InsufficientBalanceError.
        """
        return self._run(_flow.balance(self._settings()))


class AsyncSkipCap(_Base, _TaskMethods[Awaitable[Solution]]):
    """Async client of the SkipCap API, with the same methods as SkipCap.

    One client can be shared by any number of tasks; each call keeps its own
    state.
    """

    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str | None = None,
        timeouts: Timeouts | None = None,
        attempts: int = 2,
        idempotency: bool = True,
        http_client: httpx2.AsyncClient | None = None,
    ) -> None:
        self._config = _Config.create(
            api_key, base_url, timeouts, attempts, idempotency
        )
        self._connection = _Connection(
            http_client or _new_async_http_client(), owned=http_client is None
        )
        self._clock = time.monotonic
        self._sleep: Callable[[float], Awaitable[None]] = anyio.sleep

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._connection.release():
            await self._connection.http.aclose()

    async def _exchange(self, request: Request) -> Reply | Failure:
        response: httpx2.Response | None = None
        try:
            with anyio.fail_after(request.timeout + _ASYNC_GRACE):
                http = self._connection.http
                response = await http.send(
                    self._config.build(http, request), stream=True
                )
                try:
                    await response.aread()
                except httpx2.RequestError as error:
                    return _unread(response, error)
                return _reply(response)
        except TimeoutError:
            # The budget can end while the body is read: a 402 or 429 counts by
            # its status, as when the body breaks off.
            if response is not None and response.status_code in _BY_STATUS:
                return Reply(response.status_code, response.headers, b"")
            # httpx2 reports the connect phase itself, before this fires.
            return Failure(sent=True, timeout=True, kind="TimeoutError")
        except httpx2.RequestError as error:
            return _failure(error)
        finally:
            if response is not None:
                with anyio.CancelScope(shield=True):
                    await response.aclose()

    async def _run(self, flow: Flow[_T]) -> _T:
        outcome: Reply | Failure | None = None
        while True:
            try:
                step = flow.send(outcome)
            except StopIteration as stop:
                value: _T = stop.value
                return value
            if isinstance(step, Sleep):
                await self._sleep(step.seconds)
                outcome = None
            else:
                outcome = await self._exchange(step)

    async def solve(
        self,
        task: Task,
        *,
        deadline: float | None = None,
        attempts: int | None = None,
        idempotency_key: str | None = None,
    ) -> Solution:
        """See :meth:`SkipCap.solve`."""
        started = self._clock()
        settings = self._settings(task)
        seconds = _flow.solve_deadline(task, settings, deadline)
        resolved_attempts = _flow.solve_attempts(settings, attempts)
        body = await self._prepare(task, seconds)
        return await self._run(
            _flow.solve(
                task,
                body,
                settings,
                end=started + seconds,
                attempts=resolved_attempts,
                idempotency_key=idempotency_key,
            )
        )

    async def submit(self, task: Task, *, idempotency_key: str | None = None) -> str:
        """See :meth:`SkipCap.submit`."""
        settings = self._settings(task)
        body = await self._prepare(task, None)
        return await self._run(
            _flow.submit(body, settings, idempotency_key=idempotency_key)
        )

    async def _prepare(self, task: Task, deadline: float | None) -> Body:
        """The task body; a file is read off the event loop, within the deadline."""
        if not task._reads_file:
            return task._body()
        try:
            with anyio.fail_after(deadline):
                return await anyio.to_thread.run_sync(
                    task._body, abandon_on_cancel=True
                )
        except TimeoutError:
            raise errors.DeadlineExceededError(None) from None

    async def result(self, task_id: str, *, wait: int = 0) -> Solution | None:
        """See :meth:`SkipCap.result`."""
        return await self._run(_flow.result(task_id, self._settings(), wait=wait))

    async def wait(
        self,
        task_id: str,
        *,
        interval: float | None = None,
        deadline: float | None = None,
    ) -> Solution:
        """See :meth:`SkipCap.wait`."""
        started = self._clock()
        return await self._run(
            _flow.wait(
                task_id,
                self._settings(),
                started=started,
                interval=interval,
                deadline=deadline,
            )
        )

    async def report(self, task_id: str, result: ReportResult) -> None:
        """See :meth:`SkipCap.report`."""
        await self._run(_flow.report(task_id, self._settings(), result=result))

    async def balance(self) -> Balance:
        """See :meth:`SkipCap.balance`."""
        return await self._run(_flow.balance(self._settings()))
