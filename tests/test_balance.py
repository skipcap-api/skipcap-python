import asyncio
from collections.abc import AsyncIterator, Iterator

import anyio
import httpx2
import pytest

from skipcap import (
    APIError,
    AsyncSkipCap,
    Balance,
    InsufficientBalanceError,
    QuotaExceededError,
    RateLimitError,
    ServerError,
    TextTask,
    Timeouts,
    codes,
)

from .conftest import API_KEY, Action, Runner, completed, error, failed, reply, serve
from .conftest import RECAPTCHA_SITE as SITE

ON_BALANCE: dict[str, object] = {
    "currency": "USD",
    "limited": True,
    "real": "9.4820",
    "bonus": "0.6000",
    "frozen": "0.0000",
    "available": "10.0700",
    "bonus_expires_at": "2027-11-27T10:00:00Z",
    "bonus_expiring": "0.6000",
}


def on_balance(**changes: object) -> httpx2.Response:
    return reply(200, {**ON_BALANCE, **changes})


def read(run: Runner, *items: httpx2.Response) -> object:
    return run(serve(*items), lambda c: c.balance())


def test_balance_of_an_account_on_balance(run: Runner) -> None:
    server = serve(on_balance())
    balance = run(server, lambda c: c.balance())
    assert balance == Balance(
        limited=True,
        real="9.4820",
        bonus="0.6000",
        frozen="0.0000",
        available="10.0700",
        bonus_expires_at="2027-11-27T10:00:00Z",
        bonus_expiring="0.6000",
    )
    assert server.paths() == ["GET /api/balance"]
    request = server.requests[0]
    assert not request.url.params and not request.content
    assert request.headers["authorization"] == f"Bearer {API_KEY}"


def test_balance_without_bonus(run: Runner) -> None:
    balance = read(
        run,
        on_balance(
            real="1.0000",
            bonus="0.0000",
            available="0.9500",
            bonus_expires_at=None,
            bonus_expiring=None,
        ),
    )
    assert isinstance(balance, Balance)
    assert balance.limited and balance.available == "0.9500"
    assert balance.bonus_expires_at is None and balance.bonus_expiring is None


def test_balance_of_an_account_not_limited(run: Runner) -> None:
    balance = read(run, reply(200, {"currency": "USD", "limited": False}))
    assert balance == Balance(limited=False)


def test_balance_sums_keep_every_digit(run: Runner) -> None:
    big = "123456789012345678.0001"
    balance = read(run, on_balance(available=big))
    assert isinstance(balance, Balance) and balance.available == big


@pytest.mark.parametrize(
    "body",
    [
        {**ON_BALANCE, "real": 9.482},
        {**ON_BALANCE, "real": "9.48"},
        {**ON_BALANCE, "real": "9.4820\n"},
        {**ON_BALANCE, "real": None},
        {**ON_BALANCE, "currency": "EUR"},
        {**ON_BALANCE, "limited": "true"},
        {**ON_BALANCE, "bonus_expiring": "soon"},
        {**ON_BALANCE, "bonus_expires_at": "soon"},
        {**ON_BALANCE, "bonus_expires_at": ""},
        {**ON_BALANCE, "bonus_expires_at": "2027-11-27"},
        {**ON_BALANCE, "bonus_expires_at": "2027-13-27T10:00:00Z"},
        {**ON_BALANCE, "bonus_expires_at": None},
        {**ON_BALANCE, "bonus_expiring": None},
        {k: v for k, v in ON_BALANCE.items() if k != "bonus_expiring"},
        {"currency": "USD"},
        {"currency": "USD", "limited": True},
    ],
)
def test_balance_that_is_not_one_is_unexpected(
    run: Runner, body: dict[str, object]
) -> None:
    with pytest.raises(APIError) as info:
        read(run, reply(200, body))
    assert type(info.value) is APIError
    assert info.value.status == 200 and info.value.message == "unexpected response"


def test_balance_answer_that_is_not_json_is_unexpected(run: Runner) -> None:
    with pytest.raises(APIError) as info:
        read(run, reply(200, text="not json"))
    assert info.value.status == 200 and info.value.message == "unexpected response"


def test_balance_unavailable_is_repeated(run: Runner) -> None:
    server = serve(error(503, codes.BALANCE_UNAVAILABLE), on_balance())
    balance = run(server, lambda c: c.balance())
    assert isinstance(balance, Balance) and balance.available == "10.0700"
    assert len(server.requests) == 2

    server = serve(*[error(503, codes.BALANCE_UNAVAILABLE)] * 3)
    with pytest.raises(ServerError) as info:
        run(server, lambda c: c.balance())
    assert info.value.code == codes.BALANCE_UNAVAILABLE
    assert len(server.requests) == 3


def test_balance_after_too_many_requests(run: Runner) -> None:
    # The balance limit is per minute: without Retry-After the 429 comes back at once.
    server = serve(
        reply(429, {"status": 0, "request": "ERROR_RATE_LIMIT"}), on_balance()
    )
    with pytest.raises(RateLimitError):
        run(server, lambda c: c.balance())
    assert len(server.requests) == 1 and run.clock.sleeps == []

    balance = read(
        run,
        reply(
            429,
            {"error": {"code": "ERROR_RATE_LIMIT", "message": "x"}},
            headers={"Retry-After": "2"},
        ),
        on_balance(),
    )
    assert isinstance(balance, Balance) and balance.real == "9.4820"
    assert run.clock.sleeps == [2.0]


def test_balance_of_a_key_without_the_scope(run: Runner) -> None:
    server = serve(error(403, codes.INSUFFICIENT_SCOPE))
    with pytest.raises(APIError) as info:
        run(server, lambda c: c.balance())
    assert type(info.value) is APIError
    assert info.value.code == codes.INSUFFICIENT_SCOPE and info.value.status == 403
    assert len(server.requests) == 1


@pytest.mark.parametrize("method", ["solve", "submit"])
def test_insufficient_balance_is_its_own_error(run: Runner, method: str) -> None:
    server = serve(error(402, codes.INSUFFICIENT_BALANCE))
    actions: dict[str, Action] = {
        "solve": lambda c: c.recaptcha_v2(**SITE),
        "submit": lambda c: c.submit(TextTask(text="2 + 2")),
    }
    with pytest.raises(InsufficientBalanceError) as info:
        run(server, actions[method])
    err = info.value
    assert err.status == 402 and err.code == codes.INSUFFICIENT_BALANCE
    assert err.request_id == "req_0123456789abcdef0123456789abcdef"
    assert isinstance(err, APIError)
    assert not isinstance(err, QuotaExceededError | RateLimitError)
    assert "insufficient_balance" in str(err)
    assert len(server.requests) == 1


def test_a_402_with_another_code_is_an_api_error(run: Runner) -> None:
    with pytest.raises(APIError) as info:
        run(serve(error(402, "brand_new_code")), lambda c: c.recaptcha_v2(**SITE))
    assert type(info.value) is APIError


def test_a_new_task_after_a_failed_one_meets_the_balance(run: Runner) -> None:
    server = serve(
        failed(codes.ERROR_CAPTCHA_UNSOLVABLE), error(402, codes.INSUFFICIENT_BALANCE)
    )
    with pytest.raises(InsufficientBalanceError):
        run(server, lambda c: c.recaptcha_v2(**SITE))
    assert server.paths() == ["POST /api/solve", "POST /api/solve"]


class _BrokenBody(httpx2.SyncByteStream, httpx2.AsyncByteStream):
    """A body that breaks off after its first bytes."""

    def __iter__(self) -> Iterator[bytes]:
        yield b'{"error":{"code":"insufficient_bal'
        raise httpx2.ReadError("connection closed")

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b'{"error":{"code":"insufficient_bal'
        raise httpx2.ReadError("connection closed")


def test_insufficient_balance_without_its_body(run: Runner) -> None:
    # A 402 whose body broke off is still final: a repeat could create a paid task.
    server = serve(httpx2.Response(402, stream=_BrokenBody()), completed())
    with pytest.raises(InsufficientBalanceError) as info:
        run(server, lambda c: c.submit(TextTask(text="2 + 2")))
    assert info.value.code == codes.INSUFFICIENT_BALANCE
    assert len(server.requests) == 1
    assert "Idempotency-Key" in server.requests[0].headers


def test_balance_limit_without_its_body(run: Runner) -> None:
    # A 429 whose body broke off is still a 429: no repeat inside the window.
    server = serve(httpx2.Response(429, stream=_BrokenBody()), on_balance())
    with pytest.raises(APIError) as info:
        run(server, lambda c: c.balance())
    assert info.value.status == 429
    assert len(server.requests) == 1


def test_balance_limit_without_its_body_keeps_its_retry_after(run: Runner) -> None:
    server = serve(
        httpx2.Response(429, headers={"Retry-After": "1"}, stream=_BrokenBody()),
        on_balance(),
    )
    balance = run(server, lambda c: c.balance())
    assert isinstance(balance, Balance)
    assert balance.available == "10.0700"
    assert len(server.requests) == 2
    assert run.clock.sleeps == [1.0]


class _StalledBody(httpx2.AsyncByteStream):
    """A body that stops coming after its first bytes."""

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b'{"error":{"code":"insufficient_bal'
        await anyio.sleep(10)


def test_a_402_stays_final_when_the_budget_ends_on_its_body() -> None:
    # The whole-request budget of AsyncSkipCap ends while the body is read.
    server = serve(httpx2.Response(402, stream=_StalledBody()), completed())

    async def submit() -> None:
        http = httpx2.AsyncClient(transport=httpx2.MockTransport(server))
        async with AsyncSkipCap(
            API_KEY, http_client=http, timeouts=Timeouts(request=0.1)
        ) as client:
            await client.submit(TextTask(text="2 + 2"))

    with pytest.raises(InsufficientBalanceError) as info:
        asyncio.run(submit())
    assert info.value.code == codes.INSUFFICIENT_BALANCE
    assert len(server.requests) == 1


# The same strings in every SDK.
GOOD_EXPIRIES = [
    "2027-11-27T10:00:00Z",
    "2027-11-27T10:00:00.123+03:00",
    "2027-03-28T02:30:00Z",
    "2027-02-30T00:00:00Z",
    "2027-11-27T23:59:59-23:59",
]
BAD_EXPIRIES = [
    "",
    "soon",
    "2027-11-27",
    "2027-11-27T1:00:00Z",
    "2027-11-27T24:00:00Z",
    "2027-11-27T10:00:60Z",
    "2027-11-27T10:00:00+99:99",
    "2027-11-27T10:00:00+0\u00e9:0",
    "2027-13-01T00:00:00Z",
    "2027-00-10T00:00:00Z",
    "2027-11-32T00:00:00Z",
    "2027-11-27t10:00:00z",
    "\uff12027-11-27T10:00:00Z",
    "2027-11-27T10:00:00Z\n",
    "2027-11-27T10:00:00",
]


@pytest.mark.parametrize("expiry", GOOD_EXPIRIES)
def test_a_well_formed_expiry_is_taken(run: Runner, expiry: str) -> None:
    balance = read(run, on_balance(bonus_expires_at=expiry))
    assert isinstance(balance, Balance) and balance.bonus_expires_at == expiry


@pytest.mark.parametrize("expiry", BAD_EXPIRIES)
def test_a_malformed_expiry_is_unexpected(run: Runner, expiry: str) -> None:
    with pytest.raises(APIError) as info:
        read(run, on_balance(bonus_expires_at=expiry))
    assert type(info.value) is APIError and info.value.status == 200
