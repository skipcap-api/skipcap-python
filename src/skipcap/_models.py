import math
from collections.abc import Mapping
from dataclasses import dataclass, field, fields

# A request that waits for the answer needs room for the server to wait in.
MIN_LONG_REQUEST = 10.0


def check_seconds(name: str, value: float, *, positive: bool = False) -> None:
    """Raise ValueError unless ``value`` is a finite number of seconds."""
    if not math.isfinite(value) or value < 0 or (positive and value == 0):
        bound = "above 0" if positive else "0 or more"
        raise ValueError(f"{name} must be a finite number of seconds, {bound}")


@dataclass(frozen=True, kw_only=True)
class AkamaiFailure:
    """Structured failure details for Akamai Web tasks."""

    code: str
    disposition: str
    retryable: bool


@dataclass(frozen=True, kw_only=True)
class Billing:
    """Whether a finished task was charged.

    ``reason`` is set only when a special rule applied:
    ``client_proxy_failure`` means the proxy you passed did not work, so the
    task is free; ``client_proxy_failure_limit`` means the proxy you passed did
    not work, but its free failures are used up, so the task is charged.
    ``client_page_failure`` and ``client_page_failure_limit`` mean the same for
    the page you passed when it turned out wrong once opened (its site key
    was not found or did not match, or it led to another host).
    """

    charged: bool
    reason: str | None = None


@dataclass(frozen=True, kw_only=True)
class Balance:
    """The balance of the account in US dollars.

    Sums are decimal strings with four fraction digits, such as ``"1.2345"``,
    exactly as the API sent them: parse them with ``decimal.Decimal``, never
    ``float``. ``limited`` is ``False`` for an account that a balance does not
    limit; such an account has no sums, and every other field is ``None``.
    """

    limited: bool
    real: str | None = None
    """The money you paid in."""
    bonus: str | None = None
    """Bonus money, spent after ``real``."""
    frozen: str | None = None
    """The part of ``real`` set aside for a refund you asked for."""
    available: str | None = None
    """What new tasks may cost: a task is created when its price is not above
    ``available``."""
    bonus_expires_at: str | None = None
    """When the bonus that expires first expires, in RFC 3339 (UTC); ``None``
    without a bonus."""
    bonus_expiring: str | None = None
    """The unused remainder of the bonus with the nearest expiry
    (``bonus_expires_at``); what is not spent by then expires. ``None`` without
    a bonus."""


@dataclass(frozen=True, kw_only=True)
class Solution:
    """The answer of a solved task.

    ``answer`` is the text for ``image`` and ``text``, the tiles such as
    ``click:1/4/7`` for ``grid``, the token for reCAPTCHA, Turnstile,
    AWS WAF and hCaptcha, and the JSON result payload for Akamai Web.
    ``user_agent`` comes with Turnstile, AWS WAF and hCaptcha: use the same
    User-Agent when you send the token. ``resp_key`` is the optional hCaptcha
    Enterprise response key returned alongside the token. ``request_id``
    identifies the API response; quote it when you contact support.
    ``metadata`` holds every detail the API returned.
    ``billing`` says whether the task was charged; it is ``None`` when the API
    did not say.
    """

    task_id: str
    answer: str = field(repr=False)
    solve_time_ms: int | None
    user_agent: str | None
    request_id: str | None
    metadata: Mapping[str, object] = field(repr=False)
    billing: Billing | None = None
    resp_key: str | None = field(default=None, repr=False)


@dataclass(frozen=True, kw_only=True)
class Timeouts:
    """Timeouts of single requests and deadlines of whole calls, in seconds.

    In ``AsyncSkipCap`` a timeout covers a whole HTTP request, with up to one
    second of grace. In ``SkipCap`` it
    applies to each phase of the request on its own: connecting, sending, and
    each read of the answer. A deadline covers a whole call such as
    ``solve()``, with every request and pause in it, from the moment the method
    is called. All values must be finite; timeouts must be above 0. If a
    deadline is shorter than the time the task needs, the task may still finish
    after the call has given up; ``result(task_id)`` shows it.
    """

    connect: float = 5.0
    """Connecting to the API."""
    long_request: float = 75.0
    """``POST /api/solve`` and ``GET /api/result`` with ``wait``. Keep it at
    65-75 seconds: the API waits up to 60 seconds for the answer."""
    request: float = 30.0
    """Every other request."""
    image_deadline: float = 70.0
    """``solve()`` of ``image``, ``text`` and ``grid`` tasks."""
    token_deadline: float = 300.0
    """``solve()`` of ``recaptcha_v2``, ``recaptcha_v3``, ``turnstile``,
    ``aws_waf``, ``hcaptcha`` and ``akamai_web`` tasks, and ``wait()`` without
    ``interval``."""
    poll_deadline: float = 180.0
    """``wait()`` with ``interval``."""

    def __post_init__(self) -> None:
        for item in fields(self):
            check_seconds(
                item.name,
                getattr(self, item.name),
                positive=not item.name.endswith("_deadline"),
            )
        if self.long_request < MIN_LONG_REQUEST:
            raise ValueError(
                f"long_request must be at least {MIN_LONG_REQUEST:g} seconds; "
                "65-75 seconds lets the API wait 60 seconds for the answer"
            )
