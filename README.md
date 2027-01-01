# SkipCap for Python

The official Python client for the [SkipCap](https://skipcap.io) CAPTCHA solving
API: image and text CAPTCHAs, grids, reCAPTCHA v2 and v3 (including
Enterprise), Cloudflare Turnstile, AWS WAF, hCaptcha and Akamai Web, in one call each.

- One method call per CAPTCHA. You get the answer as soon as it is ready,
  without writing a polling loop.
- Sync and async clients with the same methods.
- Temporary errors are retried for you, without creating a second task.
- Typed: dataclass results, an exception per kind of error, `py.typed`.

Requires Python 3.11 or newer.

## Install

```sh
pip install skipcap
```

## Quick start

Get an API token in your SkipCap dashboard and put it into the
`SKIPCAP_API_KEY` environment variable, or pass it as `SkipCap(api_key=...)`.

```python
from skipcap import SkipCap

with SkipCap() as client:
    solution = client.image(image_path="captcha.png")
    print(solution.answer)
```

Every method returns a `Solution`:

| Field | What it is |
|---|---|
| `task_id` | ID of the task, for `report()` and support |
| `answer` | the text, the grid tiles or the token |
| `solve_time_ms` | how long solving took, when known |
| `user_agent` | Turnstile, AWS WAF and hCaptcha: the User-Agent to send the token with |
| `resp_key` | hCaptcha Enterprise: optional response key returned alongside the token, or `None` |
| `request_id` | ID of the API response; quote it when you contact support |
| `metadata` | every other detail the API returned |
| `billing` | whether the task was charged: a `Billing` with `charged` and `reason`; `None` when the API did not say |

`billing.reason` is `None` for an ordinary task. `"client_proxy_failure"`
means the proxy you passed did not work, so the task is free;
`"client_proxy_failure_limit"` means it did not work, but its free failures
are used up, so the task is charged.
`"client_page_failure"` and `"client_page_failure_limit"` mean the same for
the page you passed when it turned out wrong once opened (its site key
was not found or did not match, or it led to another host). A reason this version does not know yet
still comes through as a plain string.

## Task types

### Image

Give the image as exactly one of `image` (bytes), `image_path` (a file) or
`image_base64` (a Base64 string).

```python
from pathlib import Path

from skipcap import SkipCap

with SkipCap() as client:
    solution = client.image(
        image=Path("captcha.png").read_bytes(),
        case_sensitive=True,
        numeric=4,  # both digits and letters
    )
    print(solution.answer)
```

Options: `case_sensitive`, `numeric` (`0` any, `1` digits only, `2` letters
only, `3` only digits or only letters, `4` both), `phrase` (several words),
`calc` (the answer is the result of a math expression), `instructions`,
`language` (such as `en` or `ru`).

### Text

```python
from skipcap import SkipCap

with SkipCap() as client:
    solution = client.text("What is 5 + 3?")
    print(solution.answer)
```

Takes the same options as `image`.

### Grid

`instructions` is required and must be a non-empty string; `rows`, `cols` and
`language` are optional.

```python
from skipcap import SkipCap

with SkipCap() as client:
    solution = client.grid(
        image_path="grid.png",
        instructions="Select all images with traffic lights",
        rows=3,
        cols=3,
    )
    print(solution.answer)  # such as "click:1/4/7", or "click:none"
```

### reCAPTCHA v2

reCAPTCHA v2 and reCAPTCHA Enterprise checkbox keys.

```python
from skipcap import SkipCap

with SkipCap() as client:
    solution = client.recaptcha_v2(
        site_key="6Le-wvkSAAAAAPBMRTvw0Q4Muexq9bi0DJwx_mJ-",
        page_url="https://example.com/login",
    )
    token = solution.answer  # send it in the g-recaptcha-response field
```

Some sites do not show the check to every address or country. If the task does
not find the widget on a page that opens for you, pass your own proxy:

```python
from skipcap import SkipCap, TaskProxy

proxy = TaskProxy(
    type="http", host="203.0.113.7", port=8080, login="user", password="pass"
)
with SkipCap() as client:
    solution = client.recaptcha_v2(
        site_key="6Le-wvkSAAAAAPBMRTvw0Q4Muexq9bi0DJwx_mJ-",
        page_url="https://example.com/login",
        task_proxy=proxy,
    )
    token = solution.answer
```

`TaskProxy` takes `type` (`"http"`, `"https"`, `"socks4"` or `"socks5"`),
`host`, `port` (1 to 65535) and, if the proxy needs them, `login` and
`password` together; an empty login or password counts as none. A wrong type,
port or a login without a password raises `ValueError`, a port that is not an
`int` and a proxy given as a string raise `TypeError`, all before any request. The API refuses a proxy it cannot use with
`InvalidRequestError` code `invalid_proxy`; if the proxy does not work for the
task, the task fails with `TaskFailedError` code `proxy_unreachable` and the SDK does not resubmit it. Check `error.billing` (`charged` and `reason`) to see whether the failed task was
charged. `task_proxy` is a parameter of the task, not the
proxy of your own connection to the API; that one is set on the HTTP client
(see [Configuration](#configuration)).

### reCAPTCHA v3

reCAPTCHA v3 and reCAPTCHA Enterprise score keys. `action` is the value the page
passes to `grecaptcha.execute`.

```python
from skipcap import SkipCap

with SkipCap() as client:
    solution = client.recaptcha_v3(
        site_key="6LcR_okUAAAAAPYrPe-HK_0RULO1aZM15ENyM-Mf",
        page_url="https://example.com/checkout",
        action="submit",
    )
    token = solution.answer
```

### Cloudflare Turnstile

```python
from skipcap import SkipCap

with SkipCap() as client:
    solution = client.turnstile(
        site_key="1x00000000000000000000AA",
        page_url="https://example.com/signup",
    )
    token = solution.answer  # send it in the cf-turnstile-response field
    user_agent = solution.user_agent  # send the token with this User-Agent
```

For a Cloudflare challenge page, pass the values of that page: `page_data`
(`chlPageData`), `data` (`cData`) and `action`. `user_agent` is optional and
does not change the User-Agent the token is obtained with; use
`solution.user_agent` from the answer if you need a matching one. These values
are valid once, so a failed challenge task is not sent again automatically.

```python
from skipcap import SkipCap, TaskProxy

proxy = TaskProxy(
    type="http", host="203.0.113.7", port=8080, login="user", password="pass"
)
with SkipCap() as client:
    solution = client.turnstile(
        site_key="0x4AAAAAAADnPIDROrmt1Wwj",
        page_url="https://example.com/",
        page_data="3gAFo2l2MbhOYk...",
        data="kEiFZbS0...",
        action="managed",
        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) ...",
        task_proxy=proxy,
    )
    token = solution.answer
```

`task_proxy` is your proxy, the same `TaskProxy` as for
[reCAPTCHA v2](#recaptcha-v2).

### AWS WAF

`website_url` and `task_proxy` are required. Optional challenge parameters
(`key`, `iv` and `context`) must all be provided together or all omitted; when
set, a failed task is never retried as a new task (transport retries for the
initial request reuse the same `Idempotency-Key` so at most one task is
created). `challenge_script`, `captcha_script` and `user_agent` are optional.
Unlike Turnstile, `user_agent` is applied when obtaining the token; use
`solution.user_agent` for the effective User-Agent.

```python
from skipcap import SkipCap, TaskProxy

proxy = TaskProxy(
    type="http", host="203.0.113.7", port=8080, login="user", password="pass"
)
with SkipCap() as client:
    solution = client.aws_waf(
        website_url="https://example.com/",
        task_proxy=proxy,
    )
    token = solution.answer
    user_agent = solution.user_agent
```

### hCaptcha

`site_key` (a UUID) and `website_url` are required; hash fragments in
`website_url` are ignored by the API. `task_proxy` is optional: without it the
token is obtained directly; passing one is recommended for Enterprise `rqdata`
tasks. Set `is_invisible=True` for invisible widgets. Pass an
`HCaptchaEnterprisePayload` as `enterprise_payload` to enable Enterprise mode
(`rqdata` is optional). `domain`, `user_agent` (applied when obtaining the
token) and `fallback_to_actual_ua` (defaults to `True` on the API) are
optional. Use `solution.user_agent` for the effective User-Agent and
`solution.resp_key` for the optional Enterprise response key.

```python
from skipcap import HCaptchaEnterprisePayload, SkipCap, TaskProxy

proxy = TaskProxy(
    type="http", host="203.0.113.7", port=8080, login="user", password="pass"
)
with SkipCap() as client:
    solution = client.hcaptcha(
        site_key="10000000-ffff-ffff-ffff-000000000001",
        website_url="https://example.com/register",
        is_invisible=True,
        enterprise_payload=HCaptchaEnterprisePayload(rqdata="rqdata-value"),
        domain="hcaptcha.com",
        user_agent="Mozilla/5.0",
        fallback_to_actual_ua=False,
        task_proxy=proxy,
    )
    token = solution.answer
    user_agent = solution.user_agent
    resp_key = solution.resp_key
```

### Akamai Web

Pass `page_url`, `user_agent`, `accept_language`, `cookies` and
`material` (`AkamaiMaterial`). When `material.context` or
`material.sec_cpt_challenge` is set, a failed task is not sent again
automatically.

```python
from skipcap import AkamaiMaterial, SkipCap

with SkipCap() as client:
    solution = client.akamai_web(
        page_url="https://example.com/",
        user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36",
        accept_language="en-US,en;q=0.9",
        material=AkamaiMaterial(
            family="sensor_v3",
            profile="mac154",
            script_url="https://example.com/sensor.js",
            script="window._example = 1;",
        ),
    )
    payload = solution.answer
```

### Any task with `solve()`

The methods above build a task and call `solve()`. You can build the task
yourself, for example to create it in one place and solve it in another:

```python
from skipcap import RecaptchaV2Task, SkipCap

task = RecaptchaV2Task(
    site_key="6Le-wvkSAAAAAPBMRTvw0Q4Muexq9bi0DJwx_mJ-",
    page_url="https://example.com/login",
)
with SkipCap() as client:
    solution = client.solve(task)
```

The task classes are `ImageTask`, `TextTask`, `GridTask`, `RecaptchaV2Task`,
`RecaptchaV3Task`, `TurnstileTask`, `AwsWafTask`, `HCaptchaTask` and `AkamaiWebTask`, with the
same fields as the methods.

## How waiting works

`solve()` and the task methods send the task and wait for the answer in the same
request. If the answer is not ready within the request, the client keeps
waiting for the same task, and returns as soon as the answer is ready. It never
sends a second task while waiting.

The wait ends with the deadline of the call: 70 seconds for `image`, `text` and
`grid`, 300 seconds for reCAPTCHA, Turnstile, AWS WAF, hCaptcha and Akamai Web. Then `DeadlineExceededError`
is raised. Set your own with `deadline=` on any call:

```python
from skipcap import SkipCap

with SkipCap() as client:
    solution = client.text("What is 5 + 3?", deadline=20)
```

If your deadline is shorter than the time the task needs, the task may still be
solved after the call has given up. `result(task_id)` shows it.

When a task fails for a reason that a new task can fix, `solve()` sends one more
task after 10 seconds. `attempts=1` turns this off; `attempts=3` allows three
tasks in all.

## Submit now, wait later

To do other work while a task is being solved, create it with `submit()` and
wait for it with `wait()`. Without `interval`, `wait()` returns as soon as the
answer is ready:

```python
from skipcap import SkipCap, TurnstileTask

with SkipCap() as client:
    task_id = client.submit(
        TurnstileTask(
            site_key="1x00000000000000000000AA",
            page_url="https://example.com/signup",
        )
    )
    # ... other work ...
    solution = client.wait(task_id)
```

If you prefer to poll, pass `interval`: the client then asks every `interval`
seconds, for up to 180 seconds unless you pass `deadline`.

```python
from skipcap import SkipCap, RecaptchaV2Task

with SkipCap() as client:
    task_id = client.submit(
        RecaptchaV2Task(
            site_key="6Le-wvkSAAAAAPBMRTvw0Q4Muexq9bi0DJwx_mJ-",
            page_url="https://example.com/login",
        )
    )
    solution = client.wait(task_id, interval=5)
```

`result(task_id)` asks once: it returns the `Solution`, or `None` while the task
is still being solved. `result(task_id, wait=30)` waits up to 30 seconds (60 at
most) for the answer before it returns `None`.

```python
from skipcap import SkipCap, TextTask

with SkipCap() as client:
    task_id = client.submit(TextTask(text="What is 5 + 3?"))
    solution = client.result(task_id, wait=30)
    if solution is None:
        print("still being solved")
```

## Report whether the answer worked

After you have used the answer, tell SkipCap whether the site accepted it. Send
the report within 5 minutes after the task is solved; a new report for the same
task replaces the previous one. The client never sends a report by itself.

```python
from skipcap import SkipCap

with SkipCap() as client:
    solution = client.recaptcha_v2(
        site_key="6Le-wvkSAAAAAPBMRTvw0Q4Muexq9bi0DJwx_mJ-",
        page_url="https://example.com/login",
    )
    accepted = False  # what the site said about the token
    client.report(solution.task_id, "good" if accepted else "bad")
```

## Balance

`balance()` reads the balance of your account in US dollars. It is free and
creates no task.

```python
from decimal import Decimal

from skipcap import SkipCap

with SkipCap() as client:
    balance = client.balance()
    if not balance.limited:
        print("the account is not limited by a balance")
    else:
        print(balance.available)  # what new tasks may cost, such as "10.0700"
        print(balance.real)  # the money you paid in
        print(balance.bonus)  # bonus money, spent after real
        print(balance.frozen)  # part of real set aside for a refund you asked for
        print(balance.bonus_expires_at)  # when the first bonus expires, or None
        print(balance.bonus_expiring)  # unused remainder of the bonus expiring then, or None
        if Decimal(balance.available) < Decimal("1"):
            print("time to top up")
```

Sums are decimal strings with four fraction digits, exactly as the API sent
them. Parse them with `decimal.Decimal`, never `float`. `bonus_expires_at` is
an RFC 3339 time in UTC. A task is created when its price is not above
`available`; when it is, `solve()` and `submit()` raise
`InsufficientBalanceError`. An account that a balance does not limit has
`limited` set to `False` and every sum `None`. A key without the right to read
the balance gets an `APIError` with HTTP 403 `insufficient_scope`. Too many
balance reads from one address in a minute are refused with `RateLimitError`;
`balance()` raises it at once, without a repeat, unless the API names a pause
in `Retry-After`.

## Errors

Every error is a `skipcap.SkipCapError`:

```
SkipCapError
├── ConnectionError               the request did not reach the API
│   └── TimeoutError              a request took longer than its timeout
├── APIError                      the API answered with an error
│   ├── AuthenticationError       401: the API token is missing or not valid
│   ├── RateLimitError            429 ERROR_RATE_LIMIT: too many requests
│   ├── QuotaExceededError        429 quota_exceeded: the quota is used up
│   ├── InsufficientBalanceError  402 insufficient_balance: top up the balance
│   ├── InvalidRequestError       400, 422, 409 idempotency_conflict: fix the request
│   ├── NotFoundError             404: no such task
│   └── ServerError               5xx
├── TaskFailedError               the task was not solved
└── DeadlineExceededError         the task did not finish before the deadline
```

- `APIError` has `status`, `code`, `message`, `request_id` and `body`.
- `TaskFailedError` has `task_id`, `code`, such as
  `ERROR_CAPTCHA_UNSOLVABLE`, and `billing`, as in `Solution`.
- `DeadlineExceededError` has `task_id`.
- "Still being solved" is never an error.
- `skipcap.ConnectionError` and `skipcap.TimeoutError` are also subclasses of
  the built-in `ConnectionError` and `TimeoutError`.

Compare codes with the constants of `skipcap.codes`. A code that this version
does not know yet still comes through as a plain string.

```python
from skipcap import (
    InsufficientBalanceError,
    QuotaExceededError,
    SkipCap,
    TaskFailedError,
    codes,
)

with SkipCap() as client:
    try:
        solution = client.image(image_path="captcha.png")
    except TaskFailedError as error:
        if error.code == codes.ERROR_CAPTCHA_UNSOLVABLE:
            print("the image could not be read")
        else:
            print("task failed:", error.code)
    except QuotaExceededError:
        print("the quota of this API token is used up")
    except InsufficientBalanceError:
        print("top up the balance in the dashboard")
```

Error messages never contain your API token, the image, the login and password
of the task proxy or the answer.

### What is retried

Each request is retried up to 2 times after a short pause when the error is
temporary: no connection, a timeout, too many requests (after 15 seconds), or a
temporary server error. A `Retry-After` header is respected. Every new task
carries an `Idempotency-Key`, the same one in each retry of the request, so a
retry never creates a second task. Pass `idempotency_key=` to use your own
key.

While the client waits for the answer of a task, temporary errors do not end
the wait: it keeps waiting for the same task until the deadline, with a pause
after each error. The wait ends early only on an invalid request, a wrong API
token, an unknown task, `quota_exceeded`, or a failed task.

Never retried: `quota_exceeded`, `insufficient_balance`, invalid requests (400, 422), a wrong API token
(401), conflicts (409, such as one `Idempotency-Key` used for two different
tasks) and task types that are not available right now.

## Configuration

```python
import httpx2

from skipcap import SkipCap, Timeouts

client = SkipCap(
    api_key="YOUR_API_TOKEN",          # default: SKIPCAP_API_KEY
    base_url="https://api.skipcap.io", # default: SKIPCAP_BASE_URL, then this
    timeouts=Timeouts(image_deadline=40),
    attempts=2,
    http_client=httpx2.Client(proxy="http://proxy.example.com:3128"),
)
client.close()
```

- Run as many calls at once as you need: share one `SkipCap` between threads,
  or one `AsyncSkipCap` between tasks. Each call keeps its own state. The
  client's own connection pool has no cap on parallel requests and keeps up to
  100 idle connections for reuse.
- `http_client` is your own [httpx2](https://pypi.org/project/httpx2/) client,
  for a proxy to the API, custom TLS or connection limits. Its limits stay as
  you set them: httpx2 allows 100 connections at once by default, so pass
  `limits=httpx2.Limits(max_connections=None)` if you run more calls in
  parallel. The SkipCap client does not close a client you pass in.
- The client's own connection does not follow redirects: a redirect comes back
  as an `APIError`. A client you pass in keeps its own redirect setting.
- `client.with_options(timeouts=..., attempts=...)` returns a client with other
  settings that shares the same connection.
- The client sends `User-Agent: skipcap-python/<version>` and nothing else about
  your machine. It has no telemetry, no logging and no global state.

### Timeouts and deadlines

A timeout limits one HTTP request. In `AsyncSkipCap` it covers the whole
request (with up to one second of grace). In the sync `SkipCap` it applies to
each phase on its own: connecting, sending, and each read of the answer. A
deadline covers a whole call with all its requests and pauses, from the moment
the method is called, including reading an image file. All values are in
seconds and must be finite; timeouts must be above 0.

| `Timeouts` field | Default | Covers |
|---|---|---|
| `connect` | 5 | connecting to the API |
| `long_request` | 75 | a request that waits for the answer (`solve`, `result` with `wait`); keep it at 65–75, at least 10 |
| `request` | 30 | every other request |
| `image_deadline` | 70 | `solve()` of `image`, `text` and `grid` |
| `token_deadline` | 300 | `solve()` of reCAPTCHA, Turnstile, AWS WAF, hCaptcha and Akamai Web, and `wait()` without `interval` |
| `poll_deadline` | 180 | `wait()` with `interval` |

Change them for one client with `Timeouts(...)`, for one call with `deadline=`,
or for a group of calls with `client.with_options(timeouts=...)`.

## Async

`AsyncSkipCap` has the same methods; await them.

```python
import asyncio

from skipcap import AsyncSkipCap


async def main() -> None:
    async with AsyncSkipCap() as client:
        image, token = await asyncio.gather(
            client.image(image_path="captcha.png"),
            client.recaptcha_v2(
                site_key="6Le-wvkSAAAAAPBMRTvw0Q4Muexq9bi0DJwx_mJ-",
                page_url="https://example.com/login",
            ),
        )
        print(image.answer, len(token.answer))


asyncio.run(main())
```

## License

MIT
