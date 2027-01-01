# Changelog

## 0.4.0

Akamai Web support.

- Add `AkamaiWebTask`, `AkamaiMaterial`, `AkamaiScriptUnit`,
  `AkamaiXhrOverride`, `AkamaiSecCptChallenge`, `SkipCap.akamai_web()`, and
  `AsyncSkipCap.akamai_web()` for Akamai Web tasks (`type: "akamai_web"`),
  supporting `sensor_v2`, `sensor_v3`, `sbsd`, `interstitial`, and `sec_cpt`
  flows.
- Add `AkamaiFailure` and `akamai_failure` on `TaskFailedError` and `APIError`,
  plus Akamai error codes (`MISSING_AKAMAI_PARAMS`, `UNSUPPORTED_FLOW_FAMILY`,
  `AKAMAI_NOT_CONFIGURED`, `AKAMAI_ERROR`, `AKAMAI_CONTEXT_EXPIRED`,
  `AKAMAI_CONTEXT_INVALID`, `AKAMAI_SCRIPT_UNAVAILABLE`, `RUNTIME_FAILED`,
  `SOLVER_DEADLINE_EXCEEDED`).
- Keep sensitive Akamai session cookies, script sources, `xhr_overrides`,
  `context`, and `sec_cpt` inputs out of `repr()` and error bodies.

## 0.3.0

hCaptcha support.

- Add `HCaptchaTask`, `HCaptchaEnterprisePayload`, `SkipCap.hcaptcha()` and
  `AsyncSkipCap.hcaptcha()` for hCaptcha token tasks (`type: "hcaptcha"`), with
  required `site_key` (UUID) and `website_url`, optional `task_proxy` (no proxy
  needed by default), `is_invisible`, `enterprise_payload` (`rqdata`),
  `domain`, `user_agent` and `fallback_to_actual_ua`.
- Add `Solution.resp_key` for the optional hCaptcha Enterprise response key
  (`metadata.resp_key`).
- Add `codes.HCAPTCHA_NOT_CONFIGURED` (`hcaptcha_not_configured`).

## 0.2.0

AWS WAF support and security hardening.

- Add `AwsWafTask`, `SkipCap.aws_waf()` and `AsyncSkipCap.aws_waf()` for AWS
  WAF (`type: "aws_waf"`), with required `website_url` and `task_proxy`,
  optional `key`/`iv`/`context` (all-or-nothing, single-attempt when set),
  `challenge_script`, `captcha_script`, and `user_agent` (applied when
  obtaining the token).
- Add `codes.AWS_WAF_NOT_CONFIGURED` (`aws_waf_not_configured`) and
  `codes.INVALID_PARAMS` (`invalid_params`).
- Redact structured JSON credential fields (`password`, `proxy_password`,
  `login`, etc.) in error messages regardless of secret length.

## 0.1.1

Contract alignment and reliability fixes.

- Require a non-empty `instructions` string on `GridTask` and `grid()` to match
  the API requirement.
- Shield `response.aclose()` with `anyio.CancelScope(shield=True)` during
  cancellation in `AsyncSkipCap`.
- Validate `attempts >= 1` in `solve()` before reading local image files from
  disk.
- Reject `bool` values passed where integers are expected (`wait`, `numeric`,
  and integer response fields).
- Align `page_data=""` handling, `client_page_failure*` billing reasons, and
  HTTP 504 handling without `task_id`.

## 0.1.0

First release.

- `task_proxy` is a `TaskProxy`
  (`type`, `host`, `port`, `login`, `password`).
  `recaptcha_v2` and `turnstile` take it; `recaptcha_v3` has no proxy. A wrong
  type, a port outside 1–65535 or a login without a password raises
  `ValueError` before any request. The login and password are kept out of
  errors and `repr`.
- Error code `codes.PROXY_UNREACHABLE` (`proxy_unreachable`): the task proxy
  did not work. The task is not sent again.
- `Solution.billing` and `TaskFailedError.billing`: a `Billing` with
  `charged` and `reason`, or `None` when the API did not say.
- `balance()` reads the balance of the account (`GET /api/balance`): a
  `Balance` with `limited`, `real`, `bonus`, `frozen`, `available`,
  `bonus_expires_at` and `bonus_expiring`; sums are decimal strings as sent,
  so no digit is lost. A balance too low for a task raises
  `InsufficientBalanceError` (HTTP 402 `insufficient_balance`), never retried.
  Codes `codes.INSUFFICIENT_BALANCE`, `codes.BALANCE_UNAVAILABLE` (a balance
  read is retried after it), `codes.INSUFFICIENT_SCOPE` and
  `codes.IP_NOT_ALLOWED`.
- `balance()` raises too many balance reads (`RateLimitError`) at once, with no
  repeat, unless the answer has `Retry-After`. An HTTP 402 is final even when
  its body breaks off: never retried, code `insufficient_balance`.

- `SkipCap` and `AsyncSkipCap` clients with `image`, `text`, `grid`,
  `recaptcha_v2`, `recaptcha_v3`, `turnstile`, `solve`, `submit`, `result`,
  `wait` and `report`.
- Defaults: timeouts 5 s (connect), 75 s (requests that wait for the answer),
  30 s (other requests); deadlines 70 s (`image`, `text`, `grid`), 300 s
  (reCAPTCHA, Turnstile, `wait()`), 180 s (`wait()` with `interval`); 2 retries
  per request; 2 tasks per `solve()`.
- While waiting for a task, temporary errors do not end the wait; only the
  deadline, a request error or a failed task does.
- The client's own connection has no cap on parallel requests and does not
  follow redirects.
