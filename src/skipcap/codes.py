"""Error codes of the SkipCap API.

``APIError.code`` and ``TaskFailedError.code`` hold one of these strings. A code
that is not listed here still comes through as a plain string.
"""

from typing import Final

# Access
MISSING_AUTH: Final = "missing_auth"
INVALID_AUTH_FORMAT: Final = "invalid_auth_format"
INVALID_API_KEY: Final = "invalid_api_key"
IP_NOT_ALLOWED: Final = "ip_not_allowed"
INSUFFICIENT_SCOPE: Final = "insufficient_scope"

# Request
INVALID_JSON: Final = "invalid_json"
MISSING_TYPE: Final = "missing_type"
INVALID_TYPE: Final = "invalid_type"
UNSUPPORTED_TYPE: Final = "unsupported_type"
EMPTY_IMAGE: Final = "empty_image"
EMPTY_TEXT: Final = "empty_text"
INVALID_IMAGE: Final = "invalid_image"
IMAGE_TOO_LARGE: Final = "image_too_large"
MISSING_RECAPTCHA_PARAMS: Final = "missing_recaptcha_params"
INVALID_RECAPTCHA_ACTION: Final = "invalid_recaptcha_action"
INVALID_RECAPTCHA_PARAMS: Final = "invalid_recaptcha_params"
INVALID_PAGE_URL: Final = "invalid_page_url"
UNSUPPORTED_RECAPTCHA_OPTION: Final = "unsupported_recaptcha_option"
MISSING_TURNSTILE_PARAMS: Final = "missing_turnstile_params"
INVALID_TURNSTILE_PARAMS: Final = "invalid_turnstile_params"
FORBIDDEN_TURNSTILE_DESTINATION: Final = "forbidden_turnstile_destination"
INVALID_PARAMS: Final = "invalid_params"
INVALID_PROXY: Final = "invalid_proxy"
MISSING_TASK_ID: Final = "missing_task_id"
INVALID_WAIT: Final = "invalid_wait"
INVALID_IDEMPOTENCY_KEY: Final = "invalid_idempotency_key"
IDEMPOTENCY_CONFLICT: Final = "idempotency_conflict"
INVALID_REPORT_RESULT: Final = "invalid_report_result"
MISSING_AKAMAI_PARAMS: Final = "missing_akamai_params"
UNSUPPORTED_FLOW_FAMILY: Final = "unsupported_flow_family"
ERROR_RECAPTCHA_PARAMS: Final = "ERROR_RECAPTCHA_PARAMS"
ERROR_TURNSTILE_PARAMS: Final = "ERROR_TURNSTILE_PARAMS"

# Task
TASK_NOT_FOUND: Final = "task_not_found"
SOLVE_TIMEOUT: Final = "solve_timeout"
ERROR_CAPTCHA_UNSOLVABLE: Final = "ERROR_CAPTCHA_UNSOLVABLE"
ERROR_TURNSTILE_TIMEOUT: Final = "ERROR_TURNSTILE_TIMEOUT"
ERROR_BAD_PROXY: Final = "ERROR_BAD_PROXY"
PROXY_UNREACHABLE: Final = "proxy_unreachable"
ERROR_TURNSTILE_CHALLENGE_PARAMS_REQUIRED: Final = (
    "ERROR_TURNSTILE_CHALLENGE_PARAMS_REQUIRED"
)
TASK_NOT_COMPLETED: Final = "task_not_completed"
REPORT_WINDOW_EXPIRED: Final = "report_window_expired"
AKAMAI_ERROR: Final = "akamai_error"
AKAMAI_CONTEXT_EXPIRED: Final = "akamai_context_expired"
AKAMAI_CONTEXT_INVALID: Final = "akamai_context_invalid"
AKAMAI_SCRIPT_UNAVAILABLE: Final = "akamai_script_unavailable"
RUNTIME_FAILED: Final = "runtime_failed"
SOLVER_DEADLINE_EXCEEDED: Final = "solver_deadline_exceeded"

# Limits
QUOTA_EXCEEDED: Final = "quota_exceeded"
INSUFFICIENT_BALANCE: Final = "insufficient_balance"
ERROR_RATE_LIMIT: Final = "ERROR_RATE_LIMIT"
QUOTA_UNAVAILABLE: Final = "quota_unavailable"

# Availability
NO_SLOT_AVAILABLE: Final = "no_slot_available"
IDEMPOTENCY_UNAVAILABLE: Final = "idempotency_unavailable"
BALANCE_UNAVAILABLE: Final = "balance_unavailable"
INTERNAL_ERROR: Final = "internal_error"
UNKNOWN_STATUS: Final = "unknown_status"
SOLVER_NOT_CONFIGURED: Final = "solver_not_configured"
RECAPTCHA_NOT_CONFIGURED: Final = "recaptcha_not_configured"
TURNSTILE_NOT_CONFIGURED: Final = "turnstile_not_configured"
AWS_WAF_NOT_CONFIGURED: Final = "aws_waf_not_configured"
HCAPTCHA_NOT_CONFIGURED: Final = "hcaptcha_not_configured"
AKAMAI_NOT_CONFIGURED: Final = "akamai_not_configured"
ERROR_NO_SLOT_AVAILABLE: Final = "ERROR_NO_SLOT_AVAILABLE"
ERROR_INTERNAL_ERROR: Final = "ERROR_INTERNAL_ERROR"

ALL_CODES: Final = frozenset(
    value
    for name, value in dict(globals()).items()
    if name.isupper() and isinstance(value, str)
)
