"""Python client for the SkipCap CAPTCHA solving API."""

from . import codes
from ._client import AsyncSkipCap, SkipCap
from ._flow import ReportResult
from ._models import AkamaiFailure, Balance, Billing, Solution, Timeouts
from ._tasks import (
    AkamaiMaterial,
    AkamaiScriptUnit,
    AkamaiSecCptChallenge,
    AkamaiWebTask,
    AkamaiXhrOverride,
    AwsWafTask,
    GridTask,
    HCaptchaEnterprisePayload,
    HCaptchaTask,
    ImageTask,
    RecaptchaV2Task,
    RecaptchaV3Task,
    Task,
    TaskProxy,
    TextTask,
    TurnstileTask,
)
from ._version import __version__
from .errors import (
    APIError,
    AuthenticationError,
    DeadlineExceededError,
    InsufficientBalanceError,
    InvalidRequestError,
    NotFoundError,
    QuotaExceededError,
    RateLimitError,
    ServerError,
    SkipCapError,
    TaskFailedError,
)

# Not in __all__, so that `from skipcap import *` keeps the built-in names;
# both are subclasses of the built-in exceptions of the same name.
from .errors import ConnectionError as ConnectionError
from .errors import TimeoutError as TimeoutError

__all__ = [
    "APIError",
    "AkamaiFailure",
    "AkamaiMaterial",
    "AkamaiScriptUnit",
    "AkamaiSecCptChallenge",
    "AkamaiWebTask",
    "AkamaiXhrOverride",
    "AsyncSkipCap",
    "AuthenticationError",
    "AwsWafTask",
    "Balance",
    "Billing",
    "DeadlineExceededError",
    "GridTask",
    "HCaptchaEnterprisePayload",
    "HCaptchaTask",
    "ImageTask",
    "InsufficientBalanceError",
    "InvalidRequestError",
    "NotFoundError",
    "QuotaExceededError",
    "RateLimitError",
    "RecaptchaV2Task",
    "RecaptchaV3Task",
    "ReportResult",
    "ServerError",
    "SkipCap",
    "SkipCapError",
    "Solution",
    "Task",
    "TaskFailedError",
    "TaskProxy",
    "TextTask",
    "Timeouts",
    "TurnstileTask",
    "__version__",
    "codes",
]
