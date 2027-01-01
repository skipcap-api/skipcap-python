import base64
import os
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import ClassVar, Literal, get_args

Body = dict[str, object]

ProxyType = Literal["http", "https", "socks4", "socks5"]


@dataclass(frozen=True, kw_only=True)
class TaskProxy:
    """Your proxy to solve a task through.

    ``port`` is 1 to 65535; ``login`` and ``password`` come together or not at
    all (an empty one counts as none) and are not shown by ``repr``. It is not
    the proxy of your own connection to the API; that one is set on the HTTP
    client.
    """

    type: ProxyType
    host: str
    port: int
    login: str | None = field(default=None, repr=False)
    password: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        # Only what is cheap to check here; the API checks the rest.
        if self.type not in get_args(ProxyType):
            raise ValueError("task_proxy type must be http, https, socks4 or socks5")
        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise TypeError("task_proxy port must be an int")
        if not 1 <= self.port <= 65535:
            raise ValueError("task_proxy port must be from 1 to 65535")
        if bool(self.login) != bool(self.password):
            raise ValueError("task_proxy needs both login and password, or neither")

    @property
    def _secrets(self) -> tuple[str, ...]:
        if not self.login or not self.password:
            return ()
        return (f"{self.login}:{self.password}", self.password, self.login)

    def _body(self) -> Body:
        body: Body = {"type": self.type, "host": self.host, "port": self.port}
        if self.login and self.password:
            body.update(login=self.login, password=self.password)
        return body


def _check_proxy(proxy: object) -> None:
    # Callers without type checks may still pass the old string form.
    if proxy is not None and not isinstance(proxy, TaskProxy):
        raise TypeError("task_proxy must be a TaskProxy")


class Task(ABC):
    """A task for ``solve()`` and ``submit()``."""

    # image, text and grid get the short deadline of Timeouts.
    _quick: ClassVar[bool] = False

    @property
    def _resendable(self) -> bool:
        """Whether a new task may be sent after this one failed."""
        return True

    @property
    def _reads_file(self) -> bool:
        return False

    @property
    def _secrets(self) -> tuple[str, ...]:
        """Values that must never show up in an error."""
        return ()

    @abstractmethod
    def _body(self) -> Body:
        """The JSON body of ``POST /api/solve`` and ``POST /api/submit``."""


def _check_one_image(
    image: bytes | None, image_path: object, image_base64: str | None
) -> None:
    if sum(value is not None for value in (image, image_path, image_base64)) != 1:
        raise ValueError("pass exactly one of image, image_path or image_base64")


def _encode_image(
    image: bytes | None,
    image_path: str | os.PathLike[str] | None,
    image_base64: str | None,
) -> str:
    if image is not None:
        return base64.b64encode(image).decode("ascii")
    if image_path is not None:
        return base64.b64encode(Path(image_path).read_bytes()).decode("ascii")
    # _check_one_image has made sure that one of the three is given.
    return image_base64 or ""


def _compact(**fields: object) -> Body:
    return {name: value for name, value in fields.items() if value is not None}


def _with_options(body: Body, options: Body) -> Body:
    if options:
        body["options"] = options
    return body


@dataclass(frozen=True, kw_only=True)
class ImageTask(Task):
    """Read the text in an image.

    Give the image as exactly one of ``image`` (bytes), ``image_path`` (a file)
    or ``image_base64`` (a Base64 string).
    """

    _quick: ClassVar[bool] = True

    image: bytes | None = field(default=None, repr=False)
    image_path: str | os.PathLike[str] | None = None
    image_base64: str | None = field(default=None, repr=False)
    case_sensitive: bool | None = None
    numeric: int | None = None
    """``0`` any characters, ``1`` digits only, ``2`` letters only, ``3`` only
    digits or only letters, ``4`` both digits and letters."""
    phrase: bool | None = None
    calc: bool | None = None
    instructions: str | None = None
    language: str | None = None

    @property
    def _reads_file(self) -> bool:
        return self.image_path is not None

    def __post_init__(self) -> None:
        _check_one_image(self.image, self.image_path, self.image_base64)
        if self.numeric is not None and (
            isinstance(self.numeric, bool) or not isinstance(self.numeric, int)
        ):
            raise TypeError("numeric must be an int")

    def _body(self) -> Body:
        body: Body = {
            "type": "image",
            "image": _encode_image(self.image, self.image_path, self.image_base64),
        }
        return _with_options(
            body,
            _compact(
                case_sensitive=self.case_sensitive,
                numeric=self.numeric,
                phrase=self.phrase,
                calc=self.calc,
                instructions=self.instructions,
                language=self.language,
            ),
        )


@dataclass(frozen=True, kw_only=True)
class TextTask(Task):
    """Answer a question given as text."""

    _quick: ClassVar[bool] = True

    text: str
    case_sensitive: bool | None = None
    numeric: int | None = None
    phrase: bool | None = None
    calc: bool | None = None
    instructions: str | None = None
    language: str | None = None

    def __post_init__(self) -> None:
        if self.numeric is not None and (
            isinstance(self.numeric, bool) or not isinstance(self.numeric, int)
        ):
            raise TypeError("numeric must be an int")

    def _body(self) -> Body:
        return _with_options(
            {"type": "text", "text": self.text},
            _compact(
                case_sensitive=self.case_sensitive,
                numeric=self.numeric,
                phrase=self.phrase,
                calc=self.calc,
                instructions=self.instructions,
                language=self.language,
            ),
        )


@dataclass(frozen=True, kw_only=True)
class GridTask(Task):
    """Select the tiles of a grid image that match ``instructions``.

    The answer lists the tiles, such as ``click:1/4/7``, or is ``click:none``.
    """

    _quick: ClassVar[bool] = True

    image: bytes | None = field(default=None, repr=False)
    image_path: str | os.PathLike[str] | None = None
    image_base64: str | None = field(default=None, repr=False)
    instructions: str
    rows: int | None = None
    cols: int | None = None
    language: str | None = None

    @property
    def _reads_file(self) -> bool:
        return self.image_path is not None

    def __post_init__(self) -> None:
        if not isinstance(self.instructions, str):
            raise TypeError("instructions must be a str")
        if not self.instructions.strip():
            raise ValueError("instructions must not be empty")
        for name, value in (("rows", self.rows), ("cols", self.cols)):
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int)
            ):
                raise TypeError(f"{name} must be an int")
        _check_one_image(self.image, self.image_path, self.image_base64)

    def _body(self) -> Body:
        body: Body = {
            "type": "grid",
            "image": _encode_image(self.image, self.image_path, self.image_base64),
        }
        return _with_options(
            body,
            _compact(
                instructions=self.instructions,
                rows=self.rows,
                cols=self.cols,
                language=self.language,
            ),
        )


@dataclass(frozen=True, kw_only=True)
class RecaptchaV2Task(Task):
    """reCAPTCHA v2, including reCAPTCHA Enterprise: a token for the widget.

    ``task_proxy`` is your proxy to solve the task through, if any.
    """

    site_key: str
    page_url: str
    task_proxy: TaskProxy | None = None

    def __post_init__(self) -> None:
        _check_proxy(self.task_proxy)

    @property
    def _secrets(self) -> tuple[str, ...]:
        return self.task_proxy._secrets if self.task_proxy else ()

    def _body(self) -> Body:
        return _with_options(
            {
                "type": "recaptcha_v2",
                "site_key": self.site_key,
                "page_url": self.page_url,
            },
            _compact(proxy=self.task_proxy._body() if self.task_proxy else None),
        )


@dataclass(frozen=True, kw_only=True)
class RecaptchaV3Task(Task):
    """reCAPTCHA v3, including Enterprise score keys: a token for ``action``."""

    site_key: str
    page_url: str
    action: str

    def _body(self) -> Body:
        return {
            "type": "recaptcha_v3",
            "site_key": self.site_key,
            "page_url": self.page_url,
            "options": {"action": self.action},
        }


@dataclass(frozen=True, kw_only=True)
class TurnstileTask(Task):
    """Cloudflare Turnstile: a token for the widget or for a challenge page.

    For a challenge page pass ``page_data`` (``chlPageData``), ``data``
    (``cData``) and ``action`` from that page. ``user_agent`` is optional and
    does not change the User-Agent the token is obtained with; use
    ``solution.user_agent`` from the answer if you need a matching one.
    ``task_proxy`` is your proxy to solve the task through, if any.
    """

    site_key: str
    page_url: str
    action: str | None = None
    data: str | None = None
    page_data: str | None = None
    user_agent: str | None = None
    task_proxy: TaskProxy | None = None

    def __post_init__(self) -> None:
        _check_proxy(self.task_proxy)

    @property
    def _resendable(self) -> bool:
        # The parameters of a challenge page are valid for one attempt only.
        return not self.page_data

    @property
    def _secrets(self) -> tuple[str, ...]:
        return self.task_proxy._secrets if self.task_proxy else ()

    def _body(self) -> Body:
        return _with_options(
            {
                "type": "turnstile",
                "site_key": self.site_key,
                "page_url": self.page_url,
            },
            _compact(
                action=self.action,
                data=self.data,
                page_data=self.page_data or None,
                user_agent=self.user_agent,
                proxy=self.task_proxy._body() if self.task_proxy else None,
            ),
        )


def _trimmed_optional(name: str, value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a str")
    return value.strip() or None


@dataclass(frozen=True, kw_only=True)
class AwsWafTask(Task):
    """AWS WAF: a token for ``website_url``.

    ``website_url`` and ``task_proxy`` are required. ``key``, ``iv`` and
    ``context`` are optional challenge parameters: pass all three together or
    omit all three. When set, the task is valid for one attempt only and is
    never sent twice. Unlike Turnstile, ``user_agent`` is applied when
    obtaining the token; use ``solution.user_agent`` for the effective
    User-Agent.
    """

    website_url: str
    task_proxy: TaskProxy
    key: str | None = field(default=None, repr=False)
    iv: str | None = field(default=None, repr=False)
    context: str | None = field(default=None, repr=False)
    challenge_script: str | None = None
    captcha_script: str | None = None
    user_agent: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.website_url, str):
            raise TypeError("website_url must be a str")
        if not self.website_url.strip():
            raise ValueError("website_url must not be empty")
        if self.task_proxy is None:
            raise ValueError("task_proxy is required")
        _check_proxy(self.task_proxy)
        challenge = (
            _trimmed_optional("key", self.key),
            _trimmed_optional("iv", self.iv),
            _trimmed_optional("context", self.context),
        )
        if sum(value is not None for value in challenge) not in (0, 3):
            raise ValueError("key, iv and context must all be set or all be empty")
        _trimmed_optional("challenge_script", self.challenge_script)
        _trimmed_optional("captcha_script", self.captcha_script)
        _trimmed_optional("user_agent", self.user_agent)

    @property
    def _resendable(self) -> bool:
        # Challenge parameters (key, iv, context) are valid for one attempt only.
        return not (
            (self.key and self.key.strip())
            or (self.iv and self.iv.strip())
            or (self.context and self.context.strip())
        )

    @property
    def _secrets(self) -> tuple[str, ...]:
        return self.task_proxy._secrets

    def _body(self) -> Body:
        return _with_options(
            {"type": "aws_waf", "website_url": self.website_url.strip()},
            _compact(
                proxy=self.task_proxy._body(),
                key=_trimmed_optional("key", self.key),
                iv=_trimmed_optional("iv", self.iv),
                context=_trimmed_optional("context", self.context),
                challenge_script=_trimmed_optional(
                    "challenge_script", self.challenge_script
                ),
                captcha_script=_trimmed_optional("captcha_script", self.captcha_script),
                user_agent=_trimmed_optional("user_agent", self.user_agent),
            ),
        )


@dataclass(frozen=True, kw_only=True)
class HCaptchaEnterprisePayload:
    """Optional hCaptcha Enterprise payload.

    Passing an instance in :class:`HCaptchaTask` enables Enterprise mode;
    ``rqdata`` is optional and is omitted from ``repr``.
    """

    rqdata: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        _trimmed_optional("rqdata", self.rqdata)

    def _body(self) -> Body:
        return _compact(rqdata=_trimmed_optional("rqdata", self.rqdata))


@dataclass(frozen=True, kw_only=True)
class HCaptchaTask(Task):
    """hCaptcha: a token for a standard, invisible or Enterprise widget.

    ``site_key`` (a UUID) and ``website_url`` are required; hash fragments in
    ``website_url`` are ignored by the API. ``task_proxy`` is optional: without
    it the token is obtained directly; passing one is recommended for
    Enterprise ``rqdata`` tasks. ``enterprise_payload`` enables Enterprise
    mode. ``user_agent`` is applied when obtaining the token; use
    ``solution.user_agent`` for the effective User-Agent.
    """

    site_key: str
    website_url: str
    task_proxy: TaskProxy | None = None
    is_invisible: bool | None = None
    enterprise_payload: HCaptchaEnterprisePayload | None = None
    domain: str | None = None
    user_agent: str | None = None
    fallback_to_actual_ua: bool | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.site_key, str):
            raise TypeError("site_key must be a str")
        if not self.site_key.strip():
            raise ValueError("site_key must not be empty")
        if not isinstance(self.website_url, str):
            raise TypeError("website_url must be a str")
        if not self.website_url.strip():
            raise ValueError("website_url must not be empty")
        _check_proxy(self.task_proxy)
        if self.is_invisible is not None and not isinstance(self.is_invisible, bool):
            raise TypeError("is_invisible must be a bool")
        if self.enterprise_payload is not None and not isinstance(
            self.enterprise_payload, HCaptchaEnterprisePayload
        ):
            raise TypeError(
                "enterprise_payload must be an HCaptchaEnterprisePayload"
            )
        _trimmed_optional("domain", self.domain)
        _trimmed_optional("user_agent", self.user_agent)
        if self.fallback_to_actual_ua is not None and not isinstance(
            self.fallback_to_actual_ua, bool
        ):
            raise TypeError("fallback_to_actual_ua must be a bool")

    @property
    def _secrets(self) -> tuple[str, ...]:
        return self.task_proxy._secrets if self.task_proxy else ()

    def _body(self) -> Body:
        options: Body = _compact(
            proxy=self.task_proxy._body() if self.task_proxy else None,
            is_invisible=self.is_invisible,
            domain=_trimmed_optional("domain", self.domain),
            user_agent=_trimmed_optional("user_agent", self.user_agent),
            fallback_to_actual_ua=self.fallback_to_actual_ua,
        )
        if self.enterprise_payload is not None:
            options["enterprise_payload"] = self.enterprise_payload._body()
        return _with_options(
            {
                "type": "hcaptcha",
                "site_key": self.site_key.strip(),
                "website_url": self.website_url.strip(),
            },
            options,
        )


def _check_int(
    name: str, value: object, *, minimum: int, maximum: int | None = None
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int")
    if value < minimum or (maximum is not None and value > maximum):
        bound = (
            f"{minimum} to {maximum}" if maximum is not None else f"{minimum} or more"
        )
        raise ValueError(f"{name} must be {bound}")
    return value


@dataclass(frozen=True, kw_only=True)
class AkamaiScriptUnit:
    """An inline or external Akamai script unit executed sequentially."""

    src: str
    code: str = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.src, str):
            raise TypeError("script_units src must be a str")
        if not isinstance(self.code, str) or not self.code.strip():
            raise ValueError("script_units code must be a non-empty str")

    def _body(self) -> Body:
        return {"src": self.src.strip(), "code": self.code}


@dataclass(frozen=True, kw_only=True)
class AkamaiXhrOverride:
    """A synthetic XHR or fetch response served during script execution."""

    url_contains: str = field(repr=False)
    status: int
    body: str = field(repr=False)
    content_type: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.url_contains, str) or not self.url_contains.strip():
            raise ValueError("xhr_overrides url_contains must be a non-empty str")
        _check_int("xhr_overrides status", self.status, minimum=100, maximum=599)
        if not isinstance(self.body, str):
            raise TypeError("xhr_overrides body must be a str")
        _trimmed_optional("xhr_overrides content_type", self.content_type)

    def _body(self) -> Body:
        entry: Body = {
            "url_contains": self.url_contains.strip(),
            "status": self.status,
            "body": self.body,
        }
        content_type = _trimmed_optional(
            "xhr_overrides content_type", self.content_type
        )
        if content_type is not None:
            entry["content_type"] = content_type
        return entry


@dataclass(frozen=True, kw_only=True)
class AkamaiSecCptChallenge:
    """Structured ``sec_cpt`` proof-of-work challenge parameters."""

    token: str = field(repr=False)
    timestamp: int
    nonce: str = field(repr=False)
    difficulty: int
    count: int
    timeout_ms: int | None = None
    duration_sec: int | None = None
    cpu: bool | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.token, str) or not self.token.strip():
            raise ValueError("sec_cpt_challenge token must be a non-empty str")
        _check_int("sec_cpt_challenge timestamp", self.timestamp, minimum=1)
        if not isinstance(self.nonce, str) or not self.nonce.strip():
            raise ValueError("sec_cpt_challenge nonce must be a non-empty str")
        _check_int(
            "sec_cpt_challenge difficulty", self.difficulty, minimum=1, maximum=50000
        )
        _check_int("sec_cpt_challenge count", self.count, minimum=1, maximum=4)
        if self.timeout_ms is not None:
            _check_int(
                "sec_cpt_challenge timeout_ms", self.timeout_ms, minimum=0, maximum=5000
            )
        if self.duration_sec is not None:
            _check_int(
                "sec_cpt_challenge duration_sec",
                self.duration_sec,
                minimum=0,
                maximum=30,
            )
        if self.cpu is not None and not isinstance(self.cpu, bool):
            raise TypeError("sec_cpt_challenge cpu must be a bool")

    def _body(self) -> Body:
        return _compact(
            token=self.token.strip(),
            timestamp=self.timestamp,
            nonce=self.nonce.strip(),
            difficulty=self.difficulty,
            count=self.count,
            timeout_ms=self.timeout_ms,
            duration_sec=self.duration_sec,
            cpu=self.cpu,
        )


@dataclass(frozen=True, kw_only=True)
class AkamaiMaterial:
    """Challenge inputs supplied by your client for Akamai Web tasks.

    ``abck``, ``bmsz``, ``sbsd_o`` and ``uuid`` distinguish ``None`` (omitted)
    from ``""`` (sent as an empty string to signal removal).
    """

    family: str
    profile: str | None = None
    script_url: str | None = None
    client_ip: str | None = None
    abck: str | None = field(default=None, repr=False)
    bmsz: str | None = field(default=None, repr=False)
    sbsd_o: str | None = field(default=None, repr=False)
    uuid: str | None = field(default=None, repr=False)
    script: str | None = field(default=None, repr=False)
    script_hash: str | None = None
    context: str | None = field(default=None, repr=False)
    script_units: tuple[AkamaiScriptUnit, ...] | list[AkamaiScriptUnit] | None = field(
        default=None, repr=False
    )
    xhr_overrides: tuple[AkamaiXhrOverride, ...] | list[AkamaiXhrOverride] | None = (
        field(default=None, repr=False)
    )
    sec_cpt_challenge: AkamaiSecCptChallenge | None = field(default=None, repr=False)
    sec_cpt_cookie: str | None = field(default=None, repr=False)
    timer_ticks: int | None = None
    mouse_rounds: int | None = None
    interaction_rounds: int | None = None
    capture_aux_xhr: bool | None = None
    emit_judge_probe: bool | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.family, str) or not self.family.strip():
            raise ValueError("material.family must be a non-empty str")
        for field_name in ("profile", "script_url", "client_ip", "script_hash"):
            _trimmed_optional(field_name, getattr(self, field_name))
        for field_name in (
            "abck",
            "bmsz",
            "sbsd_o",
            "uuid",
            "script",
            "context",
            "sec_cpt_cookie",
        ):
            value = getattr(self, field_name)
            if value is not None and not isinstance(value, str):
                raise TypeError(f"{field_name} must be a str")
        if self.script_units is not None:
            units = list(self.script_units)
            if len(units) > 32:
                raise ValueError("script_units allows at most 32 items")
            for unit in units:
                if not isinstance(unit, AkamaiScriptUnit):
                    raise TypeError("script_units entries must be AkamaiScriptUnit")
        if self.xhr_overrides is not None:
            overrides = list(self.xhr_overrides)
            if len(overrides) > 32:
                raise ValueError("xhr_overrides allows at most 32 items")
            for override in overrides:
                if not isinstance(override, AkamaiXhrOverride):
                    raise TypeError("xhr_overrides entries must be AkamaiXhrOverride")
        if self.sec_cpt_challenge is not None and not isinstance(
            self.sec_cpt_challenge, AkamaiSecCptChallenge
        ):
            raise TypeError("sec_cpt_challenge must be an AkamaiSecCptChallenge")
        for counter_name in ("timer_ticks", "mouse_rounds", "interaction_rounds"):
            counter = getattr(self, counter_name)
            if counter is not None:
                _check_int(counter_name, counter, minimum=0)
        for flag_name in ("capture_aux_xhr", "emit_judge_probe"):
            flag = getattr(self, flag_name)
            if flag is not None and not isinstance(flag, bool):
                raise TypeError(f"{flag_name} must be a bool")
        if self.family.strip() == "sec_cpt":
            if self.sec_cpt_challenge is None or not (
                self.sec_cpt_cookie and self.sec_cpt_cookie.strip()
            ):
                raise ValueError(
                    "sec_cpt requires sec_cpt_challenge and sec_cpt_cookie"
                )

    @property
    def _secrets(self) -> tuple[str, ...]:
        secrets: list[str] = []
        for val in (self.abck, self.bmsz, self.sbsd_o, self.uuid):
            if val:
                secrets.append(val)
        for val in (self.context, self.sec_cpt_cookie):
            if val:
                secrets.append(val)
                stripped = val.strip()
                if stripped and stripped != val:
                    secrets.append(stripped)
        if self.sec_cpt_challenge is not None:
            for val in (
                self.sec_cpt_challenge.token,
                self.sec_cpt_challenge.nonce,
            ):
                if val:
                    secrets.append(val)
                    stripped = val.strip()
                    if stripped and stripped != val:
                        secrets.append(stripped)
        if self.xhr_overrides is not None:
            for ov in self.xhr_overrides:
                if ov.url_contains:
                    secrets.append(ov.url_contains)
                    stripped = ov.url_contains.strip()
                    if stripped and stripped != ov.url_contains:
                        secrets.append(stripped)
        return tuple(secrets)

    def _body(self) -> Body:
        return _compact(
            family=self.family.strip(),
            profile=_trimmed_optional("profile", self.profile),
            script_url=_trimmed_optional("script_url", self.script_url),
            client_ip=_trimmed_optional("client_ip", self.client_ip),
            abck=self.abck,
            bmsz=self.bmsz,
            sbsd_o=self.sbsd_o,
            uuid=self.uuid,
            script=self.script,
            script_hash=_trimmed_optional("script_hash", self.script_hash),
            context=_trimmed_optional("context", self.context),
            script_units=[u._body() for u in self.script_units]
            if self.script_units
            else None,
            xhr_overrides=[o._body() for o in self.xhr_overrides]
            if self.xhr_overrides
            else None,
            sec_cpt_challenge=self.sec_cpt_challenge._body()
            if self.sec_cpt_challenge is not None
            else None,
            sec_cpt_cookie=_trimmed_optional("sec_cpt_cookie", self.sec_cpt_cookie),
            timer_ticks=self.timer_ticks,
            mouse_rounds=self.mouse_rounds,
            interaction_rounds=self.interaction_rounds,
            capture_aux_xhr=self.capture_aux_xhr,
            emit_judge_probe=self.emit_judge_probe,
        )


@dataclass(frozen=True, kw_only=True)
class AkamaiWebTask(Task):
    """Akamai Web payload generation (``sensor_v2``, ``sensor_v3``, ``sbsd``,
    ``interstitial``, or ``sec_cpt``).

    When ``material.context`` or ``material.sec_cpt_challenge`` is set, a
    failed task is not automatically sent a second time.
    """

    material: AkamaiMaterial
    page_url: str = ""
    user_agent: str | None = None
    accept_language: str | None = None
    cookies: Mapping[str, str] | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.material, AkamaiMaterial):
            raise TypeError("material must be an AkamaiMaterial")
        if not isinstance(self.page_url, str):
            raise TypeError("page_url must be a str")
        if self.material.family.strip() != "sec_cpt" and not self.page_url.strip():
            raise ValueError("page_url must not be empty")
        _trimmed_optional("user_agent", self.user_agent)
        _trimmed_optional("accept_language", self.accept_language)
        if self.cookies is not None:
            if not isinstance(self.cookies, Mapping):
                raise TypeError("cookies must be a mapping")
            for key, value in self.cookies.items():
                if not isinstance(key, str) or not isinstance(value, str):
                    raise TypeError("cookies keys and values must be str")

    @property
    def _resendable(self) -> bool:
        return (
            not (self.material.context and self.material.context.strip())
            and self.material.sec_cpt_challenge is None
        )

    @property
    def _secrets(self) -> tuple[str, ...]:
        cookie_values = (
            tuple(v for v in self.cookies.values() if v)
            if self.cookies is not None
            else ()
        )
        return (*cookie_values, *self.material._secrets)

    def _body(self) -> Body:
        cookies: dict[str, str] | None = None
        if self.cookies:
            filtered = {k.strip(): v for k, v in self.cookies.items() if k.strip()}
            if filtered:
                cookies = filtered
        return _compact(
            type="akamai_web",
            page_url=self.page_url.strip() or None,
            user_agent=_trimmed_optional("user_agent", self.user_agent),
            accept_language=_trimmed_optional("accept_language", self.accept_language),
            cookies=cookies,
            material=self.material._body(),
        )
