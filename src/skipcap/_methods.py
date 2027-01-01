import os
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Mapping
from typing import Generic, TypeVar

from ._models import Solution
from ._tasks import (
    AkamaiMaterial,
    AkamaiWebTask,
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

_R = TypeVar("_R", Solution, Awaitable[Solution])


class _TaskMethods(ABC, Generic[_R]):
    """One method per task type; each builds the task and calls ``solve()``."""

    @abstractmethod
    def solve(
        self,
        task: Task,
        *,
        deadline: float | None = None,
        attempts: int | None = None,
        idempotency_key: str | None = None,
    ) -> _R:
        """Solve ``task`` and return its Solution."""

    def image(
        self,
        *,
        image: bytes | None = None,
        image_path: str | os.PathLike[str] | None = None,
        image_base64: str | None = None,
        case_sensitive: bool | None = None,
        numeric: int | None = None,
        phrase: bool | None = None,
        calc: bool | None = None,
        instructions: str | None = None,
        language: str | None = None,
        deadline: float | None = None,
        attempts: int | None = None,
        idempotency_key: str | None = None,
    ) -> _R:
        """Read the text in an image. See :class:`ImageTask`."""
        task = ImageTask(
            image=image,
            image_path=image_path,
            image_base64=image_base64,
            case_sensitive=case_sensitive,
            numeric=numeric,
            phrase=phrase,
            calc=calc,
            instructions=instructions,
            language=language,
        )
        return self.solve(
            task, deadline=deadline, attempts=attempts, idempotency_key=idempotency_key
        )

    def text(
        self,
        text: str,
        *,
        case_sensitive: bool | None = None,
        numeric: int | None = None,
        phrase: bool | None = None,
        calc: bool | None = None,
        instructions: str | None = None,
        language: str | None = None,
        deadline: float | None = None,
        attempts: int | None = None,
        idempotency_key: str | None = None,
    ) -> _R:
        """Answer a question given as text. See :class:`TextTask`."""
        task = TextTask(
            text=text,
            case_sensitive=case_sensitive,
            numeric=numeric,
            phrase=phrase,
            calc=calc,
            instructions=instructions,
            language=language,
        )
        return self.solve(
            task, deadline=deadline, attempts=attempts, idempotency_key=idempotency_key
        )

    def grid(
        self,
        *,
        image: bytes | None = None,
        image_path: str | os.PathLike[str] | None = None,
        image_base64: str | None = None,
        instructions: str,
        rows: int | None = None,
        cols: int | None = None,
        language: str | None = None,
        deadline: float | None = None,
        attempts: int | None = None,
        idempotency_key: str | None = None,
    ) -> _R:
        """Select the matching tiles of a grid image. See :class:`GridTask`."""
        task = GridTask(
            image=image,
            image_path=image_path,
            image_base64=image_base64,
            instructions=instructions,
            rows=rows,
            cols=cols,
            language=language,
        )
        return self.solve(
            task, deadline=deadline, attempts=attempts, idempotency_key=idempotency_key
        )

    def recaptcha_v2(
        self,
        *,
        site_key: str,
        page_url: str,
        task_proxy: TaskProxy | None = None,
        deadline: float | None = None,
        attempts: int | None = None,
        idempotency_key: str | None = None,
    ) -> _R:
        """Get a reCAPTCHA v2 token. See :class:`RecaptchaV2Task`."""
        return self.solve(
            RecaptchaV2Task(
                site_key=site_key, page_url=page_url, task_proxy=task_proxy
            ),
            deadline=deadline,
            attempts=attempts,
            idempotency_key=idempotency_key,
        )

    def recaptcha_v3(
        self,
        *,
        site_key: str,
        page_url: str,
        action: str,
        deadline: float | None = None,
        attempts: int | None = None,
        idempotency_key: str | None = None,
    ) -> _R:
        """Get a reCAPTCHA v3 token. See :class:`RecaptchaV3Task`."""
        return self.solve(
            RecaptchaV3Task(site_key=site_key, page_url=page_url, action=action),
            deadline=deadline,
            attempts=attempts,
            idempotency_key=idempotency_key,
        )

    def turnstile(
        self,
        *,
        site_key: str,
        page_url: str,
        action: str | None = None,
        data: str | None = None,
        page_data: str | None = None,
        user_agent: str | None = None,
        task_proxy: TaskProxy | None = None,
        deadline: float | None = None,
        attempts: int | None = None,
        idempotency_key: str | None = None,
    ) -> _R:
        """Get a Turnstile token. See :class:`TurnstileTask`."""
        task = TurnstileTask(
            site_key=site_key,
            page_url=page_url,
            action=action,
            data=data,
            page_data=page_data,
            user_agent=user_agent,
            task_proxy=task_proxy,
        )
        return self.solve(
            task, deadline=deadline, attempts=attempts, idempotency_key=idempotency_key
        )

    def aws_waf(
        self,
        *,
        website_url: str,
        task_proxy: TaskProxy,
        key: str | None = None,
        iv: str | None = None,
        context: str | None = None,
        challenge_script: str | None = None,
        captcha_script: str | None = None,
        user_agent: str | None = None,
        deadline: float | None = None,
        attempts: int | None = None,
        idempotency_key: str | None = None,
    ) -> _R:
        """Get an AWS WAF token. See :class:`AwsWafTask`."""
        task = AwsWafTask(
            website_url=website_url,
            task_proxy=task_proxy,
            key=key,
            iv=iv,
            context=context,
            challenge_script=challenge_script,
            captcha_script=captcha_script,
            user_agent=user_agent,
        )
        return self.solve(
            task, deadline=deadline, attempts=attempts, idempotency_key=idempotency_key
        )

    def hcaptcha(
        self,
        *,
        site_key: str,
        website_url: str,
        task_proxy: TaskProxy | None = None,
        is_invisible: bool | None = None,
        enterprise_payload: HCaptchaEnterprisePayload | None = None,
        domain: str | None = None,
        user_agent: str | None = None,
        fallback_to_actual_ua: bool | None = None,
        deadline: float | None = None,
        attempts: int | None = None,
        idempotency_key: str | None = None,
    ) -> _R:
        """Get an hCaptcha token. See :class:`HCaptchaTask`."""
        task = HCaptchaTask(
            site_key=site_key,
            website_url=website_url,
            task_proxy=task_proxy,
            is_invisible=is_invisible,
            enterprise_payload=enterprise_payload,
            domain=domain,
            user_agent=user_agent,
            fallback_to_actual_ua=fallback_to_actual_ua,
        )
        return self.solve(
            task, deadline=deadline, attempts=attempts, idempotency_key=idempotency_key
        )

    def akamai_web(
        self,
        *,
        material: AkamaiMaterial,
        page_url: str = "",
        user_agent: str | None = None,
        accept_language: str | None = None,
        cookies: Mapping[str, str] | None = None,
        deadline: float | None = None,
        attempts: int | None = None,
        idempotency_key: str | None = None,
    ) -> _R:
        """Generate an Akamai Web challenge payload. See :class:`AkamaiWebTask`."""
        task = AkamaiWebTask(
            material=material,
            page_url=page_url,
            user_agent=user_agent,
            accept_language=accept_language,
            cookies=cookies,
        )
        return self.solve(
            task, deadline=deadline, attempts=attempts, idempotency_key=idempotency_key
        )
