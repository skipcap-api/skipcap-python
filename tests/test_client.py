import base64
from pathlib import Path

import httpx2
import pytest

from skipcap import (
    AsyncSkipCap,
    GridTask,
    ImageTask,
    RecaptchaV3Task,
    SkipCap,
    SkipCapError,
    TaskProxy,
    TextTask,
    Timeouts,
    TurnstileTask,
    __version__,
)

from .conftest import API_KEY, Runner, Site, completed, serve

PNG = b"\x89PNG\r\n"
PNG_B64 = base64.b64encode(PNG).decode()


def test_key_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SKIPCAP_API_KEY", "sk_env")
    monkeypatch.setenv("SKIPCAP_BASE_URL", "https://staging.example.test/")
    server = serve(completed())
    with SkipCap(
        http_client=httpx2.Client(transport=httpx2.MockTransport(server))
    ) as client:
        client.text("2 + 2")
    request = server.requests[0]
    assert request.headers["Authorization"] == "Bearer sk_env"
    assert str(request.url) == "https://staging.example.test/api/solve"


def test_missing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SKIPCAP_API_KEY", raising=False)
    with pytest.raises(SkipCapError, match="SKIPCAP_API_KEY"):
        SkipCap()
    with pytest.raises(SkipCapError):
        AsyncSkipCap()


def test_default_base_url_and_headers(
    run: Runner, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SKIPCAP_BASE_URL", raising=False)
    server = serve(completed())
    run(server, lambda c: c.text("2 + 2"))
    request = server.requests[0]
    assert str(request.url) == "https://api.skipcap.io/api/solve"
    assert request.headers["User-Agent"] == f"skipcap-python/{__version__}"
    assert "X-Request-ID" not in request.headers


def test_kind_bodies(run: Runner, tmp_path: Path) -> None:
    path = tmp_path / "captcha.png"
    path.write_bytes(PNG)
    server = serve(*[completed() for _ in range(7)])
    site: Site = {"site_key": "key", "page_url": "https://example.com/"}
    run(server, lambda c: c.image(image=PNG, case_sensitive=True, numeric=1))
    run(
        server,
        lambda c: c.image(image_path=path, phrase=False, calc=True, language="en"),
    )
    run(server, lambda c: c.text("2 + 2", instructions="digits"))
    run(
        server,
        lambda c: c.grid(image_base64=PNG_B64, instructions="cars", rows=3, cols=3),
    )
    run(server, lambda c: c.recaptcha_v2(**site))
    run(server, lambda c: c.recaptcha_v3(**site, action="login"))
    run(
        server,
        lambda c: c.turnstile(
            **site,
            action="managed",
            data="cdata",
            page_data="chl",
            user_agent="UA",
            task_proxy=TaskProxy(
                type="http", host="h", port=1, login="user", password="pass"
            ),
        ),
    )
    assert server.bodies() == [
        {
            "type": "image",
            "image": PNG_B64,
            "options": {"case_sensitive": True, "numeric": 1},
        },
        {
            "type": "image",
            "image": PNG_B64,
            "options": {"phrase": False, "calc": True, "language": "en"},
        },
        {"type": "text", "text": "2 + 2", "options": {"instructions": "digits"}},
        {
            "type": "grid",
            "image": PNG_B64,
            "options": {"instructions": "cars", "rows": 3, "cols": 3},
        },
        {"type": "recaptcha_v2", **site},
        {"type": "recaptcha_v3", **site, "options": {"action": "login"}},
        {
            "type": "turnstile",
            **site,
            "options": {
                "action": "managed",
                "data": "cdata",
                "page_data": "chl",
                "user_agent": "UA",
                "proxy": {
                    "type": "http",
                    "host": "h",
                    "port": 1,
                    "login": "user",
                    "password": "pass",
                },
            },
        },
    ]


@pytest.mark.parametrize(
    "sources",
    [{}, {"image": PNG, "image_base64": PNG_B64}],
    ids=["none", "two"],
)
def test_exactly_one_image_source(sources: dict[str, bytes | str]) -> None:
    with pytest.raises(ValueError):
        ImageTask(**sources)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        GridTask(**sources, instructions="cars")  # type: ignore[arg-type]


def test_grid_requires_instructions(run: Runner) -> None:
    with pytest.raises(TypeError):
        GridTask(image=PNG)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        GridTask(image=PNG, instructions=123)  # type: ignore[arg-type]
    for blank in ("", "   \t\n"):
        with pytest.raises(ValueError, match="instructions"):
            GridTask(image=PNG, instructions=blank)
        server = serve()
        with pytest.raises(ValueError, match="instructions"):
            run(server, lambda c, text=blank: c.grid(image=PNG, instructions=text))  # type: ignore[misc]
        assert server.requests == []


def test_solve_checks_attempts_before_reading_disk(run: Runner) -> None:
    server = serve()
    task = ImageTask(image_path="/nonexistent/captcha-does-not-exist.png")
    with pytest.raises(ValueError, match="attempts"):
        run(server, lambda c: c.solve(task, attempts=0))
    assert server.requests == []


def test_timeouts_are_passed_per_request(run: Runner) -> None:
    seen: list[dict[str, float]] = []

    def answer(request: httpx2.Request) -> httpx2.Response:
        seen.append(request.extensions["timeout"])
        return completed()

    server = serve(answer, answer)
    run(server, lambda c: c.text("2 + 2"))
    run(
        server,
        lambda c: c.submit(TextTask(text="2 + 2")),
        timeouts=Timeouts(connect=2, request=9),
    )
    assert seen[0] == {"connect": 5.0, "read": 70.0, "write": 70.0, "pool": 70.0}
    assert seen[1] == {"connect": 2.0, "read": 9.0, "write": 9.0, "pool": 9.0}


def test_with_options_shares_the_connection() -> None:
    server = serve(completed(), completed())
    http = httpx2.Client(transport=httpx2.MockTransport(server))
    with SkipCap(API_KEY, http_client=http) as client:
        quick = client.with_options(timeouts=Timeouts(image_deadline=10), attempts=1)
        quick.text("2 + 2")
        quick.close()
        client.text("2 + 2")
    assert not http.is_closed
    assert len(server.requests) == 2


def test_own_http_client_is_not_closed() -> None:
    http = httpx2.Client(transport=httpx2.MockTransport(serve()))
    with SkipCap(API_KEY, http_client=http):
        pass
    assert not http.is_closed
    with SkipCap(API_KEY) as client:
        own = client._connection.http
    assert own.is_closed


def test_task_classes_are_public() -> None:
    task = RecaptchaV3Task(site_key="k", page_url="https://example.com/", action="a")
    assert task._body()["options"] == {"action": "a"}
    assert not TurnstileTask(site_key="k", page_url="u", page_data="p")._resendable
