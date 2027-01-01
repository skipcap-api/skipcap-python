"""Every Python example of README.md runs against a mocked API."""

import json
import re
from pathlib import Path

import httpx2
import pytest

import skipcap._client

README = Path(__file__).resolve().parents[1] / "README.md"
EXAMPLES = re.findall(r"```python\n(.*?)```", README.read_text(encoding="utf-8"), re.S)
ANSWERS = {
    "image": "x7Kp2",
    "text": "8",
    "grid": "click:1/4/7",
    "recaptcha_v2": "03AFcWeA-token",
    "recaptcha_v3": "03AFcWeA-token",
    "turnstile": "0.turnstile-token",
    "aws_waf": "aws-waf-token",
    "hcaptcha": "P1_hcaptcha-token",
    "akamai_web": '{"payload":"v1_sample"}',
}


def api(request: httpx2.Request) -> httpx2.Response:
    assert request.url.host == "api.skipcap.io"
    assert request.headers["Authorization"] == "Bearer sk_readme"
    task_id = "task_01HREADME"
    if request.url.path == "/api/submit":
        body = json.loads(request.content)
        return httpx2.Response(
            200, json={"task_id": f"{task_id}:{body['type']}", "status": "processing"}
        )
    if request.url.path == "/api/balance":
        return httpx2.Response(
            200,
            json={
                "currency": "USD",
                "limited": True,
                "real": "9.4820",
                "bonus": "0.6000",
                "frozen": "0.0000",
                "available": "10.0700",
                "bonus_expires_at": "2027-11-27T10:00:00Z",
                "bonus_expiring": "0.6000",
            },
        )
    if request.url.path == "/api/report":
        body = json.loads(request.content)
        return httpx2.Response(200, json={**body, "status": "recorded"})
    if request.url.path == "/api/result":
        task_id = request.url.params["task_id"]
        kind = task_id.split(":")[1]
    else:
        kind = json.loads(request.content)["type"]
    return httpx2.Response(
        200,
        json={
            "task_id": task_id,
            "status": "completed",
            "answer": ANSWERS[kind],
            "metadata": {"solve_time_ms": 210, "user_agent": "Mozilla/5.0"},
        },
    )


def test_readme_has_examples() -> None:
    assert len(EXAMPLES) >= 12
    assert any("client.balance()" in code for code in EXAMPLES)


@pytest.mark.parametrize(
    "code", EXAMPLES, ids=[f"example-{i}" for i in range(len(EXAMPLES))]
)
def test_readme_example(
    code: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SKIPCAP_API_KEY", "sk_readme")
    monkeypatch.delenv("SKIPCAP_BASE_URL", raising=False)
    (tmp_path / "captcha.png").write_bytes(b"\x89PNG captcha")
    (tmp_path / "grid.png").write_bytes(b"\x89PNG grid")
    transport = httpx2.MockTransport(api)
    monkeypatch.setattr(
        skipcap._client, "_new_http_client", lambda: httpx2.Client(transport=transport)
    )
    monkeypatch.setattr(
        skipcap._client,
        "_new_async_http_client",
        lambda: httpx2.AsyncClient(transport=transport),
    )
    exec(compile(code, str(README), "exec"), {"__name__": "__main__"})
