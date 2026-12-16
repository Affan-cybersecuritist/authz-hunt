# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""Real logins: sessions from a login call, refresh, re-login on 401, cookie isolation, secrets from env."""
import json

import httpx
import pytest

from authzhunt.config import ConfigError, parse_config
from authzhunt.engine import Runner
from authzhunt.requests_file import parse_requests


def _cfg(**alice_login):
    login = {"path": "/login", "body": {"user": "alice", "pw": "{env:ALICE_PW}"}, "token": "data.token"}
    login.update(alice_login)
    return parse_config({
        "base_url": "http://127.0.0.1:9000",
        "identities": {"alice": {"login": login}, "bob": {"headers": {"Authorization": "Bearer bob-static"}}},
        "canaries": [{"value": "CANARY-alice-0001", "owner": "alice"}],
    })


class FakeApp:
    """A tiny API: /login hands out numbered tokens; /me says who you are."""

    def __init__(self, expire_first=False, cookie=False):
        self.issued = 0
        self.logins: list[dict] = []
        self.seen: list[httpx.Request] = []
        self.expire_first = expire_first
        self.cookie = cookie

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        if request.url.path == "/login":
            self.logins.append(json.loads(request.content))
            self.issued += 1
            tok = f"tok{self.issued}"
            if self.cookie:
                return httpx.Response(200, json={}, headers={"set-cookie": f"sid={tok}; Path=/"})
            return httpx.Response(200, json={"data": {"token": tok}})
        auth = request.headers.get("authorization", "") or request.headers.get("cookie", "")
        if self.expire_first and auth.endswith("tok1"):
            return httpx.Response(401)
        return httpx.Response(200, text=f"you are {auth}")


def _runner(app, cfg=None):
    return Runner(cfg or _cfg(), client=httpx.Client(transport=httpx.MockTransport(app)))


def test_login_uses_secret_from_environment(monkeypatch):
    monkeypatch.setenv("ALICE_PW", "s3cret")
    app = FakeApp()
    r = _runner(app).send("GET", "/me", "alice")
    assert app.logins == [{"user": "alice", "pw": "s3cret"}]
    assert r.text == "you are Bearer tok1"
    assert app.seen[0].headers["content-type"] == "application/json"


def test_missing_environment_variable_is_a_clear_error(monkeypatch):
    monkeypatch.delenv("ALICE_PW", raising=False)
    with pytest.raises(ConfigError, match="ALICE_PW"):
        _cfg()


def test_session_is_reused_then_refreshed(monkeypatch):
    monkeypatch.setenv("ALICE_PW", "x")
    clock = [100.0]
    monkeypatch.setattr("authzhunt.engine.time.monotonic", lambda: clock[0])
    app = FakeApp()
    runner = _runner(app, _cfg(refresh_after=30))
    runner.send("GET", "/me", "alice")
    runner.send("GET", "/me", "alice")
    assert runner.logins == 1
    clock[0] += 31
    assert runner.send("GET", "/me", "alice").text == "you are Bearer tok2"
    assert runner.logins == 2


def test_expired_session_logs_in_again_once(monkeypatch):
    monkeypatch.setenv("ALICE_PW", "x")
    app = FakeApp(expire_first=True)
    runner = _runner(app)
    r = runner.send("GET", "/me", "alice")
    assert r.status_code == 200 and r.text == "you are Bearer tok2"
    assert runner.logins == 2


def test_static_identity_never_retries(monkeypatch):
    monkeypatch.setenv("ALICE_PW", "x")

    def deny(request):
        return httpx.Response(401)

    runner = _runner(deny)
    assert runner.send("GET", "/me", "bob").status_code == 401
    assert runner.logins == 0


def test_cookie_login_and_no_cookie_bleed(monkeypatch):
    monkeypatch.setenv("ALICE_PW", "x")
    app = FakeApp(cookie=True)
    runner = _runner(app, _cfg(token=None, cookie="sid"))
    assert runner.send("GET", "/me", "alice").text == "you are sid=tok1"
    # bob's request must not carry alice's session cookie from the login response
    runner.send("GET", "/me", "bob")
    assert "cookie" not in app.seen[-1].headers
    assert app.seen[-1].headers["authorization"] == "Bearer bob-static"


def test_failed_login_and_missing_token_are_explained(monkeypatch):
    monkeypatch.setenv("ALICE_PW", "x")
    with pytest.raises(ConfigError, match="returned 403"):
        _runner(lambda req: httpx.Response(403)).send("GET", "/me", "alice")
    with pytest.raises(ConfigError, match="no token was found"):
        _runner(lambda req: httpx.Response(200, json={"other": 1})).send("GET", "/me", "alice")


@pytest.mark.parametrize("spec, msg", [
    ({"token": "t"}, "path"),
    ({"path": "/l"}, "exactly one of token"),
    ({"path": "/l", "token": "t", "cookie": "c"}, "exactly one of token"),
])
def test_bad_login_blocks_are_rejected(spec, msg):
    with pytest.raises(ConfigError, match=msg):
        parse_config({"base_url": "http://127.0.0.1:9000",
                      "identities": {"a": {"login": spec}, "b": {}}})


def test_curl_keeps_tokens_out(monkeypatch):
    monkeypatch.setenv("ALICE_PW", "x")
    cfg = _cfg()
    [req] = parse_requests({"requests": [{"id": "r", "method": "POST", "path": "/notes", "owner": "bob",
                                          "body": '{"a": 1}'}]}, set(cfg.identities))
    line = _runner(FakeApp(), cfg).curl_for(req, "alice")
    assert "<alice authorization>" in line and "tok" not in line
    assert "Content-Type: application/json" in line


def test_check_can_send_a_body_and_match_a_pattern(monkeypatch):
    monkeypatch.setenv("ALICE_PW", "x")
    cfg = _cfg()
    data = {"requests": [{"id": "r", "method": "GET", "path": "/me", "owner": "alice", "family": "bfla",
                          "verify": {"method": "POST", "path": "/me", "as": "bob", "body": {"q": 1},
                                     "expect_match": [r"you\s+are\s+Bearer"]}}]}
    [req] = parse_requests(data, set(cfg.identities))
    runner = _runner(FakeApp(), cfg)
    assert runner.check(req.verify) is True
    with pytest.raises(ConfigError, match="pattern"):
        parse_requests({"requests": [{**data["requests"][0], "verify": {"path": "/me", "expect_match": ["("]}}]},
                       set(cfg.identities))
