# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""What a reviewer tries first: an app that's down, broken files, expired tokens, 200 with an error body."""
import httpx
import pytest

from authzhunt.cli import main, session_warnings
from authzhunt.config import ConfigError, parse_config
from authzhunt.engine import Result, Runner
from authzhunt.oracle import Verdict
from authzhunt.requests_file import parse_requests

CFG = {
    "base_url": "http://127.0.0.1:9000",
    "identities": {"alice": {"headers": {"Authorization": "Bearer a"}},
                   "bob": {"headers": {"Authorization": "Bearer b"}}},
    "canaries": [{"value": "CANARY-alice-0001", "owner": "alice"}],
}


def _run(handler, requests):
    cfg = parse_config(CFG)
    reqs = parse_requests({"requests": requests}, set(cfg.identities))
    return Runner(cfg, client=httpx.Client(transport=httpx.MockTransport(handler))).run(reqs)


def test_unreachable_app_is_a_plain_error():
    def down(request):
        raise httpx.ConnectError("refused")

    runner = Runner(parse_config(CFG), client=httpx.Client(transport=httpx.MockTransport(down)))
    with pytest.raises(ConfigError, match="can't reach the app"):
        runner.preflight()


def test_cli_reports_unreachable_app_and_bad_yaml_without_traceback(tmp_path, capsys):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("base_url: http://127.0.0.1:9\nidentities: {a: {}, b: {}}\n")
    reqs = tmp_path / "r.yaml"
    reqs.write_text("requests:\n  - {id: r, method: GET, path: /x, owner: a}\n")
    assert main(["run", "--config", str(cfg), "--requests", str(reqs), "--out", str(tmp_path / "o")]) == 1
    assert "can't reach the app" in capsys.readouterr().err
    cfg.write_text("base_url: [\n")
    assert main(["run", "--config", str(cfg), "--requests", str(reqs)]) == 1
    assert "isn't valid" in capsys.readouterr().err


def test_200_with_an_error_body_is_not_a_finding():
    def app(request):
        if request.headers.get("authorization") == "Bearer a":
            return httpx.Response(200, json={"note": "CANARY-alice-0001"})
        return httpx.Response(200, json={"error": "forbidden"})

    results = _run(app, [{"id": "read", "method": "GET", "path": "/notes/1", "owner": "alice"}])
    bob = next(r for r in results if r.identity == "bob")
    assert bob.verdict is Verdict.ALLOWED_NO_LEAK


def test_accepted_write_with_no_effect_is_not_a_finding():
    state = {"title": "mine"}

    def app(request):
        if request.method == "PATCH":
            return httpx.Response(200, json={"ok": True})  # says yes, changes nothing
        return httpx.Response(200, json=state)

    results = _run(app, [{"id": "edit", "method": "PATCH", "path": "/notes/1", "owner": "alice",
                          "family": "action", "body": '{"title": "hacked"}',
                          "verify": {"method": "GET", "path": "/notes/1", "as": "alice",
                                     "expect_contains": ["hacked"]}}])
    assert {r.identity: r.verdict for r in results}["bob"] is Verdict.ACCEPTED_NO_EFFECT


def test_verify_that_cannot_run_is_an_error_not_a_crash():
    def app(request):
        if request.method == "GET":
            raise httpx.ReadTimeout("slow")
        return httpx.Response(204)

    results = _run(app, [{"id": "del", "method": "DELETE", "path": "/notes/1", "owner": "alice", "family": "action",
                          "verify": {"method": "GET", "path": "/notes/1", "as": "alice", "expect_status": 404}}])
    assert results and all(r.verdict is Verdict.ERROR for r in results if r.identity != "alice")


def _r(identity, verdict, status):
    return Result("x", "direct", "GET", "/x", identity, status, verdict)


def test_expired_session_and_failed_owner_are_warned_about():
    results = [_r("alice", Verdict.BASELINE_FAILED, 401)] + [_r("bob", Verdict.DENIED, 401) for _ in range(3)]
    lines = session_warnings(results)
    assert any("owner's own request failed (alice)" in w for w in lines)
    assert any("bob got 401 on all 3" in w for w in lines)
    assert session_warnings([_r("bob", Verdict.DENIED, 403)] * 3) == []
