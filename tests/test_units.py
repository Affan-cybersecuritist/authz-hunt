# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
import json

import pytest

from authzhunt.config import Canary, ConfigError, parse_config
from authzhunt.oracle import Verdict, classify_action, classify_read, similarity
from authzhunt.requests_file import har_to_requests, parse_requests, substitute

BASE = {
    "base_url": "http://127.0.0.1:9000",
    "identities": {"a": {"headers": {"Authorization": "Bearer x"}}, "b": {}},
    "canaries": [{"value": "CANARY-a-0001", "owner": "a"}],
}


def test_public_host_is_refused():
    with pytest.raises(ConfigError, match="Refusing"):
        parse_config({**BASE, "base_url": "https://example.com"})


def test_extra_local_host_can_be_allowed():
    cfg = parse_config({**BASE, "base_url": "http://app:3000", "allowed_hosts": ["app"]})
    assert cfg.base_url == "http://app:3000"


def test_anonymous_is_built_in_and_reserved():
    cfg = parse_config(BASE)
    assert "anonymous" in cfg.identities
    with pytest.raises(ConfigError):
        parse_config({**BASE, "identities": {**BASE["identities"], "anonymous": {}}})


def test_short_or_duplicate_canaries_rejected():
    with pytest.raises(ConfigError, match="too short"):
        parse_config({**BASE, "canaries": [{"value": "abc", "owner": "a"}]})
    dup = [{"value": "CANARY-a-0001", "owner": "a"}, {"value": "CANARY-a-0001", "owner": "b"}]
    with pytest.raises(ConfigError, match="unique"):
        parse_config({**BASE, "canaries": dup})


def test_canary_visibility():
    c = Canary("CANARY-x-1234", owner="a", visible_to={"b"})
    assert c.may_be_seen_by("a") and c.may_be_seen_by("b") and not c.may_be_seen_by("c")


def test_read_classification():
    hidden = [Canary("CANARY-a-0001", "a")]
    assert classify_read(200, '{"t":"CANARY-a-0001"}', hidden)[0] is Verdict.LEAK
    # a leak still counts even when the status code says "error"
    assert classify_read(404, "CANARY-a-0001", hidden)[0] is Verdict.LEAK
    assert classify_read(403, "no", hidden)[0] is Verdict.DENIED
    assert classify_read(302, "", hidden)[0] is Verdict.DENIED
    assert classify_read(500, "boom", hidden)[0] is Verdict.ERROR
    assert classify_read(200, "[]", hidden)[0] is Verdict.ALLOWED_NO_LEAK


def test_action_classification():
    assert classify_action(200, "{}", [], True)[0] is Verdict.VULNERABLE_ACTION
    assert classify_action(200, "{}", [], False)[0] is Verdict.ACCEPTED_NO_EFFECT
    assert classify_action(204, "", [], None)[0] is Verdict.ACCEPTED_UNVERIFIED
    assert classify_action(403, "", [], False)[0] is Verdict.DENIED
    # refused on paper but the state changed anyway
    assert classify_action(403, "", [], True)[0] is Verdict.VULNERABLE_ACTION


def test_similarity_ignores_key_order():
    assert similarity('{"a":1,"b":2}', '{"b":2,"a":1}') == 1.0
    assert similarity("abc", "xyz") < 0.5


def test_substitute_and_unknown_variable():
    assert substitute("/n/{id}", {"id": "7"}) == "/n/7"
    with pytest.raises(ConfigError, match="unknown variable"):
        substitute("/n/{nope}", {})


def test_request_validation():
    ids = {"a", "b", "anonymous"}
    with pytest.raises(ConfigError, match="owner"):
        parse_requests({"requests": [{"owner": "zz", "path": "/"}]}, ids)
    with pytest.raises(ConfigError, match="family"):
        parse_requests({"requests": [{"owner": "a", "path": "/", "family": "weird"}]}, ids)
    reqs = parse_requests({"requests": [{"owner": "a", "path": "/x", "method": "post", "body": {"k": 1}}]}, ids)
    assert reqs[0].state_changing and json.loads(reqs[0].body) == {"k": 1}


def test_har_import_strips_identity_and_static(tmp_path):
    har = {"log": {"entries": [
        {"request": {"method": "GET", "url": "http://localhost:3000/api/items/5?x=1",
                     "headers": [{"name": "Authorization", "value": "Bearer secret"},
                                 {"name": "Cookie", "value": "s=1"},
                                 {"name": "Accept", "value": "application/json"}]}},
        {"request": {"method": "GET", "url": "http://localhost:3000/static/app.js", "headers": []}},
        {"request": {"method": "GET", "url": "http://other:1/api", "headers": []}},
        {"request": {"method": "POST", "url": "http://localhost:3000/api/items", "headers": [],
                     "postData": {"text": "{\"name\":\"n\"}"}}},
    ]}}
    p = tmp_path / "a.har"
    p.write_text(json.dumps(har))
    out = har_to_requests(p, "alice", "localhost:3000", {"authorization", "cookie"})["requests"]
    assert [r["path"] for r in out] == ["/api/items/5?x=1", "/api/items"]
    assert out[0]["headers"] == {"Accept": "application/json"}
    assert "secret" not in json.dumps(out)
    assert out[1]["body"] == '{"name":"n"}'
