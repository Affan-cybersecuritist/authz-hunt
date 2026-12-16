# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""HTML report, SARIF output, results round trip, exit codes and the demo command."""
import base64
import hashlib
import json
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest
import yaml

from authzhunt.cli import main
from authzhunt.config import ConfigError, is_local_name, parse_config
from authzhunt.engine import Result
from authzhunt.html_report import CSS, JS, to_html
from authzhunt.oracle import Verdict
from authzhunt.report import load_results, to_json
from authzhunt.sarif import _line_of, to_sarif

EX = Path(__file__).resolve().parents[1] / "authzhunt" / "examples"

EVIL = "<script>alert(1)</script>"


def _results():
    return [
        Result("read-note", "direct", "GET", "/api/notes/1", "alice", 200, Verdict.OWNER),
        Result("read-note", "direct", "GET", "/api/notes/1", "bob", 200, Verdict.LEAK,
               "response contains data seeded for alice", 1.0, ["CANARY-alice-note-a1f3"],
               "curl -i -X GET 'http://127.0.0.1/api/notes/1' -H 'Authorization: <bob authorization>'"),
        Result("read-note", "direct", "GET", "/api/notes/1", "carol", 404, Verdict.DENIED),
        Result("x" + EVIL, "unlabelled", "GET", "/p/" + EVIL, "bob", 200, Verdict.ALLOWED_NO_LEAK, EVIL),
    ]


class _Collect(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts, self.in_script = [], False

    def handle_starttag(self, tag, attrs):
        self.in_script = tag == "script"

    def handle_endtag(self, tag):
        self.in_script = False

    def handle_data(self, data):
        if self.in_script:
            self.scripts.append(data)


def test_html_escapes_everything_from_the_target():
    page = to_html(_results(), "demo " + EVIL)
    assert EVIL not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    p = _Collect()
    p.feed(page)
    assert p.scripts == [JS]  # the only script is ours


def test_html_csp_hashes_match_inline_code():
    page = to_html(_results(), "demo")
    for code in (CSS, JS):
        digest = base64.b64encode(hashlib.sha256(code.encode()).digest()).decode()
        assert f"'sha256-{digest}'" in page
    assert "unsafe-inline" not in page
    assert "default-src 'none'" in page


def test_html_counts_and_never_holds_tokens():
    page = to_html(_results(), "demo")
    assert "<b>1</b>candidate findings" in page
    assert "<b>1</b>correctly denied" in page
    assert "tok-" not in page


def test_sarif_points_at_the_request_line(tmp_path):
    reqs = tmp_path / "r.yaml"
    reqs.write_text("requests:\n  - id: list\n    owner: alice\n    path: /a\n  - id: read-note\n    owner: alice\n")
    doc = json.loads(to_sarif(_results(), reqs))
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0"
    assert [r["ruleId"] for r in run["results"]] == ["authz/direct"]
    res = run["results"][0]
    assert res["level"] == "error"
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 5
    assert run["tool"]["driver"]["rules"][0]["properties"]["tags"][1] == "API1:2023"
    with_review = json.loads(to_sarif(_results(), reqs, include_review=True))["runs"][0]["results"]
    assert {r["level"] for r in with_review} == {"error", "note"}


def test_sarif_line_falls_back_to_base_request():
    text = "requests:\n  - id: read-note\n"
    assert _line_of(text, "read-note~swap-carol_note") == 2
    assert _line_of(text, "missing") == 1


def test_results_round_trip(tmp_path):
    p = tmp_path / "results.json"
    p.write_text(to_json(_results()))
    back = load_results(p)
    assert back == _results()


def test_report_command_rebuilds_outputs(tmp_path):
    p = tmp_path / "results.json"
    p.write_text(to_json(_results()))
    assert main(["report", str(p), "--name", "rebuilt"]) == 0
    assert "rebuilt" in (tmp_path / "report.html").read_text()
    assert (tmp_path / "results.sarif").exists()


@pytest.mark.parametrize("host,ok", [
    ("app", True), ("api.local", True), ("db.internal", True), ("10.0.0.5", True), ("192.168.1.2", True),
    ("example.com", False), ("8.8.8.8", False), ("api.github.com", False), ("", False),
])
def test_only_local_hosts_can_be_allowed(host, ok):
    assert is_local_name(host) is ok


def test_public_allowed_host_is_refused():
    base = {"base_url": "http://localhost:1", "identities": {"a": {}, "b": {}}}
    with pytest.raises(ConfigError, match="local machines"):
        parse_config({**base, "allowed_hosts": ["example.com"]})


def _cfg(tmp_path, url, name="c.yaml"):
    data = yaml.safe_load((EX / "notes-api.config.yaml").read_text())
    data["base_url"] = url
    p = tmp_path / name
    p.write_text(yaml.safe_dump(data))
    return p


def test_fail_on_controls_exit_code(tmp_path, vulnerable_url, hardened_url):
    reqs = str(EX / "notes-api.requests.yaml")
    vul, hard = _cfg(tmp_path, vulnerable_url), _cfg(tmp_path, hardened_url, "h.yaml")
    assert main(["run", "--config", str(vul), "--requests", reqs, "--out", str(tmp_path / "a")]) == 2
    assert main(["run", "--config", str(vul), "--requests", reqs, "--out", str(tmp_path / "b"),
                 "--fail-on", "never"]) == 0
    assert main(["run", "--config", str(hard), "--requests", reqs, "--out", str(tmp_path / "c")]) == 0
    assert main(["run", "--config", str(hard), "--requests", reqs, "--out", str(tmp_path / "d"),
                 "--fail-on", "review"]) == 2
    for name in ("report.html", "report.md", "results.json", "results.sarif"):
        assert (tmp_path / "a" / name).exists()


def test_run_combines_request_files_and_rejects_repeated_ids(tmp_path, vulnerable_url):
    cfg = _cfg(tmp_path, vulnerable_url)
    code = main(["run", "--config", str(cfg), "--requests", str(EX / "notes-api.requests.yaml"),
                 "--requests", str(EX / "notes-api.graphql.yaml"), "--out", str(tmp_path / "o")])
    assert code == 2
    ids = {r["request_id"] for r in json.loads((tmp_path / "o" / "results.json").read_text())}
    assert {"read-note", "gql-note"} <= ids
    same = str(EX / "notes-api.requests.yaml")
    assert main(["run", "--config", str(cfg), "--requests", same, "--requests", same,
                 "--out", str(tmp_path / "p")]) == 1


def test_base_url_override_keeps_the_host_guard(tmp_path, capsys):
    cfg = _cfg(tmp_path, "http://127.0.0.1:1")
    assert main(["run", "--config", str(cfg), "--requests", str(EX / "notes-api.requests.yaml"),
                 "--base-url", "https://example.com", "--out", str(tmp_path / "o")]) == 1
    assert "Refusing" in capsys.readouterr().err


def test_demo_command_vulnerable_and_hardened(tmp_path):
    assert main(["demo", "--out", str(tmp_path / "v")]) == 0
    vul = json.loads((tmp_path / "v" / "results.json").read_text())
    assert sum(r["verdict"] in ("LEAK", "VULNERABLE_ACTION") for r in vul) == 24
    assert main(["demo", "--hardened", "--out", str(tmp_path / "h")]) == 0
    hard = json.loads((tmp_path / "h" / "results.json").read_text())
    assert not [r for r in hard if r["verdict"] in ("LEAK", "VULNERABLE_ACTION")]
    assert re.search(r"<b>24</b>candidate findings", (tmp_path / "v" / "report.html").read_text())
