# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""Access maps, drift between two maps, and policy checks."""
import json
from pathlib import Path

import pytest
import yaml

from authzhunt.accessmap import (
    _allowed,
    _judge,
    build_map,
    check_policy,
    diff_maps,
    drift_markdown,
    dump_map,
    exposed,
    load_map,
    load_policy,
    suggest_policy,
    widened,
)
from authzhunt.cli import main
from authzhunt.config import ConfigError
from authzhunt.engine import Result
from authzhunt.html_report import to_html
from authzhunt.oracle import Verdict
from authzhunt.sarif import to_sarif

EX = Path(__file__).resolve().parents[1] / "authzhunt" / "examples"
POLICY = EX / "notes-api.policy.yaml"


def R(rid, ident, verdict, method="GET", path="/api/notes/{n}", operation=""):
    return Result(rid, "direct", method, path, ident, 200, verdict, operation=operation)


def small_map(bob=Verdict.DENIED, extra=()):
    return build_map([R("read", "alice", Verdict.OWNER), R("read", "bob", bob), *extra], "app")


# ---------------------------------------------------------------- map
def test_map_records_owner_and_access_words():
    m = small_map(Verdict.LEAK)
    assert m["identities"] == ["alice", "bob"]
    assert m["requests"]["read"] == {"request": "GET /api/notes/{n}", "family": "direct", "owner": "alice",
                                     "access": {"alice": "owner", "bob": "leak"}}


def test_map_round_trips_through_yaml(tmp_path):
    p = tmp_path / "m.yaml"
    p.write_text(dump_map(small_map()))
    assert load_map(p) == small_map()


def test_map_keeps_graphql_operation_in_the_label():
    m = build_map([R("q", "alice", Verdict.OWNER, "POST", "/graphql", "Note")], "app")
    assert m["requests"]["q"]["request"] == "POST /graphql (Note)"


@pytest.mark.parametrize("text", ["[]", "authzhunt_map: 9\nrequests: {}", "authzhunt_map: 1\nrequests: []",
                                  "authzhunt_map: 1\nrequests: {a: {request: x}}"])
def test_bad_maps_are_refused(tmp_path, text):
    p = tmp_path / "m.yaml"
    p.write_text(text)
    with pytest.raises(ConfigError):
        load_map(p)


# ---------------------------------------------------------------- drift
@pytest.mark.parametrize("before,after,expected", [
    ("deny", "deny", None),
    ("deny", "leak", ("widened", "high")),
    ("deny", "read", ("widened", "medium")),
    ("noop", "write", ("widened", "high")),
    ("read", "leak", ("widened", "high")),
    ("read", "write?", ("changed", "info")),
    ("leak", "deny", ("narrowed", "info")),
    ("deny", "noop", ("changed", "info")),
    ("error", "leak", ("unknown", "review")),
    ("deny", "error", ("unknown", "review")),
    (None, "owner", None),
    (None, "read", ("unknown", "review")),
])
def test_judge(before, after, expected):
    assert _judge(before, after) == expected


def test_diff_flags_widened_access_first():
    old, new = small_map(Verdict.DENIED), small_map(Verdict.LEAK)
    changes = diff_maps(old, new)
    assert [(c.identity, c.kind, c.severity) for c in changes] == [("bob", "widened", "high")]
    assert widened(changes) == changes
    assert diff_maps(old, old) == []


def test_diff_reports_new_and_removed_endpoints():
    old = small_map()
    new = small_map(extra=[R("admin", "alice", Verdict.OWNER, path="/api/admin"),
                           R("admin", "bob", Verdict.LEAK, path="/api/admin"),
                           R("admin", "carol", Verdict.DENIED, path="/api/admin")])
    changes = diff_maps(old, new)
    assert [(c.request_id, c.identity, c.kind, c.severity) for c in changes] == [
        ("admin", "bob", "new-endpoint", "high")]
    gone = diff_maps(new, old)
    assert [(c.request_id, c.kind) for c in gone] == [("admin", "removed")]
    assert widened(gone) == []


def test_drift_markdown():
    assert "No change" in drift_markdown([], "a", "b")
    md = drift_markdown(diff_maps(small_map(), small_map(Verdict.LEAK)), "main", "pr-42")
    assert "1 widened" in md and "| bob | deny | leak | high |" in md and "pr-42 vs main" in md


# ---------------------------------------------------------------- policy
def test_allow_tokens():
    pol = {"roles": {"admin": ["dave"]}, "tenants": {"o1": ["alice", "dave"], "o2": ["carol", "erin"]}}
    assert _allowed(["anyone"], "bob", "alice", pol)
    assert _allowed(["owner"], "alice", "alice", pol)
    assert not _allowed(["owner"], "bob", "alice", pol)
    assert _allowed(["bob"], "bob", "alice", pol)
    assert _allowed(["admin"], "dave", "carol", pol)
    assert _allowed(["admin@same-tenant"], "dave", "alice", pol)
    assert not _allowed(["admin@same-tenant"], "dave", "carol", pol)
    assert _allowed(["same-tenant"], "erin", "carol", pol)
    assert not _allowed(["same-tenant"], "alice", "carol", pol)
    assert not _allowed(["same-tenant"], "bob", None, pol)


def test_policy_rules_first_match_wins_and_default(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text(yaml.safe_dump({"authzhunt_policy": 1, "roles": {"staff": ["bob"]}, "default": ["owner"],
                                 "rules": [{"id": "read", "allow": ["owner", "staff"]},
                                           {"match": "GET /api/notes/*", "allow": ["owner"]}]}))
    pol = load_policy(p)
    assert check_policy(small_map(Verdict.LEAK), pol) == []
    pol["rules"] = pol["rules"][1:]
    v = check_policy(small_map(Verdict.LEAK), pol)
    assert [(x.identity, x.kind, x.severity, x.rule) for x in v] == [
        ("bob", "over-exposed", "high", "rule 1 (GET /api/notes/*)")]
    pol["rules"] = []
    v = check_policy(small_map(Verdict.ALLOWED_NO_LEAK), pol)
    assert [(x.kind, x.severity, x.rule) for x in v] == [("over-exposed", "medium", "default")]
    pol["default"] = ["anyone"]
    v = check_policy(small_map(Verdict.DENIED), pol)
    assert [(x.kind, x.severity) for x in v] == [("over-blocked", "info")]
    assert exposed(v) == []


def test_policy_matches_graphql_operations():
    m = build_map([R("q", "alice", Verdict.OWNER, "POST", "/graphql", "Note"),
                   R("q", "bob", Verdict.LEAK, "POST", "/graphql", "Note")], "app")
    pol = {"rules": [{"match": "POST /graphql (MyNotes)", "allow": ["anyone"]},
                     {"match": "POST /graphql (*)", "allow": ["owner"]}]}
    assert [v.rule for v in check_policy(m, pol)] == ["rule 2 (POST /graphql (*))"]


def test_unknown_results_are_unchecked_not_passed():
    v = check_policy(small_map(Verdict.ERROR), {"rules": []})
    assert [(x.kind, x.severity) for x in v] == [("unchecked", "review")]


@pytest.mark.parametrize("doc", [
    {"authzhunt_policy": 2},
    {"authzhunt_policy": 1, "roles": {"a": "bob"}},
    {"authzhunt_policy": 1, "rules": {"x": 1}},
    {"authzhunt_policy": 1, "rules": [{"match": "GET *"}]},
    {"authzhunt_policy": 1, "rules": [{"match": "GET *", "allow": "owner"}]},
    {"authzhunt_policy": 1, "default": "owner"},
    {"authzhunt_policy": 1, "tenants": {"o": "a"}},
])
def test_bad_policies_are_refused(tmp_path, doc):
    p = tmp_path / "p.yaml"
    p.write_text(yaml.safe_dump(doc))
    with pytest.raises(ConfigError):
        load_policy(p)


def test_suggested_policy_is_a_valid_policy_that_matches_today(tmp_path):
    m = small_map(Verdict.LEAK)
    p = tmp_path / "draft.yaml"
    p.write_text(suggest_policy(m))
    assert "DRAFT" in p.read_text()
    assert check_policy(m, load_policy(p)) == []


# ---------------------------------------------------------------- outputs
def test_html_and_sarif_show_drift_and_policy():
    results = [R("read", "alice", Verdict.OWNER, path="/n/<script>"), R("read", "bob", Verdict.LEAK,
                                                                          path="/n/<script>")]
    old = build_map([R("read", "alice", Verdict.OWNER, path="/n/<script>"),
                     R("read", "bob", Verdict.DENIED, path="/n/<script>")], "app")
    changes = diff_maps(old, build_map(results, "app"))
    violations = check_policy(build_map(results, "app"), {"rules": []})
    page = to_html(results, "app", changes=changes, violations=violations)
    assert "Changes since the baseline map" in page and "Policy check" in page
    assert "/n/<script>" not in page and "/n/&lt;script&gt;" in page
    doc = json.loads(to_sarif(results, changes=changes, violations=violations))
    rules = {r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]}
    assert {"authz/drift-widened", "authz/policy-over-exposed"} <= rules
    assert sum(r["ruleId"] == "authz/drift-widened" for r in doc["runs"][0]["results"]) == 1


# ---------------------------------------------------------------- end to end
def _cfg(tmp_path, url):
    data = yaml.safe_load((EX / "notes-api.config.yaml").read_text())
    data["base_url"] = url
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump(data))
    return p


def test_baseline_catches_a_regression(tmp_path, vulnerable_url, hardened_url, monkeypatch):
    """Record the fixed app as the baseline, then scan a 'new release' that lost its checks."""
    req = str(EX / "notes-api.requests.yaml")
    base = tmp_path / "authz-map.yaml"
    assert main(["run", "--config", str(_cfg(tmp_path, hardened_url)), "--requests", req,
                 "--out", str(tmp_path / "h"), "--write-map", str(base)]) == 0
    assert main(["run", "--config", str(_cfg(tmp_path, hardened_url)), "--requests", req,
                 "--out", str(tmp_path / "h2"), "--baseline", str(base)]) == 0
    assert "No change" in (tmp_path / "h2" / "drift.md").read_text()

    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    code = main(["run", "--config", str(_cfg(tmp_path, vulnerable_url)), "--requests", req,
                 "--out", str(tmp_path / "v"), "--baseline", str(base), "--fail-on", "drift"])
    assert code == 2
    drift = (tmp_path / "v" / "drift.md").read_text()
    assert "| bob | deny | leak | high |" in drift
    assert "Access drift" in summary.read_text()
    assert main(["run", "--config", str(_cfg(tmp_path, vulnerable_url)), "--requests", req,
                 "--out", str(tmp_path / "v2"), "--baseline", str(base), "--fail-on", "never"]) == 0


def test_policy_run_agrees_with_canaries(tmp_path, vulnerable_url, hardened_url):
    req = str(EX / "notes-api.requests.yaml")
    assert main(["run", "--config", str(_cfg(tmp_path, hardened_url)), "--requests", req,
                 "--out", str(tmp_path / "h"), "--policy", str(POLICY), "--fail-on", "drift"]) == 0
    assert main(["run", "--config", str(_cfg(tmp_path, vulnerable_url)), "--requests", req,
                 "--out", str(tmp_path / "v"), "--policy", str(POLICY), "--fail-on", "drift"]) == 2
    results = json.loads((tmp_path / "v" / "results.json").read_text())
    leaks = {(r["request_id"], r["identity"]) for r in results if r["verdict"] in ("LEAK", "VULNERABLE_ACTION")}
    m = load_map(tmp_path / "v" / "authz-map.yaml")
    assert {(v.request_id, v.identity) for v in exposed(check_policy(m, load_policy(POLICY)))} == leaks


def test_diff_check_and_map_commands(tmp_path, capsys):
    old, new = tmp_path / "old.yaml", tmp_path / "new.yaml"
    old.write_text(dump_map(small_map()))
    new.write_text(dump_map(small_map(Verdict.LEAK)))
    assert main(["diff", str(old), str(old)]) == 0
    assert main(["diff", str(old), str(new), "--out", str(tmp_path / "d.md")]) == 2
    assert main(["diff", str(old), str(new), "--fail-on", "never"]) == 0
    assert "widened" in (tmp_path / "d.md").read_text()

    pol = tmp_path / "p.yaml"
    pol.write_text("authzhunt_policy: 1\nrules: []\n")
    assert main(["check", str(new), "--policy", str(pol)]) == 2
    assert main(["check", str(old), "--policy", str(pol)]) == 0
    assert main(["check", str(new), "--policy", str(pol), "--fail-on", "never"]) == 0

    res = tmp_path / "results.json"
    res.write_text(json.dumps([{**r.__dict__, "verdict": r.verdict.value}
                               for r in [R("read", "alice", Verdict.OWNER), R("read", "bob", Verdict.LEAK)]]))
    capsys.readouterr()
    assert main(["map", str(res), "--name", "app", "--suggest-policy", str(tmp_path / "draft.yaml")]) == 0
    assert "authzhunt_map: 1" in capsys.readouterr().out
    assert load_policy(tmp_path / "draft.yaml")
    assert main(["diff", str(old), str(tmp_path / "missing.yaml")]) == 1


def test_demo_drift_command(tmp_path, capsys):
    assert main(["demo", "--drift", "--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "widened since the hardened baseline" in out
    assert (tmp_path / "drift.md").exists() and (tmp_path / "authz-map.yaml").exists()
    assert "Changes since the baseline map" in (tmp_path / "report.html").read_text()
