# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""End-to-end: run the harness against the demo API, whose bugs are all known.

Vulnerable mode must flag exactly the planted bugs. Hardened mode must flag
nothing. These two tests are the harness's ground truth.
"""
from pathlib import Path

import yaml

from authzhunt.cli import main
from authzhunt.config import parse_config
from authzhunt.engine import Runner
from authzhunt.oracle import CANDIDATES, Verdict
from authzhunt.requests_file import load_requests

EX = Path(__file__).resolve().parents[1] / "authzhunt" / "examples"

EXPECTED_VULNERABLE = {
    ("read-note", "bob"): Verdict.LEAK,
    ("read-note", "carol"): Verdict.LEAK,
    ("edit-note", "bob"): Verdict.VULNERABLE_ACTION,
    ("edit-note", "carol"): Verdict.VULNERABLE_ACTION,
    ("delete-note", "bob"): Verdict.VULNERABLE_ACTION,
    ("delete-note", "carol"): Verdict.VULNERABLE_ACTION,
    ("org-members", "carol"): Verdict.LEAK,
    ("archived-project", "bob"): Verdict.LEAK,
    ("archived-project", "carol"): Verdict.LEAK,
    ("archived-project", "dave"): Verdict.LEAK,
    ("admin-user-list", "alice"): Verdict.LEAK,
    ("admin-user-list", "bob"): Verdict.LEAK,
    ("admin-user-list", "carol"): Verdict.LEAK,
}


def _run(url):
    data = yaml.safe_load((EX / "notes-api.config.yaml").read_text())
    data["base_url"] = url
    cfg = parse_config(data)
    reqs = load_requests(EX / "notes-api.requests.yaml", set(cfg.identities))
    return Runner(cfg).run(reqs)


def _cells(results):
    return {(r.request_id, r.identity): r for r in results}


def test_vulnerable_mode_finds_exactly_the_planted_bugs(vulnerable_url):
    results = _run(vulnerable_url)
    found = {(r.request_id, r.identity): r.verdict for r in results if r.verdict in CANDIDATES}
    assert found == EXPECTED_VULNERABLE


def test_vulnerable_mode_controls_and_anonymous(vulnerable_url):
    cells = _cells(_run(vulnerable_url))
    # anonymous never gets in: auth is required everywhere
    for (rid, ident), r in cells.items():
        if ident == "anonymous":
            assert r.verdict is Verdict.DENIED, rid
    # negative controls
    assert cells[("list-my-notes", "bob")].verdict is Verdict.ALLOWED_NO_LEAK
    assert cells[("active-project", "carol")].verdict is Verdict.DENIED
    # allowed identities are skipped, not reported
    assert cells[("read-note", "dave")].verdict is Verdict.EXPECTED_ALLOWED


def test_state_is_reset_after_each_attack(vulnerable_url):
    import httpx
    _run(vulnerable_url)
    r = httpx.get(vulnerable_url + "/api/notes/1", headers={"Authorization": "Bearer tok-alice"})
    assert r.status_code == 200 and "CANARY-alice-note-a1f3" in r.text


def test_hardened_mode_has_no_findings(hardened_url):
    results = _run(hardened_url)
    assert [r for r in results if r.verdict in CANDIDATES] == []
    assert not [r for r in results if r.verdict in (Verdict.ERROR, Verdict.BASELINE_FAILED, Verdict.VERIFY_INVALID)]


def test_baseline_failure_is_reported(vulnerable_url):
    data = yaml.safe_load((EX / "notes-api.config.yaml").read_text())
    data["base_url"] = vulnerable_url
    data["identities"]["alice"]["headers"]["Authorization"] = "Bearer expired"
    cfg = parse_config(data)
    reqs = load_requests(EX / "notes-api.requests.yaml", set(cfg.identities))
    r = Runner(cfg).run_request(reqs[1])
    assert len(r) == 1 and r[0].verdict is Verdict.BASELINE_FAILED


def test_cli_writes_reports_and_exit_code(vulnerable_url, tmp_path):
    data = yaml.safe_load((EX / "notes-api.config.yaml").read_text())
    data["base_url"] = vulnerable_url
    cfg_path = tmp_path / "c.yaml"
    cfg_path.write_text(yaml.safe_dump(data))
    code = main(["run", "--config", str(cfg_path), "--requests", str(EX / "notes-api.requests.yaml"),
                 "--out", str(tmp_path / "out")])
    assert code == 2  # candidates found
    md = (tmp_path / "out" / "report.md").read_text()
    assert "## Candidate findings" in md and "read-note as bob: LEAK" in md
    # tokens never appear in the report
    assert "tok-alice" not in md and "tok-bob" not in md
