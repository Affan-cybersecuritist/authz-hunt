# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""Coverage table builder."""
import csv
from pathlib import Path

import httpx
import pytest
import yaml

from authzhunt.cli import main
from authzhunt.config import ConfigError, parse_config
from authzhunt.coverage import (
    align,
    from_autorize,
    from_manual,
    from_tool_csv,
    load_table,
    merge,
    normalise_endpoint,
    summary,
)
from authzhunt.engine import Runner
from authzhunt.report import write_reports
from authzhunt.requests_file import load_requests

EX = Path(__file__).resolve().parents[1] / "authzhunt" / "examples"

AUTORIZE_CSV = """ID,Method,URL,Original Length,Unauth Length,Unauth Status,bob Length,"bob Status"
1,GET,"http://localhost:8765/api/notes/1",120,40,"Enforced!",120,"Bypassed!"
2,GET,"http://localhost:8765/api/orgs/org1/members",300,40,"Enforced!",40,"Enforced!"
3,GET,"http://localhost:8765/api/admin/users",500,40,"Enforced!",500,"Is enforced??? (please configure enforcement detector)"
4,GET,"http://localhost:8765/api/notes",80,40,"Enforced!",0,"N/A"
"""

MANUAL_CSV = """method,endpoint,family,result,notes
GET,/api/notes/1,direct,vulnerable,Bob read Alice's note
PATCH,/api/notes/{id},action,vulnerable,
GET,/api/orgs/org1/members,tenant,vulnerable,Carol lists org1 members
GET,/api/admin/users,bfla,vulnerable,
GET,/api/notes,,not vulnerable,
"""


@pytest.mark.parametrize("raw,want", [
    ("/api/notes/{alice_note}", "/api/notes/{id}"),
    ("http://localhost:8765/api/notes/7?x=1", "/api/notes/{id}"),
    ("/api/files/550e8400-e29b-41d4-a716-446655440000/", "/api/files/{id}"),
    ("/api/t/ab12cd34ef56gh78ij90kl", "/api/t/{id}"),
    ("/api/authorizationsettingsxx", "/api/authorizationsettingsxx"),
    ("/api/orgs/org1/members", "/api/orgs/org1/members"),
    ("/", "/"),
])
def test_normalise_endpoint(raw, want):
    assert normalise_endpoint(raw) == want


def test_graphql_operations_stay_apart():
    assert normalise_endpoint("/graphql", "Note") == "/graphql#Note"


def test_align_uses_templates_from_other_sources():
    a = {("GET", "/api/orgs/{id}/members"): {"family": "tenant", "cell": "flagged"}}
    b = {("GET", "/api/orgs/org1/members"): {"family": "unlabelled", "cell": "clean"}}
    _, b2 = align([a, b], set())
    assert ("GET", "/api/orgs/{id}/members") in b2


def test_bad_inputs_are_explained(tmp_path):
    bad = tmp_path / "m.csv"
    bad.write_text("method,endpoint,result\nGET,/x,maybe\n")
    with pytest.raises(ConfigError, match="line 2"):
        from_manual(bad)
    bad.write_text("foo,bar\n1,2\n")
    with pytest.raises(ConfigError, match="Autorize"):
        from_autorize(bad)
    bad.write_text("method,endpoint,result\nGET,/x,found\n")
    with pytest.raises(ConfigError, match="flagged, check or clean"):
        from_tool_csv(bad)
    with pytest.raises(ConfigError, match="unknown tool"):
        merge([], "a", "1", tools={"burp": {}})


def _hunt(url, tmp_path):
    data = yaml.safe_load((EX / "notes-api.config.yaml").read_text())
    data["base_url"] = url
    cfg = parse_config(data)
    try:
        results = Runner(cfg).run(load_requests(EX / "notes-api.requests.yaml", set(cfg.identities)))
    finally:
        httpx.post(url + "/api/_reset")
    j, _ = write_reports(results, cfg.name, tmp_path / "run")
    return j


def test_end_to_end_with_demo(vulnerable_url, tmp_path):
    j = _hunt(vulnerable_url, tmp_path)
    (tmp_path / "autorize.csv").write_text(AUTORIZE_CSV)
    (tmp_path / "manual.csv").write_text(MANUAL_CSV)
    out = tmp_path / "results"
    # sources can come in separate runs; the table keeps what earlier runs added
    assert main(["coverage", "--app", "notes-demo", "--version", "1", "--authzhunt", str(j), "--out", str(out)]) == 0
    assert main(["coverage", "--app", "notes-demo", "--version", "1", "--autorize", str(tmp_path / "autorize.csv"),
                 "--manual", str(tmp_path / "manual.csv"), "--out", str(out)]) == 0
    rows = {(r["method"], r["endpoint"]): r for r in load_table(out / "coverage.csv")}

    note = rows[("GET", "/api/notes/{id}")]
    assert (note["authzhunt"], note["autorize"], note["result"]) == ("flagged", "flagged", "confirmed bug")
    assert note["family"] == "direct" and note["notes"] == "Bob read Alice's note"
    members = rows[("GET", "/api/orgs/org1/members")]
    assert (members["authzhunt"], members["autorize"], members["result"]) == ("flagged", "clean", "confirmed bug")
    admin = rows[("GET", "/api/admin/users")]
    assert (admin["authzhunt"], admin["autorize"]) == ("flagged", "check")
    listing = rows[("GET", "/api/notes")]
    assert listing["result"] == "no bug" and listing["autorize"] == "clean" and listing["authzhunt"] == "check"
    assert rows[("DELETE", "/api/notes/{id}")]["result"] == "unconfirmed lead"
    assert rows[("PATCH", "/api/notes/{id}")]["autorize"] == ""  # Autorize never tried it

    md = (out / "coverage.md").read_text()
    assert "## notes-demo 1" in md
    assert "| **all** | 7 | 5 | 4 | 4 of 4 | 1 of 4 (1 not tried) |" in md
    assert "Leads still to check by hand: 2." in md


def test_rerun_updates_rows_without_duplicates(tmp_path):
    (tmp_path / "manual.csv").write_text(MANUAL_CSV)
    for _ in range(2):
        main(["coverage", "--app", "a", "--version", "1", "--manual", str(tmp_path / "manual.csv"),
              "--out", str(tmp_path)])
    with open(tmp_path / "coverage.csv") as f:
        assert len(list(csv.DictReader(f))) == 5
    md = summary(load_table(tmp_path / "coverage.csv"))
    assert "Found only by hand" in md


def test_tool_option_and_no_sources(tmp_path, capsys):
    (tmp_path / "h.csv").write_text("method,endpoint,result,family\nGET,/api/notes/3,flagged,direct\n")
    assert main(["coverage", "--app", "a", "--tool", "hadrian=" + str(tmp_path / "h.csv"),
                 "--out", str(tmp_path)]) == 0
    assert load_table(tmp_path / "coverage.csv")[0]["hadrian"] == "flagged"
    assert main(["coverage", "--app", "a", "--out", str(tmp_path)]) == 1
    assert main(["coverage", "--app", "a", "--tool", "hadrian", "--out", str(tmp_path)]) == 1
