# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""Generated attacks (id_swap, rebind, mass_assign) and harvested chains."""
from pathlib import Path

import httpx
import pytest
import yaml

from authzhunt.config import ConfigError, parse_config
from authzhunt.engine import Runner
from authzhunt.oracle import CANDIDATES, Verdict
from authzhunt.report import write_reports
from authzhunt.requests_file import load_requests, parse_requests

EX = Path(__file__).resolve().parents[1] / "authzhunt" / "examples"
IDS = {"anonymous", "alice", "bob", "dave", "carol"}

EXPECTED_VULNERABLE = {
    ("read-note~swap-carol_note", "alice"): Verdict.LEAK,
    ("read-note~swap-carol_note", "bob"): Verdict.LEAK,
    ("read-note~swap-carol_note", "dave"): Verdict.LEAK,
    ("create-note~rebind-owner", "alice"): Verdict.VULNERABLE_ACTION,
    ("update-profile~mass-role", "alice"): Verdict.VULNERABLE_ACTION,
    ("chained-read-note", "bob"): Verdict.LEAK,
    ("chained-read-note", "carol"): Verdict.LEAK,
}


def _run(url):
    data = yaml.safe_load((EX / "notes-api.config.yaml").read_text())
    data["base_url"] = url
    cfg = parse_config(data)
    reqs = load_requests(EX / "notes-api.mutations.yaml", set(cfg.identities))
    try:
        return Runner(cfg).run(reqs)
    finally:
        httpx.post(url + "/api/_reset")


def _req(**kw):
    base = {"id": "r", "owner": "alice", "method": "POST", "path": "/api/notes",
            "body": {"text": "x"}}
    base.update(kw)
    return {"requests": [base]}


# ------------------------------------------------------------------ parsing

def test_variants_are_generated():
    reqs = load_requests(EX / "notes-api.mutations.yaml", IDS)
    by_id = {r.id: r for r in reqs}
    swap = by_id["read-note~swap-carol_note"]
    assert swap.owner == "carol" and swap.path == "/api/notes/{carol_note}" and swap.parent == "read-note"
    rebind = by_id["create-note~rebind-owner"]
    assert rebind.owner == "carol" and rebind.only_as == {"alice"} and '"owner": "carol"' in rebind.body
    assert rebind.family == "rebinding"
    mass = by_id["update-profile~mass-role"]
    assert mass.owner == "alice" and mass.only_as == {"alice"} and mass.family == "mass_assignment"
    assert "read-note" not in by_id  # mutations_only drops the recorded request itself


@pytest.mark.parametrize("mutation, message", [
    ({"id_swap": {"from": "x", "to": "y"}}, "needs from, to and owner"),
    ({"id_swap": {"from": "nope", "to": "y", "owner": "carol"}}, "isn't in its path"),
    ({"rebind": {"fields": {"owner": "carol"}, "victim": "carol"}}, "needs a verify"),
    ({"rebind": {"fields": {"owner": "x"}, "victim": "alice", "verify": {"path": "/"}}}, "another defined identity"),
    ({"mass_assign": {"verify": {"path": "/"}}}, "needs fields"),
    ({"rebind": {}, "mass_assign": {}}, "exactly one of"),
])
def test_bad_mutations_are_explained(mutation, message):
    with pytest.raises(ConfigError, match=message):
        parse_requests(_req(mutations=[mutation]), IDS)


def test_rebind_needs_state_change_and_json_body():
    with pytest.raises(ConfigError, match="only makes sense"):
        parse_requests(_req(method="GET", mutations=[
            {"mass_assign": {"fields": {"role": "admin"}, "verify": {"path": "/"}}}]), IDS)
    with pytest.raises(ConfigError, match="JSON object body"):
        parse_requests(_req(body="plain text", mutations=[
            {"mass_assign": {"fields": {"role": "admin"}, "verify": {"path": "/"}}}]), IDS)


def test_harvest_needs_save():
    with pytest.raises(ConfigError, match="needs save"):
        parse_requests(_req(method="GET", harvest=[{"path": "/x"}]), IDS)


# ------------------------------------------------------------------ end to end

def test_vulnerable_demo_flags_exactly_the_planted_bugs(vulnerable_url):
    got = {(r.request_id, r.identity): r.verdict for r in _run(vulnerable_url) if r.verdict in CANDIDATES}
    assert got == EXPECTED_VULNERABLE


def test_hardened_demo_flags_nothing_and_reports_closed_chain(hardened_url):
    results = _run(hardened_url)
    assert not [r for r in results if r.verdict in CANDIDATES]
    chain = [r for r in results if r.request_id == "chained-read-note"]
    assert len(chain) == 1 and chain[0].verdict is Verdict.ERROR and "chain is closed" in chain[0].detail
    effects = {r.request_id: r.verdict for r in results if r.identity == "alice" and r.verdict is not Verdict.OWNER}
    assert effects["create-note~rebind-owner"] is Verdict.ACCEPTED_NO_EFFECT
    assert effects["update-profile~mass-role"] is Verdict.ACCEPTED_NO_EFFECT


def test_role_change_does_not_outlive_reset(vulnerable_url):
    _run(vulnerable_url)
    me = httpx.get(vulnerable_url + "/api/me", headers={"Authorization": "Bearer tok-alice"}).json()
    assert me["role"] == "user"


def test_report_renders_variants(vulnerable_url, tmp_path):
    _, md = write_reports(_run(vulnerable_url), "mutations", tmp_path)
    text = Path(md).read_text()
    assert "create-note~rebind-owner" in text and "update-profile~mass-role" in text
    assert "tok-" not in text
