# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""GraphQL requests (queries are reads, mutations are actions, 200+errors is a refusal)."""
import json
from pathlib import Path

import httpx
import pytest
import yaml

from authzhunt.config import ConfigError, parse_config
from authzhunt.engine import Runner, graphql_denied
from authzhunt.oracle import CANDIDATES, Verdict
from authzhunt.requests_file import (
    graphql_body,
    graphql_kind,
    har_to_requests,
    load_requests,
    parse_requests,
    substitute,
)

EX = Path(__file__).resolve().parents[1] / "authzhunt" / "examples"
IDS = {"anonymous", "alice", "bob", "dave", "carol"}

EXPECTED_VULNERABLE = {
    ("gql-note", "bob"): Verdict.LEAK,
    ("gql-note", "carol"): Verdict.LEAK,
    ("gql-delete-note", "bob"): Verdict.VULNERABLE_ACTION,
    ("gql-delete-note", "carol"): Verdict.VULNERABLE_ACTION,
}


def _run(url):
    data = yaml.safe_load((EX / "notes-api.config.yaml").read_text())
    data["base_url"] = url
    cfg = parse_config(data)
    try:
        return Runner(cfg).run(load_requests(EX / "notes-api.graphql.yaml", set(cfg.identities)))
    finally:
        httpx.post(url + "/api/_reset")


@pytest.mark.parametrize("query,kind", [
    ("{ me { id } }", "query"),
    ("query Q { me { id } }", "query"),
    ("# a comment\n  mutation M { x }", "mutation"),
    ("subscription S { x }", "subscription"),
])
def test_graphql_kind(query, kind):
    assert graphql_kind(query) == kind


def test_graphql_kind_rejects_non_graphql():
    with pytest.raises(ConfigError):
        graphql_kind("hello there")


def test_graphql_body_only_substitutes_variables():
    body = graphql_body("query Note($id: ID!) { note(id: $id) { id } }", {"id": "{alice_note}"}, "Note")
    out = json.loads(substitute(body, {"alice_note": "1"}))
    assert out == {"query": "query Note($id: ID!) { note(id: $id) { id } }",
                   "variables": {"id": "1"}, "operationName": "Note"}


def test_parsed_graphql_request():
    by_id = {r.id: r for r in load_requests(EX / "notes-api.graphql.yaml", IDS)}
    note, delete = by_id["gql-note"], by_id["gql-delete-note"]
    assert note.method == "POST" and note.graphql_kind == "query" and not note.state_changing
    assert delete.graphql_kind == "mutation" and delete.state_changing
    assert any(k.lower() == "content-type" for k in note.headers)


def test_graphql_and_body_together_is_refused():
    with pytest.raises(ConfigError):
        parse_requests({"requests": [{"id": "x", "owner": "alice", "path": "/graphql", "body": "{}",
                                      "graphql": {"query": "{ me { id } }"}}]}, IDS)


def test_mutation_generators_refuse_graphql():
    with pytest.raises(ConfigError, match="GraphQL"):
        parse_requests({"requests": [{
            "id": "x", "owner": "alice", "path": "/graphql",
            "graphql": {"query": "mutation M { x }", "variables": {"text": "a"}},
            "verify": {"method": "GET", "path": "/api/notes"},
            "mutations": [{"mass_assign": {"fields": {"role": "admin"},
                                           "verify": {"method": "GET", "path": "/api/me"}}}],
        }]}, IDS)


@pytest.mark.parametrize("text,denied", [
    ('{"data":{"note":null},"errors":[{"message":"not found"}]}', True),
    ('{"data":null,"errors":[{"message":"login required"}]}', True),
    ('{"errors":[{"message":"x"}]}', True),
    ('{"data":{"note":{"id":1}}}', False),
    ('{"data":{"note":{"id":1}},"errors":[{"message":"partial"}]}', False),
    ("not json", False),
])
def test_graphql_denied(text, denied):
    assert graphql_denied(text) is denied


def test_har_import_detects_graphql(tmp_path):
    har = {"log": {"entries": [{"request": {
        "method": "POST", "url": "http://localhost:8765/graphql",
        "headers": [{"name": "Authorization", "value": "Bearer secret"},
                    {"name": "Content-Type", "value": "application/json"}],
        "postData": {"text": json.dumps({"query": "query Note($id: ID!) { note(id: $id) { id } }",
                                         "variables": {"id": "1"}, "operationName": "Note"})},
    }}]}}
    p = tmp_path / "x.har"
    p.write_text(json.dumps(har))
    out = har_to_requests(p, "alice", "localhost:8765", {"authorization"})
    item = out["requests"][0]
    assert item["id"] == "alice-1-Note" and "method" not in item and "body" not in item
    assert item["graphql"]["variables"] == {"id": "1"}
    assert "secret" not in json.dumps(out)
    parse_requests(out, IDS)  # imported file loads as-is


def test_vulnerable_demo_flags_exactly_the_planted_bugs(vulnerable_url):
    got = {(r.request_id, r.identity): r.verdict for r in _run(vulnerable_url) if r.verdict in CANDIDATES}
    assert got == EXPECTED_VULNERABLE


def test_hardened_demo_counts_200_errors_as_denied(hardened_url):
    results = _run(hardened_url)
    assert not [r for r in results if r.verdict in CANDIDATES]
    by = {(r.request_id, r.identity): r for r in results}
    for rid in ("gql-note", "gql-delete-note"):
        for who in ("bob", "carol", "anonymous"):
            assert by[(rid, who)].verdict is Verdict.DENIED, (rid, who)
            assert by[(rid, who)].status == 200
    assert by[("gql-note", "alice")].verdict is Verdict.OWNER


def test_id_swap_works_on_graphql_variables():
    reqs = parse_requests({"requests": [{
        "id": "q", "owner": "alice", "path": "/graphql", "mutations_only": True,
        "graphql": {"operation_name": "Note", "query": "query Note($id: ID!) { note(id: $id) { id } }",
                    "variables": {"id": "{alice_note}"}},
        "mutations": [{"id_swap": {"from": "alice_note", "to": "carol_note", "owner": "carol"}}],
    }]}, IDS)
    (v,) = reqs
    assert v.owner == "carol" and v.operation == "Note" and v.graphql_kind == "query"
    assert '"id": "{carol_note}"' in v.body and "alice_note" not in v.body
