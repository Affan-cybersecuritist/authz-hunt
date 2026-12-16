# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""OpenAPI import: schema samples, $refs, Swagger 2, and a full import-then-scan."""
import json
from pathlib import Path

import pytest
import yaml

from authzhunt.cli import main
from authzhunt.config import ConfigError, parse_config
from authzhunt.engine import Runner
from authzhunt.openapi import load_spec, openapi_to_requests, render, sample
from authzhunt.oracle import CANDIDATES
from authzhunt.requests_file import parse_requests
from authzhunt.testbed import create_app

EX = Path(__file__).resolve().parents[1] / "authzhunt" / "examples"

SPEC = {
    "openapi": "3.0.3",
    "servers": [{"url": "http://localhost:8000/api/{v}", "variables": {"v": {"default": "v1"}}}],
    "security": [{"bearer": []}],
    "components": {"schemas": {
        "Note": {"type": "object", "required": ["text", "tags"], "properties": {
            "id": {"type": "integer", "readOnly": True},
            "text": {"type": "string"},
            "tags": {"type": "array", "items": {"type": "string", "enum": ["work", "home"]}},
            "owner": {"$ref": "#/components/schemas/User"}}},
        "User": {"type": "object", "properties": {"email": {"type": "string", "format": "email"}}},
    }},
    "paths": {
        "/notes/{note-id}": {
            "parameters": [{"name": "note-id", "in": "path", "required": True, "schema": {"type": "integer"}}],
            "get": {"operationId": "getNote"},
            "put": {"operationId": "putNote", "requestBody": {"content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/Note"}}}}},
        },
        "/teams/{teamId}/members": {"get": {"operationId": "teamMembers",
                                            "parameters": [{"name": "teamId", "in": "path", "required": True},
                                                           {"name": "page", "in": "query", "required": True,
                                                            "schema": {"type": "integer", "default": 1}}]}},
        "/admin/stats": {"get": {"operationId": "stats", "deprecated": True}},
        "/health": {"get": {"operationId": "health", "security": []}},
    },
}


def test_sample_follows_refs_and_skips_read_only():
    body = sample(SPEC, {"$ref": "#/components/schemas/Note"})
    assert body == {"text": "string", "tags": ["work"]}
    assert sample(SPEC, {"anyOf": [{"type": "null"}, {"type": "integer"}]}) == 1
    assert sample(SPEC, {"allOf": [{"properties": {"a": {"type": "boolean"}}},
                                   {"properties": {"b": {"type": "string", "format": "uuid"}}}]}) == \
        {"a": False, "b": "00000000-0000-0000-0000-000000000000"}


def test_import_guesses_families_and_variables():
    data, variables = openapi_to_requests(SPEC, "alice")
    by_id = {r["id"]: r for r in data["requests"]}
    assert variables == ["note_id", "teamId"]
    assert by_id["getnote"]["path"] == "/api/v1/notes/{note_id}"
    assert by_id["getnote"]["family"] == "direct"
    assert by_id["putnote"]["family"] == "action"
    assert by_id["putnote"]["body"] == {"text": "string", "tags": ["work"]}
    assert by_id["teammembers"]["family"] == "tenant"
    assert by_id["teammembers"]["path"].endswith("?page=1")
    assert by_id["stats"]["family"] == "bfla" and "deprecated" in by_id["stats"]["note"]
    assert "no login" in by_id["health"]["note"]
    parse_requests(data, {"alice", "bob", "anonymous"})  # loads as a valid requests file


def test_import_skip_and_render():
    data, variables = openapi_to_requests(SPEC, "alice", skip="health|admin")
    assert {r["id"] for r in data["requests"]} == {"getnote", "putnote", "teammembers"}
    text = render(data, variables, "spec.json")
    assert text.startswith("# Draft requests generated from spec.json")
    assert "#   note_id: ..." in text
    assert yaml.safe_load(text)["requests"][0]["owner"] == "alice"


def test_swagger2_body_and_base_path():
    spec = {"swagger": "2.0", "basePath": "/v2/", "paths": {"/pets/{petId}": {"patch": {
        "parameters": [{"name": "petId", "in": "path"},
                       {"name": "body", "in": "body", "schema": {"properties": {"name": {"type": "string"}}}}]}}}}
    data, _ = openapi_to_requests(spec, "alice")
    (req,) = data["requests"]
    assert req["path"] == "/v2/pets/{petId}" and req["body"] == {"name": "string"}


def test_load_spec_rejects_other_files(tmp_path):
    p = tmp_path / "x.json"
    p.write_text(json.dumps({"hello": 1}))
    with pytest.raises(ConfigError):
        load_spec(p)
    with pytest.raises(ConfigError):
        openapi_to_requests({"openapi": "3.0.0", "paths": {}}, "alice")


def test_import_then_scan_the_demo_api(tmp_path, vulnerable_url):
    """The demo API's own FastAPI spec, imported as-is, finds the planted read bugs."""
    spec = tmp_path / "openapi.json"
    spec.write_text(json.dumps(create_app().openapi()))
    out = tmp_path / "draft.yaml"
    assert main(["import-openapi", str(spec), "--owner", "alice", "--skip", "_reset|login|graphql",
                 "--out", str(out)]) == 0
    draft = yaml.safe_load(out.read_text())
    # Keep reads only: state-changing requests need verify checks written by a person.
    draft["requests"] = [r for r in draft["requests"] if r["method"] == "GET"]
    cfg_data = yaml.safe_load((EX / "notes-api.config.yaml").read_text())
    cfg_data["base_url"] = vulnerable_url
    cfg_data["variables"].update({"note_id": "1", "org_id": "org1", "project_id": "2"})
    cfg = parse_config(cfg_data)
    results = Runner(cfg).run(parse_requests(draft, set(cfg.identities)))
    found = {(r.request_id, r.identity) for r in results if r.verdict in CANDIDATES}
    assert ("read-note-api-notes-note-id-get", "bob") in found
    assert ("admin-users-api-admin-users-get", "bob") in found
    assert ("project-api-projects-project-id-get", "carol") in found
    assert ("members-api-orgs-org-id-members-get", "carol") in found
