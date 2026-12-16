# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""Turn an OpenAPI 3 (or Swagger 2) spec into a starting requests file.

Most APIs publish a spec (FastAPI at /openapi.json, Django REST Framework with
drf-spectacular at /api/schema/, Spring at /v3/api-docs). Writing a requests
file by hand for 80 endpoints is the slowest part of a test; this gives a
first draft. It is a draft: the importer guesses each request's family from
its shape, and you still label, prune and add verify checks by hand.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from .config import DEFAULT_AUTH_HEADERS, ConfigError

METHODS = ("get", "post", "put", "patch", "delete")
TENANT_WORDS = re.compile(r"(org|organi[sz]ation|tenant|team|workspace|account|company)", re.I)
ADMIN_WORDS = re.compile(r"(^|/)(admin|internal|manage|staff|superuser)(/|$)", re.I)
_SAFE = re.compile(r"[^A-Za-z0-9_]")


def load_spec(path: str | Path) -> dict:
    text = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(text)
    except ValueError:
        data = yaml.safe_load(text)
    if not isinstance(data, dict) or not ("openapi" in data or "swagger" in data):
        raise ConfigError(f"{path} doesn't look like an OpenAPI or Swagger document")
    if "paths" not in data:
        raise ConfigError(f"{path} has no paths")
    return data


def _resolve(spec: dict, node, depth: int = 0):
    """Follow local $ref pointers like #/components/schemas/Note."""
    while isinstance(node, dict) and "$ref" in node and depth < 20:
        ref = node["$ref"]
        if not ref.startswith("#/"):
            return {}
        target = spec
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            target = target.get(part, {}) if isinstance(target, dict) else {}
        node, depth = target, depth + 1
    return node


def sample(spec: dict, schema, depth: int = 0):
    """A small example value that fits the schema."""
    schema = _resolve(spec, schema or {})
    if not isinstance(schema, dict) or depth > 4:
        return None
    for key in ("example", "default"):
        if key in schema:
            return schema[key]
    if schema.get("enum"):
        return schema["enum"][0]
    for key in ("oneOf", "anyOf"):
        options = [o for o in schema.get(key, []) if _resolve(spec, o).get("type") != "null"]
        if options:
            return sample(spec, options[0], depth + 1)
    if schema.get("allOf"):
        merged: dict = {}
        for part in schema["allOf"]:
            v = sample(spec, part, depth + 1)
            if isinstance(v, dict):
                merged.update(v)
        return merged
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((k for k in kind if k != "null"), None)
    if kind == "object" or "properties" in schema:
        props = schema.get("properties") or {}
        wanted = [p for p in (schema.get("required") or []) if p in props] or list(props)[:10]
        return {
            name: sample(spec, props[name], depth + 1)
            for name in wanted
            if not _resolve(spec, props[name]).get("readOnly")
        }
    if kind == "array":
        item = sample(spec, schema.get("items"), depth + 1)
        return [] if item is None else [item]
    if kind == "integer":
        return 1
    if kind == "number":
        return 1.0
    if kind == "boolean":
        return False
    if kind == "string":
        return {"uuid": "00000000-0000-0000-0000-000000000000", "email": "test@example.com",
                "date": "2027-01-01", "date-time": "2027-01-01T00:00:00Z", "uri": "https://example.com"}.get(
            schema.get("format", ""), "string")
    return None


def _body(spec: dict, op: dict, params: list[dict]):
    """(content type, example body) for the operation, or (None, None)."""
    rb = _resolve(spec, op.get("requestBody"))
    if isinstance(rb, dict) and rb.get("content"):
        content = rb["content"]
        ctype = next((c for c in content if "json" in c), next(iter(content)))
        media = content[ctype] or {}
        if "example" in media:
            return ctype, media["example"]
        if media.get("examples"):
            first = _resolve(spec, next(iter(media["examples"].values())))
            if isinstance(first, dict) and "value" in first:
                return ctype, first["value"]
        return ctype, sample(spec, media.get("schema"))
    for p in params:  # Swagger 2
        if p.get("in") == "body":
            return "application/json", sample(spec, p.get("schema"))
    return None, None


def _prefix(spec: dict) -> str:
    if spec.get("swagger"):
        return (spec.get("basePath") or "").rstrip("/")
    servers = spec.get("servers") or []
    if not servers:
        return ""
    url = servers[0].get("url", "")
    for name, var in (servers[0].get("variables") or {}).items():
        url = url.replace("{" + name + "}", str(var.get("default", "")))
    return urlsplit(url).path.rstrip("/")


def _guess_family(method: str, path: str, path_params: list[str], tags: list[str]) -> tuple[str, str]:
    """Return (family, note). A guess from the request's shape only."""
    if ADMIN_WORDS.search(path) or any("admin" in t.lower() for t in tags):
        return "bfla", "looks admin-only: replay as normal users"
    if any(TENANT_WORDS.search(p) for p in path_params):
        return "tenant", "takes an org/tenant ID in the path: replay as a user of another org"
    if path_params and method == "GET":
        return "direct", "reads one object by ID"
    if path_params and method in {"PUT", "PATCH", "DELETE"}:
        return "action", "changes one object by ID: add verify and reset checks so the result is confirmed"
    if method == "POST":
        return "unlabelled", "creates something: consider a rebind mutation (client-sent owner field)"
    return "unlabelled", ""


def openapi_to_requests(spec: dict, owner: str, skip: str | None = None) -> tuple[dict, list[str]]:
    """Build a requests file from the spec. Returns (data, variables to define)."""
    skip_re = re.compile(skip) if skip else None
    prefix = _prefix(spec)
    global_security = spec.get("security")
    auth_headers = set(DEFAULT_AUTH_HEADERS)
    requests: list[dict] = []
    variables: dict[str, None] = {}
    used_ids: set[str] = set()

    for raw_path, item in (spec.get("paths") or {}).items():
        item = _resolve(spec, item)
        shared = item.get("parameters") or []
        for method in METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            full = prefix + raw_path
            if skip_re and skip_re.search(full):
                continue
            params = [_resolve(spec, p) for p in shared + (op.get("parameters") or [])]
            path = full
            path_vars = []
            for p in params:
                if p.get("in") != "path":
                    continue
                safe = _SAFE.sub("_", p["name"])
                if safe[:1].isdigit():
                    safe = "_" + safe
                path = path.replace("{" + p["name"] + "}", "{" + safe + "}")
                path_vars.append(safe)
                variables[safe] = None
            query = []
            for p in params:
                if p.get("in") == "query" and p.get("required"):
                    value = sample(spec, p.get("schema") or p)
                    query.append(f"{p['name']}={value if value is not None else ''}")
            if query:
                path += "?" + "&".join(query)

            headers: dict[str, str] = {}
            for p in params:
                if p.get("in") == "header" and p.get("required") and p["name"].lower() not in auth_headers:
                    headers[p["name"]] = str(sample(spec, p.get("schema") or p) or "")
            ctype, body = _body(spec, op, params)

            family, note = _guess_family(method.upper(), full, path_vars, op.get("tags") or [])
            notes = [note] if note else []
            if op.get("security", global_security) == []:
                notes.append("the spec marks this as needing no login: check whether it is public on purpose")
            if op.get("deprecated"):
                notes.append("deprecated in the spec (old endpoints are often less protected)")

            name = op.get("operationId") or f"{method}-{raw_path.strip('/')}"
            rid = re.sub(r"[^A-Za-z0-9]", "-", name).strip("-").lower()
            rid = re.sub("-+", "-", rid) or method
            base, n = rid, 2
            while rid in used_ids:
                rid, n = f"{base}-{n}", n + 1
            used_ids.add(rid)

            req: dict = {"id": rid, "owner": owner, "method": method.upper(), "path": path}
            if ctype and body is not None:
                headers.setdefault("Content-Type", ctype)
                req["body"] = body
            if headers:
                req["headers"] = headers
            req["family"] = family
            if notes:
                req["note"] = "; ".join(notes)
            requests.append(req)

    if not requests:
        raise ConfigError("the spec has no operations to import (or --skip removed them all)")
    return {"requests": requests}, list(variables)


def render(data: dict, variables: list[str], source: str) -> str:
    head = [
        f"# Draft requests generated from {source} by `authzhunt import-openapi`.",
        "# Families are guesses from each endpoint's shape. Before you run it:",
        "#   1. delete endpoints that don't matter (login, health checks, static files);",
        "#   2. check each family and add verify/reset checks to state-changing requests;",
        "#   3. mark identities that may legitimately do a request under allowed: [...].",
    ]
    if variables:
        head.append("# Add these under variables: in your config, using IDs of the owner's objects:")
        head += [f"#   {v}: ..." for v in variables]
    return "\n".join(head) + "\n" + yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=110)
