# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""Load the requests to replay, from a YAML file or a browser/Burp HAR export.

Each request is something one identity (its owner) legitimately did, such as
"Alice opens her note". The harness then replays it as everyone else.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from .config import ConfigError

# Families from the six-family BOLA taxonomy (APIsec Research Labs, arXiv
# 2605.25865) plus BFLA (OWASP API5). Used to build the coverage table.
FAMILIES = {
    "direct": "Direct object reference",
    "action": "Action-level object (modify/delete someone else's object)",
    "tenant": "Tenant isolation",
    "workflow": "Workflow-context (archived/removed/revoked state)",
    "chained": "Chained disclosure (ID harvested from another endpoint)",
    "rebinding": "Object rebinding (client-supplied owner field)",
    "bfla": "Function-level (OWASP API5)",
    "mass_assignment": "Mass assignment / object property level (OWASP API3)",
    "unlabelled": "Not labelled yet",
}

STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}

_VAR = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


@dataclass
class Check:
    """A follow-up request that confirms whether an attack changed state.

    Example: after Bob's DELETE of Alice's note, fetch it again as Alice and
    expect her canary to be gone.
    """
    method: str
    path: str
    as_identity: str
    expect_status: int | None = None
    expect_contains: list[str] = field(default_factory=list)
    expect_absent: list[str] = field(default_factory=list)
    expect_match: list[str] = field(default_factory=list)  # regular expressions
    body: str | None = None


@dataclass
class Harvest:
    """A request sent before the replay to pick up values (usually IDs) that
    the attacker should not know, e.g. from a list endpoint that leaks IDs.
    Saved values become variables for this request only."""
    method: str
    path: str
    as_identity: str
    save: dict[str, str] = field(default_factory=dict)


@dataclass
class ReplayRequest:
    id: str
    owner: str
    method: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    family: str = "unlabelled"
    note: str = ""
    # Identities expected to be allowed (besides the owner), e.g. an admin.
    allowed: set[str] = field(default_factory=set)
    # For state-changing requests: how to tell whether the attack took effect,
    # and how to put things back before the next identity tries.
    verify: Check | None = None
    reset: list[Check] = field(default_factory=list)
    # Only these identities attack (empty = everyone but the owner). May
    # include the owner, for attacks a user makes on their own account.
    only_as: set[str] = field(default_factory=set)
    harvest: list[Harvest] = field(default_factory=list)
    parent: str = ""  # set on generated variants: the request they came from
    # "query", "mutation" or "subscription" for GraphQL requests, else None.
    graphql_kind: str | None = None
    operation: str = ""  # GraphQL operation name, so results can tell operations apart

    @property
    def state_changing(self) -> bool:
        if self.graphql_kind is not None:
            return self.graphql_kind == "mutation"
        return self.method.upper() in STATE_CHANGING


_GQL_COMMENT = re.compile(r"#[^\n]*")


def graphql_kind(query: str) -> str:
    """The operation type of a GraphQL document: query, mutation or subscription."""
    text = _GQL_COMMENT.sub("", query).strip()
    for kind in ("mutation", "subscription", "query"):
        if re.match(kind + r"\b", text):
            return kind
    if text.startswith("{"):
        return "query"
    raise ConfigError("GraphQL document must start with query, mutation, subscription or {")


def graphql_name(query: str) -> str:
    """The name after `query`/`mutation`/`subscription`, or "" for an anonymous operation."""
    m = re.match(r"\s*(?:query|mutation|subscription)\s+([_A-Za-z][_0-9A-Za-z]*)", _GQL_COMMENT.sub("", query))
    return m.group(1) if m else ""


def graphql_body(query: str, variables: dict | None = None, operation_name: str | None = None) -> str:
    """JSON body for a GraphQL request.

    The query's braces are written as JSON escapes (\\u007b, \\u007d) so the
    {variable} substitution only touches the variables, never the query's own
    selection sets. The server decodes them back to plain braces.
    """
    q = json.dumps(query)[1:-1].replace("{", "\\u007b").replace("}", "\\u007d")
    body = '{"query": "' + q + '", "variables": ' + json.dumps(variables or {})
    if operation_name:
        body += ', "operationName": ' + json.dumps(operation_name)
    return body + "}"


def substitute(text: str, variables: dict[str, str]) -> str:
    def repl(m: re.Match) -> str:
        key = m.group(1)
        if key not in variables:
            raise ConfigError(f"unknown variable {{{key}}}; add it under variables in the config")
        return variables[key]

    return _VAR.sub(repl, text)


def _check(spec: dict, default_as: str) -> Check:
    body = spec.get("body")
    if body is not None and not isinstance(body, str):
        body = json.dumps(body)
    patterns = [str(x) for x in spec.get("expect_match") or []]
    for pat in patterns:
        try:
            re.compile(pat)
        except re.error as e:
            raise ConfigError(f"bad expect_match pattern {pat!r}: {e}") from e
    return Check(
        method=spec.get("method", "GET").upper(),
        path=spec["path"],
        as_identity=spec.get("as", default_as),
        expect_status=spec.get("expect_status"),
        expect_contains=list(spec.get("expect_contains") or []),
        expect_absent=list(spec.get("expect_absent") or []),
        expect_match=patterns,
        body=body,
    )


def load_requests(path: str | Path, identities: set[str]) -> list[ReplayRequest]:
    data = yaml.safe_load(Path(path).read_text()) or {}
    return parse_requests(data, identities)


def parse_requests(data: dict, identities: set[str]) -> list[ReplayRequest]:
    out: list[ReplayRequest] = []
    seen: set[str] = set()
    for i, item in enumerate(data.get("requests") or []):
        rid = item.get("id") or f"req-{i + 1}"
        if rid in seen:
            raise ConfigError(f"duplicate request id '{rid}'")
        seen.add(rid)
        owner = item.get("owner")
        if owner not in identities:
            raise ConfigError(f"request '{rid}': owner '{owner}' is not a defined identity")
        family = item.get("family", "unlabelled")
        if family not in FAMILIES:
            raise ConfigError(f"request '{rid}': unknown family '{family}' (use one of {sorted(FAMILIES)})")
        allowed = set(item.get("allowed") or [])
        if allowed - identities:
            raise ConfigError(f"request '{rid}': allowed names unknown identities {sorted(allowed - identities)}")
        body = item.get("body")
        if body is not None and not isinstance(body, str):
            body = json.dumps(body)
        method = item.get("method", "GET").upper()
        headers = {str(k): str(v) for k, v in (item.get("headers") or {}).items()}
        gql = item.get("graphql")
        kind = None
        operation = ""
        if gql is not None:
            if body is not None:
                raise ConfigError(f"request '{rid}': use either body or graphql, not both")
            if not isinstance(gql, dict) or not gql.get("query"):
                raise ConfigError(f"request '{rid}': graphql needs a query")
            kind = graphql_kind(gql["query"])
            operation = str(gql.get("operation_name") or graphql_name(gql["query"]))
            body = graphql_body(gql["query"], gql.get("variables"), gql.get("operation_name"))
            method = "POST"
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/json"
        only_as = set(item.get("only_as") or [])
        if only_as - identities:
            raise ConfigError(f"request '{rid}': only_as names unknown identities {sorted(only_as - identities)}")
        harvest = []
        for h in item.get("harvest") or []:
            who = h.get("as", owner)
            if who not in identities:
                raise ConfigError(f"request '{rid}': harvest 'as' names unknown identity '{who}'")
            if not h.get("save"):
                raise ConfigError(f"request '{rid}': a harvest step needs save: {{variable: json.path}}")
            harvest.append(Harvest(h.get("method", "GET").upper(), h["path"], who,
                                   {str(k): str(v) for k, v in h["save"].items()}))
        req = (
            ReplayRequest(
                id=rid,
                owner=owner,
                method=method,
                path=item["path"],
                headers=headers,
                body=body,
                family=family,
                note=item.get("note", ""),
                allowed=allowed,
                verify=_check(item["verify"], owner) if item.get("verify") else None,
                reset=[_check(r, owner) for r in item.get("reset") or []],
                only_as=only_as,
                harvest=harvest,
                graphql_kind=kind,
                operation=operation,
            )
        )
        specs = item.get("mutations") or []
        if item.get("mutations_only") and not specs:
            raise ConfigError(f"request '{rid}': mutations_only needs at least one mutation")
        if not item.get("mutations_only"):
            out.append(req)
        if specs:
            from .mutate import variants  # local import: mutate builds on this module
            for v in variants(req, specs, identities):
                if v.id in seen:
                    raise ConfigError(f"duplicate request id '{v.id}'")
                seen.add(v.id)
                out.append(v)
    return out


# ---------------------------------------------------------------- HAR import

_STATIC = re.compile(r"\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|webp)(\?|$)", re.I)


def har_to_requests(har_path: str | Path, owner: str, host: str, auth_headers: set[str]) -> dict:
    """Turn a HAR export (Burp or browser dev tools) into a requests YAML dict.

    Keeps only calls to `host`, drops static files and identity headers, and
    labels every request 'unlabelled' so you decide each family yourself.
    """
    har = json.loads(Path(har_path).read_text())
    reqs = []
    for n, entry in enumerate(har.get("log", {}).get("entries", []), start=1):
        r = entry.get("request", {})
        url = r.get("url", "")
        parts = urlsplit(url)
        if parts.netloc != host or _STATIC.search(parts.path):
            continue
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        headers = {
            h["name"]: h["value"]
            for h in r.get("headers", [])
            if h["name"].lower() not in auth_headers
            and not h["name"].startswith(":")
            and h["name"].lower() not in {"host", "content-length", "connection", "accept-encoding"}
        }
        item = {"id": f"{owner}-{n}", "owner": owner, "method": r.get("method", "GET"), "path": path,
                "family": "unlabelled"}
        if headers:
            item["headers"] = headers
        text = (r.get("postData") or {}).get("text")
        gql = _har_graphql(text)
        if gql:
            item.pop("method")
            item["graphql"] = gql
            if gql.get("operation_name"):
                item["id"] = f"{owner}-{n}-{gql['operation_name']}"
        elif text:
            item["body"] = text
        reqs.append(item)
    return {"requests": reqs}


def _har_graphql(text: str | None) -> dict | None:
    """If a recorded body is a single GraphQL operation, return it as a graphql: field."""
    if not text:
        return None
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("query"), str):
        return None
    try:
        graphql_kind(data["query"])
    except ConfigError:
        return None
    out = {"query": data["query"]}
    if data.get("variables"):
        out["variables"] = data["variables"]
    if data.get("operationName"):
        out["operation_name"] = data["operationName"]
    return out
