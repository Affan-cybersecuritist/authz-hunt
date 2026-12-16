# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""Seed test data through the app's own API and write a ready config.

A recipe is a list of steps. Each step is one HTTP request, sent as one
identity, against an app running on your own machine. A step can:

- log someone in and store their token in an identity's headers (`set_header`),
- create an object that holds a fresh canary (`canary: true`, used as `{canary}`),
- save values for later steps (`save`): a JSON path like `data.id`, a
  response cookie as `cookie:sessionid`, or a response header as `header:X-Token`.

The result is a new config file with the tokens, canaries and saved IDs filled
in, ready for `authzhunt run`. That file holds live session tokens for local
test accounts, so it goes in `out/` (ignored by git) by default.

Passwords never need to live in the recipe: write `{env:ALICE_PASSWORD}` and
set the environment variable before running.
"""
from __future__ import annotations

import copy
import os
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import yaml

from .config import ANONYMOUS, ConfigError, check_host_allowed, parse_config

_TOKEN = re.compile(r"\{(env:)?([A-Za-z_][A-Za-z0-9_]*)\}")


class SeedError(ConfigError):
    """A recipe step failed; the message names the step."""


@dataclass
class SeedStep:
    name: str
    as_identity: str
    method: str
    path: str
    headers: dict = field(default_factory=dict)
    body: object = None
    expect_status: set[int] | None = None
    canary: bool = False
    owner: str | None = None
    visible_to: list[str] = field(default_factory=list)
    save: dict[str, str] = field(default_factory=dict)
    set_header: dict | None = None


def parse_recipe(data: dict, identities: set[str]) -> list[SeedStep]:
    steps: list[SeedStep] = []
    seen: set[str] = set()
    for i, s in enumerate((data or {}).get("steps") or [], start=1):
        name = str(s.get("name") or "")
        if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
            raise ConfigError(f"step {i}: give it a name made of letters, digits, - or _")
        if name in seen:
            raise ConfigError(f"step names must be unique: '{name}' appears twice")
        seen.add(name)
        who = s.get("as", ANONYMOUS)
        if who not in identities:
            raise ConfigError(f"step '{name}': 'as' names unknown identity '{who}'")
        owner = s.get("owner", who)
        if s.get("canary") and owner not in identities - {ANONYMOUS}:
            raise ConfigError(f"step '{name}': a canary needs an owner who is a defined identity")
        unknown = set(s.get("visible_to") or []) - identities
        if unknown:
            raise ConfigError(f"step '{name}': visible_to names unknown identities {sorted(unknown)}")
        exp = s.get("expect_status")
        if exp is not None:
            exp = {int(x) for x in (exp if isinstance(exp, list) else [exp])}
        sh = s.get("set_header")
        if sh is not None:
            if not {"identity", "header", "value"} <= set(sh):
                raise ConfigError(f"step '{name}': set_header needs identity, header and value")
            if sh["identity"] not in identities - {ANONYMOUS}:
                raise ConfigError(f"step '{name}': set_header names unknown identity '{sh['identity']}'")
        steps.append(SeedStep(
            name=name, as_identity=who, method=str(s.get("method", "GET")).upper(),
            path=str(s.get("path", "/")), headers=dict(s.get("headers") or {}), body=s.get("body"),
            expect_status=exp, canary=bool(s.get("canary")), owner=owner,
            visible_to=list(s.get("visible_to") or []), save=dict(s.get("save") or {}), set_header=sh,
        ))
    if not steps:
        raise ConfigError("recipe has no steps")
    return steps


def fill(value, variables: dict[str, str], step: str):
    """Replace {name} and {env:NAME} in strings, recursively through dicts and lists."""
    if isinstance(value, str):
        def repl(m: re.Match) -> str:
            env, key = m.group(1), m.group(2)
            if env:
                if key not in os.environ:
                    raise SeedError(f"step '{step}': environment variable {key} is not set")
                return os.environ[key]
            if key not in variables:
                raise SeedError(f"step '{step}': unknown variable {{{key}}}")
            return variables[key]
        return _TOKEN.sub(repl, value)
    if isinstance(value, dict):
        return {k: fill(v, variables, step) for k, v in value.items()}
    if isinstance(value, list):
        return [fill(v, variables, step) for v in value]
    return value


def dig(data, dotted: str):
    """Follow a path like 'data.items.0.id' through JSON."""
    cur = data
    for part in dotted.split("."):
        if isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        elif isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def new_canary(step: str) -> str:
    return f"CANARY-{step}-{secrets.token_hex(3)}"


def seed(config_data: dict, recipe_data: dict, client: httpx.Client | None = None,
         log=print) -> dict:
    """Run the recipe and return a new config dict. Never edits the input."""
    out = copy.deepcopy(config_data)
    cfg = parse_config(out)  # validates the base URL against the localhost guard
    steps = parse_recipe(recipe_data, set(cfg.identities))
    out.setdefault("identities", {})
    out.setdefault("variables", {})
    out.setdefault("canaries", [])
    variables = {str(k): str(v) for k, v in out["variables"].items()}
    client = client or httpx.Client(timeout=cfg.timeout_seconds, follow_redirects=False)

    for st in steps:
        step_vars = dict(variables)
        canary = None
        if st.canary:
            canary = new_canary(st.name)
            step_vars["canary"] = canary
        url = cfg.base_url + fill(st.path, step_vars, st.name)
        check_host_allowed(url, cfg.allowed_hosts)
        headers = {}
        if st.as_identity != ANONYMOUS:
            headers.update({str(k): str(v) for k, v in
                            (out["identities"][st.as_identity].get("headers") or {}).items()})
        headers.update({k: str(v) for k, v in fill(st.headers, step_vars, st.name).items()})
        body = fill(st.body, step_vars, st.name)
        kwargs: dict[str, Any] = {}
        if isinstance(body, (dict, list)):
            kwargs["json"] = body
        elif body is not None:
            kwargs["content"] = str(body)
        try:
            resp = client.request(st.method, url, headers=headers, **kwargs)
        except httpx.HTTPError as e:
            raise SeedError(f"step '{st.name}': request failed ({e.__class__.__name__}). Is the app running?") from e
        ok = resp.status_code in st.expect_status if st.expect_status else 200 <= resp.status_code < 300
        if not ok:
            raise SeedError(f"step '{st.name}': {st.method} {st.path} as {st.as_identity} returned "
                            f"{resp.status_code}; expected {sorted(st.expect_status) if st.expect_status else '2xx'}")
        try:
            payload = resp.json()
        except ValueError:
            payload = None
        for var, path in st.save.items():
            if path.startswith("cookie:"):
                val = resp.cookies.get(path[7:])
            elif path.startswith("header:"):
                val = resp.headers.get(path[7:])
            else:
                val = dig(payload, path)
            if val is None or isinstance(val, (dict, list)):
                raise SeedError(f"step '{st.name}': couldn't find a plain value at '{path}' in the response")
            variables[var] = str(val)
        if st.set_header:
            sh = st.set_header
            value = fill(sh["value"], variables, st.name)
            ident = out["identities"][sh["identity"]]
            ident.setdefault("headers", {})[sh["header"]] = value
        if canary:
            if canary not in resp.text:
                log(f"  note: step '{st.name}' response doesn't echo its canary; check the object really holds it")
            entry: dict[str, Any] = {"value": canary, "owner": st.owner}
            if st.visible_to:
                entry["visible_to"] = st.visible_to
            out["canaries"].append(entry)
        saved = f" saved {', '.join(st.save)}" if st.save else ""
        log(f"  ok  {st.name}: {st.method} {st.path} as {st.as_identity} -> {resp.status_code}{saved}")

    out["variables"] = variables
    parse_config(out)  # the result must be a valid config
    return out


HEADER = ("# Generated by `authzhunt seed`. Holds live session tokens for LOCAL TEST ACCOUNTS.\n"
          "# Never commit this file or paste it anywhere public.\n")


def write_config(data: dict, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(HEADER + yaml.safe_dump(data, sort_keys=False, allow_unicode=True))
    return path


def seed_files(config_path: str | Path, recipe_path: str | Path, out_path: str | Path) -> Path:
    config_data = yaml.safe_load(Path(config_path).read_text()) or {}
    recipe_data = yaml.safe_load(Path(recipe_path).read_text()) or {}
    return write_config(seed(config_data, recipe_data), out_path)

