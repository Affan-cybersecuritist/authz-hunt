# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""Load and check a target config.

A target config says where the app runs, who the test users are, and which
"canary" strings were seeded into each user's private objects. Canaries are
how the harness knows a response leaked someone else's data: if Bob's response
contains a string that only Alice's note holds, Bob saw Alice's note.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml

# The harness only talks to apps on this machine unless the config adds more
# local names (for example a docker compose service name). This is a guard
# against ever pointing it at someone's live site.
DEFAULT_ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1", "host.docker.internal"}

# Headers that carry identity. They are removed from recorded requests before
# the harness adds the headers of the identity it is testing as.
DEFAULT_AUTH_HEADERS = {"authorization", "cookie", "x-api-key", "x-auth-token", "x-csrf-token"}

ANONYMOUS = "anonymous"


class ConfigError(ValueError):
    pass


_ENV = re.compile(r"\{env:([A-Za-z_][A-Za-z0-9_]*)\}")


def expand_env(value: str, where: str) -> str:
    """Replace {env:NAME} with the environment variable, so tokens and passwords
    can come from CI secrets instead of sitting in a committed config."""
    def repl(m: re.Match) -> str:
        if m.group(1) not in os.environ:
            raise ConfigError(f"{where}: environment variable {m.group(1)} is not set")
        return os.environ[m.group(1)]
    return _ENV.sub(repl, value)


@dataclass
class Login:
    """How to log an identity in, so a run survives short-lived sessions.

    The token is read from the JSON response (`token: data.access_token`) or
    from a cookie the response sets (`cookie: sessionid`), then sent as
    `header: value` with {token} filled in."""
    method: str
    path: str
    body: str | None = None
    token: str | None = None
    cookie: str | None = None
    header: str = "Authorization"
    value: str = "Bearer {token}"
    refresh_after: float | None = None  # seconds; log in again before the session can expire


@dataclass
class Identity:
    name: str
    headers: dict[str, str] = field(default_factory=dict)
    tenant: str | None = None
    role: str | None = None
    login: Login | None = None


def _login(name: str, spec: object) -> Login:
    if not isinstance(spec, dict) or "path" not in spec:
        raise ConfigError(f"identity '{name}': login needs at least a path")
    if bool(spec.get("token")) == bool(spec.get("cookie")):
        raise ConfigError(f"identity '{name}': login needs exactly one of token (JSON path) or cookie (name)")
    body = spec.get("body")
    if body is not None and not isinstance(body, str):
        body = json.dumps(body)
    refresh = spec.get("refresh_after")
    return Login(
        method=str(spec.get("method", "POST")).upper(),
        path=str(spec["path"]),
        body=expand_env(body, f"identity '{name}' login") if body is not None else None,
        token=spec.get("token"),
        cookie=spec.get("cookie"),
        header=str(spec.get("header", "Authorization")),
        value=str(spec.get("value", "Bearer {token}" if spec.get("token") else "{cookie}={token}")),
        refresh_after=float(refresh) if refresh is not None else None,
    )


@dataclass
class Canary:
    value: str
    owner: str
    # Identities that are allowed to see this canary besides its owner
    # (for example a teammate the note was shared with on purpose).
    visible_to: set[str] = field(default_factory=set)

    def may_be_seen_by(self, identity: str) -> bool:
        return identity == self.owner or identity in self.visible_to


@dataclass
class TargetConfig:
    name: str
    base_url: str
    identities: dict[str, Identity]
    canaries: list[Canary]
    variables: dict[str, str] = field(default_factory=dict)
    allowed_hosts: set[str] = field(default_factory=lambda: set(DEFAULT_ALLOWED_HOSTS))
    auth_headers: set[str] = field(default_factory=lambda: set(DEFAULT_AUTH_HEADERS))
    delay_seconds: float = 0.0
    timeout_seconds: float = 15.0

    def canaries_hidden_from(self, identity: str) -> list[Canary]:
        return [c for c in self.canaries if not c.may_be_seen_by(identity)]


LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".test", ".lan", ".home.arpa")


def is_local_name(host: str) -> bool:
    """True for names that can only mean a machine on your own network: a
    single-label name (docker compose service), a reserved local suffix, or a
    loopback/private IP address. Public sites can never pass this."""
    host = host.strip().lower().strip("[]")
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private or ip.is_link_local
    except ValueError:
        pass
    return "." not in host or host.endswith(LOCAL_SUFFIXES)


def check_host_allowed(url: str, allowed_hosts: set[str]) -> None:
    host = (urlsplit(url).hostname or "").lower()
    if host not in {h.lower() for h in allowed_hosts}:
        raise ConfigError(
            f"Refusing to send requests to '{host}'. Only local test apps are allowed "
            f"(allowed: {sorted(allowed_hosts)}). Add a local docker service name to "
            "allowed_hosts if you need one; never add a public site."
        )


def load_config(path: str | Path, overrides: dict | None = None) -> TargetConfig:
    """Load a config file. `overrides` can replace base_url and add allowed_hosts
    (the host guard still applies to the result)."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path} should be a YAML mapping")
    overrides = overrides or {}
    if overrides.get("base_url"):
        data["base_url"] = overrides["base_url"]
    if overrides.get("allowed_hosts"):
        data["allowed_hosts"] = list(data.get("allowed_hosts") or []) + list(overrides["allowed_hosts"])
    return parse_config(data)


def parse_config(data: dict) -> TargetConfig:
    try:
        base_url = data["base_url"].rstrip("/")
    except KeyError as e:
        raise ConfigError("config needs base_url") from e

    extra = {str(h).lower() for h in data.get("allowed_hosts") or []}
    public = sorted(h for h in extra if not is_local_name(h))
    if public:
        raise ConfigError(f"allowed_hosts may only name local machines (a docker service name, *.local, "
                          f"*.internal, *.test, or a private IP); refusing {public}")
    allowed = set(DEFAULT_ALLOWED_HOSTS) | extra
    check_host_allowed(base_url, allowed)

    identities: dict[str, Identity] = {ANONYMOUS: Identity(name=ANONYMOUS)}
    for name, spec in (data.get("identities") or {}).items():
        if name == ANONYMOUS:
            raise ConfigError("'anonymous' is built in; don't define it")
        spec = spec or {}
        identities[name] = Identity(
            name=name,
            headers={str(k): expand_env(str(v), f"identity '{name}' header {k}")
                     for k, v in (spec.get("headers") or {}).items()},
            tenant=spec.get("tenant"),
            role=spec.get("role"),
            login=_login(name, spec["login"]) if spec.get("login") else None,
        )
    if len(identities) < 3:
        raise ConfigError("define at least two identities (plus the built-in anonymous)")

    canaries: list[Canary] = []
    for item in data.get("canaries") or []:
        owner = item.get("owner")
        if owner not in identities:
            raise ConfigError(f"canary owner '{owner}' is not a defined identity")
        value = str(item.get("value", ""))
        if len(value) < 8:
            raise ConfigError(f"canary '{value}' is too short; use a unique string of 8+ characters")
        visible = set(item.get("visible_to") or [])
        unknown = visible - set(identities)
        if unknown:
            raise ConfigError(f"canary visible_to names unknown identities: {sorted(unknown)}")
        canaries.append(Canary(value=value, owner=owner, visible_to=visible))

    values = [c.value for c in canaries]
    if len(values) != len(set(values)):
        raise ConfigError("canary values must be unique")

    return TargetConfig(
        name=data.get("name", "target"),
        base_url=base_url,
        identities=identities,
        canaries=canaries,
        variables={str(k): str(v) for k, v in (data.get("variables") or {}).items()},
        allowed_hosts=allowed,
        auth_headers={h.lower() for h in data.get("auth_headers", DEFAULT_AUTH_HEADERS)},
        delay_seconds=float(data.get("delay_seconds", 0.0)),
        timeout_seconds=float(data.get("timeout_seconds", 15.0)),
    )
