# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""Generate attack variants from one recorded request.

You record what one user did; these turn it into attacks the tool runs for you.
Each mutation is written under a request's `mutations:` list in the requests file.

id_swap
    Put another user's object ID where the owner's was, so one recording
    covers every user's objects.
        - id_swap: {from: alice_note, to: carol_note, owner: carol}
    Makes a request owned by carol (path uses {carol_note}) that everyone
    else then replays. Catches cross-user and cross-tenant reads.

rebind  (family: rebinding)
    The recorder sends their own create/update, but with an owner-style field
    pointing at the victim. Did the object land in the victim's account?
        - rebind: {fields: {owner: carol}, victim: carol,
                   verify: {path: /api/notes, as: carol, expect_contains: [CANARY-...]}}

mass_assign  (family: mass_assignment)
    The recorder adds privileged fields to their own request (role, is_admin...).
    Did their account gain the privilege?
        - mass_assign: {fields: {role: admin},
                        verify: {path: /api/me, expect_contains: ['"role":"admin"']}}

Set `mutations_only: true` on the request to run only the variants.
"""
from __future__ import annotations

import json
from dataclasses import replace

from .config import ANONYMOUS, ConfigError
from .requests_file import Check, ReplayRequest, _check

KINDS = ("id_swap", "rebind", "mass_assign")


def _swap(text: str | None, old: str, new: str) -> str | None:
    return text.replace("{" + old + "}", "{" + new + "}") if text else text


def _swap_path(path: str, old: str, new: str) -> str:
    return path.replace("{" + old + "}", "{" + new + "}")


def _json_body(req: ReplayRequest, kind: str) -> dict:
    try:
        body = json.loads(req.body or "{}")
    except ValueError as e:
        raise ConfigError(f"request '{req.id}': {kind} needs a JSON object body") from e
    if not isinstance(body, dict):
        raise ConfigError(f"request '{req.id}': {kind} needs a JSON object body")
    return body


def variants(req: ReplayRequest, specs: list[dict], identities: set[str]) -> list[ReplayRequest]:
    out: list[ReplayRequest] = []
    for n, spec in enumerate(specs, start=1):
        kinds = [k for k in KINDS if k in (spec or {})]
        if len(kinds) != 1:
            raise ConfigError(f"request '{req.id}': mutation {n} must be exactly one of {list(KINDS)}")
        kind, arg = kinds[0], spec[kinds[0]] or {}

        if kind == "id_swap":
            old, new, owner = arg.get("from"), arg.get("to"), arg.get("owner")
            if not (old and new and owner):
                raise ConfigError(f"request '{req.id}': id_swap needs from, to and owner")
            if owner not in identities or owner == ANONYMOUS:
                raise ConfigError(f"request '{req.id}': id_swap owner '{owner}' is not a defined identity")
            if "{" + old + "}" not in (req.path + (req.body or "")):
                raise ConfigError(f"request '{req.id}': id_swap 'from' variable {{{old}}} isn't in its path or body")

            def sw(c: Check, old: str = old, new: str = new) -> Check:
                return replace(c, path=_swap_path(c.path, old, new))

            out.append(replace(
                req, id=f"{req.id}~swap-{new}", owner=owner, parent=req.id,
                path=_swap_path(req.path, old, new), body=_swap(req.body, old, new),
                allowed=set(arg.get("allowed") or []),
                verify=sw(req.verify) if req.verify else None, reset=[sw(c) for c in req.reset],
                note=f"generated from {req.id}: {{{old}}} swapped for {{{new}}}",
            ))
            continue

        if req.graphql_kind is not None:
            raise ConfigError(f"request '{req.id}': {kind} works on REST JSON bodies; for GraphQL, "
                              "write the changed variables as a separate request")
        if not req.state_changing:
            raise ConfigError(f"request '{req.id}': {kind} only makes sense on POST/PUT/PATCH")
        fields = arg.get("fields")
        if not isinstance(fields, dict) or not fields:
            raise ConfigError(f"request '{req.id}': {kind} needs fields: {{name: value}}")
        if not arg.get("verify"):
            raise ConfigError(f"request '{req.id}': {kind} needs a verify check, or it can't tell if it worked")
        body = _json_body(req, kind)
        body.update(fields)
        label = "-".join(sorted(fields))

        if kind == "rebind":
            victim = arg.get("victim")
            if victim not in identities or victim in (ANONYMOUS, req.owner):
                raise ConfigError(f"request '{req.id}': rebind needs a victim who is another defined identity")
            out.append(replace(
                req, id=f"{req.id}~rebind-{label}", owner=victim, parent=req.id, family="rebinding",
                body=json.dumps(body), only_as={req.owner}, allowed=set(),
                verify=_check(arg["verify"], victim),
                note=f"generated from {req.id}: {req.owner} sets {label} to point at {victim}",
            ))
        else:  # mass_assign
            out.append(replace(
                req, id=f"{req.id}~mass-{label}", parent=req.id, family="mass_assignment",
                body=json.dumps(body), only_as={req.owner}, allowed=set(),
                verify=_check(arg["verify"], req.owner),
                note=f"generated from {req.id}: {req.owner} adds {label} to their own request",
            ))
    return out
