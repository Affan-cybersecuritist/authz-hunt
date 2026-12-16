# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""Access maps: who could do what, saved as a file a team reviews like code.

A run answers "is there a bug right now?". An access map answers a different
question that matters more once a team ships every week: "did this change give
anyone access they didn't have before?"

    authz-map.yaml   what the app actually allowed, per request and identity
    policy.yaml      what the team says it should allow (optional)

`diff_maps` compares two maps (say, main branch vs. a pull request) and reports
access that widened, narrowed or appeared. `check_policy` compares a map with a
policy. Both work only on recorded results, so they never send a request.
"""
from __future__ import annotations

import fnmatch
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from . import signature
from .config import ConfigError
from .engine import Result
from .oracle import Verdict

MAP_VERSION = 1
POLICY_VERSION = 1

# verdict -> access word stored in the map
ACCESS = {
    Verdict.OWNER: "owner",
    Verdict.LEAK: "leak",                    # got another user's data
    Verdict.VULNERABLE_ACTION: "write",      # changed another user's data (verified)
    Verdict.ACCEPTED_UNVERIFIED: "write?",   # 2xx on a change, not verified
    Verdict.ALLOWED_NO_LEAK: "read",         # 2xx read, no foreign data seen
    Verdict.EXPECTED_ALLOWED: "allowed",     # marked allowed in the requests file
    Verdict.ACCEPTED_NO_EFFECT: "noop",      # 2xx but nothing changed: effectively refused
    Verdict.DENIED: "deny",
    Verdict.ERROR: "error",
    Verdict.BASELINE_FAILED: "untested",
    Verdict.VERIFY_INVALID: "untested",
}
STRONG = {"leak", "write"}                  # proven access to someone else's data
GRANTS = STRONG | {"write?", "read", "allowed", "owner"}
DENIES = {"deny", "noop"}
UNKNOWN = {"error", "untested"}


def category(access: str | None) -> str:
    if access in GRANTS:
        return "grant"
    if access in DENIES:
        return "deny"
    return "unknown"


# ---------------------------------------------------------------- the map
def build_map(results: list[Result], target: str) -> dict[str, Any]:
    identities = list(OrderedDict.fromkeys(r.identity for r in results))
    requests: dict[str, Any] = {}
    for r in results:
        entry = requests.setdefault(r.request_id, {
            "request": f"{r.method} {r.path}" + (f" ({r.operation})" if r.operation else ""),
            "family": r.family,
            "owner": None,
            "access": {},
        })
        if r.verdict is Verdict.OWNER:
            entry["owner"] = r.identity
        entry["access"][r.identity] = ACCESS[r.verdict]
    for entry in requests.values():
        entry["access"] = {i: entry["access"][i] for i in identities if i in entry["access"]}
    return {"authzhunt_map": MAP_VERSION, "target": target, "identities": identities,
            "requests": dict(sorted(requests.items()))}


def dump_map(m: dict[str, Any]) -> str:
    head = ("# authzhunt access map: what the app allowed, per request and identity.\n"
            f"# Made with {signature()}\n"
            "# Commit it next to your tests. In CI, `authzhunt run --baseline authz-map.yaml` fails\n"
            "# when a change gives an identity access it didn't have here.\n"
            "# owner = the identity whose object it is; leak/write = proven access to someone else's data;\n"
            "# read/write? = accepted, not proven; deny/noop = refused; error/untested = couldn't tell.\n")
    return head + yaml.safe_dump(m, sort_keys=False, allow_unicode=True, width=120)


def load_map(path: str | Path) -> dict[str, Any]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("authzhunt_map") != MAP_VERSION:
        raise ConfigError(f"{path} isn't an authzhunt access map (version {MAP_VERSION})")
    reqs = data.get("requests")
    if not isinstance(reqs, dict):
        raise ConfigError(f"{path}: 'requests' must be a mapping")
    for rid, entry in reqs.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("access"), dict):
            raise ConfigError(f"{path}: request {rid!r} needs an 'access' mapping")
    return data


# ---------------------------------------------------------------- drift
@dataclass(frozen=True)
class Change:
    request_id: str
    request: str
    identity: str
    before: str | None   # access word, or None when it wasn't there
    after: str | None
    kind: str            # widened | narrowed | changed | new-endpoint | removed | unknown
    severity: str        # high | medium | review | info

    def line(self) -> str:
        return (f"{self.request_id} ({self.request}) as {self.identity}: "
                f"{self.before or '-'} -> {self.after or '-'}")


def _judge(before: str | None, after: str | None) -> tuple[str, str] | None:
    if before == after:
        return None
    if "owner" in (before, after) and None in (before, after):
        return None  # the owner's own row only shows up when the baseline could run the request
    b, a = category(before) if before else None, category(after) if after else None
    if a == "grant" and b == "deny":
        return "widened", "high" if after in STRONG else "medium"
    if a == "grant" and b == "grant":
        if after in STRONG and before not in STRONG:
            return "widened", "high"
        return "changed", "info"
    if a == "deny" and b == "grant":
        return "narrowed", "info"
    if a == "deny" and b == "deny":
        return "changed", "info"
    return "unknown", "review"


def diff_maps(old: dict[str, Any], new: dict[str, Any]) -> list[Change]:
    out: list[Change] = []
    o_reqs, n_reqs = old["requests"], new["requests"]
    for rid in sorted(set(o_reqs) | set(n_reqs)):
        o, n = o_reqs.get(rid), n_reqs.get(rid)
        label = (n or o)["request"]
        if o is None:
            for ident, acc in n["access"].items():
                if acc != "owner" and category(acc) == "grant":
                    sev = "high" if acc in STRONG else "review"
                    out.append(Change(rid, label, ident, None, acc, "new-endpoint", sev))
            continue
        if n is None:
            out.append(Change(rid, label, "*", "present", None, "removed", "info"))
            continue
        for ident in list(OrderedDict.fromkeys([*o["access"], *n["access"]])):
            before, after = o["access"].get(ident), n["access"].get(ident)
            judged = _judge(before, after)
            if judged:
                out.append(Change(rid, label, ident, before, after, *judged))
    order = {"high": 0, "medium": 1, "review": 2, "info": 3}
    return sorted(out, key=lambda c: (order[c.severity], c.request_id, c.identity))


def widened(changes: list[Change]) -> list[Change]:
    return [c for c in changes if c.severity in ("high", "medium")]


def drift_markdown(changes: list[Change], old_name: str, new_name: str) -> str:
    bad = widened(changes)
    lines = [f"# Access drift: {new_name} vs {old_name}", ""]
    if not changes:
        return "\n".join([*lines, "No change in who can do what.", ""])
    lines.append(f"{len(bad)} widened, {len(changes) - len(bad)} other changes.")
    sections = [
        ("Widened access (new access someone didn't have before)", bad),
        ("Needs a look", [c for c in changes if c.severity == "review"]),
        ("Narrowed or changed (usually fine, but may break a feature)", [c for c in changes if c.severity == "info"]),
    ]
    for title, items in sections:
        if not items:
            continue
        lines += ["", f"## {title}", "", "| Request | Identity | Before | After | Severity |", "|---|---|---|---|---|"]
        lines += [f"| `{c.request}` ({c.request_id}) | {c.identity} | {c.before or '-'} | {c.after or '-'} | "
                  f"{c.severity} |" for c in items]
    lines += ["", "If a widened line is intended, re-run with `--write-map` and commit the new map so a reviewer "
              "sees the change in the pull request."]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- policy
@dataclass(frozen=True)
class Violation:
    request_id: str
    request: str
    identity: str
    expected: str        # allow | deny
    actual: str          # access word
    kind: str            # over-exposed | over-blocked | unchecked
    severity: str        # high | medium | info | review
    rule: str            # which rule decided


def load_policy(path: str | Path) -> dict[str, Any]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("authzhunt_policy") != POLICY_VERSION:
        raise ConfigError(f"{path} isn't an authzhunt policy (version {POLICY_VERSION})")
    roles = data.get("roles") or {}
    if not isinstance(roles, dict) or not all(isinstance(v, list) for v in roles.values()):
        raise ConfigError(f"{path}: 'roles' maps a role name to a list of identities")
    rules = data.get("rules") or []
    if not isinstance(rules, list):
        raise ConfigError(f"{path}: 'rules' must be a list")
    for i, rule in enumerate(rules, 1):
        if not isinstance(rule, dict) or not ("match" in rule or "id" in rule) or "allow" not in rule:
            raise ConfigError(f"{path}: rule {i} needs 'match' (or 'id') and 'allow'")
        if not isinstance(rule["allow"], list):
            raise ConfigError(f"{path}: rule {i}: 'allow' must be a list")
    if not isinstance(data.get("default", ["owner"]), list):
        raise ConfigError(f"{path}: 'default' must be a list")
    tenants = data.get("tenants") or {}
    if not isinstance(tenants, dict) or not all(isinstance(v, list) for v in tenants.values()):
        raise ConfigError(f"{path}: 'tenants' maps a tenant name to a list of identities")
    return data


def _rule_for(policy: dict[str, Any], rid: str, request: str) -> tuple[list[str], str]:
    method_path = request.split(" (")[0]
    for i, rule in enumerate(policy.get("rules") or [], 1):
        if "id" in rule and fnmatch.fnmatchcase(rid, str(rule["id"])):
            return rule["allow"], f"rule {i} (id {rule['id']})"
        pattern = str(rule.get("match", ""))
        if "match" in rule and (fnmatch.fnmatchcase(request, pattern) or fnmatch.fnmatchcase(method_path, pattern)):
            return rule["allow"], f"rule {i} ({pattern})"
    return policy.get("default", ["owner"]), "default"


def _allowed(allow: list[str], identity: str, owner: str | None, policy: dict[str, Any]) -> bool:
    """allow entries: anyone | owner | same-tenant | <role> | <role>@same-tenant | <identity>."""
    roles: dict[str, list[str]] = policy.get("roles") or {}
    tenant_of = {i: t for t, members in (policy.get("tenants") or {}).items() for i in members}
    same_tenant = owner is not None and tenant_of.get(owner) is not None \
        and tenant_of.get(identity) == tenant_of.get(owner)
    for who in allow:
        who = str(who)
        base, _, scope = who.partition("@")
        if scope == "same-tenant" and not same_tenant:
            continue
        if base in ("anyone", identity) or (base == "owner" and identity == owner):
            return True
        if base == "same-tenant" and same_tenant:
            return True
        if base in roles and identity in roles[base]:
            return True
    return False


def check_policy(m: dict[str, Any], policy: dict[str, Any]) -> list[Violation]:
    out: list[Violation] = []
    for rid, entry in m["requests"].items():
        allow, rule = _rule_for(policy, rid, entry["request"])
        for ident, acc in entry["access"].items():
            if acc == "owner":
                continue
            expected = "allow" if _allowed(allow, ident, entry.get("owner"), policy) else "deny"
            cat = category(acc)
            if cat == "unknown":
                out.append(Violation(rid, entry["request"], ident, expected, acc, "unchecked", "review", rule))
            elif expected == "deny" and cat == "grant":
                sev = "high" if acc in STRONG else "medium"
                out.append(Violation(rid, entry["request"], ident, expected, acc, "over-exposed", sev, rule))
            elif expected == "allow" and cat == "deny":
                out.append(Violation(rid, entry["request"], ident, expected, acc, "over-blocked", "info", rule))
    order = {"high": 0, "medium": 1, "review": 2, "info": 3}
    return sorted(out, key=lambda v: (order[v.severity], v.request_id, v.identity))


def exposed(violations: list[Violation]) -> list[Violation]:
    return [v for v in violations if v.kind == "over-exposed"]


def policy_markdown(violations: list[Violation], target: str) -> str:
    lines = [f"# Policy check: {target}", ""]
    if not violations:
        return "\n".join([*lines, "The app did exactly what the policy says.", ""])
    bad = exposed(violations)
    lines.append(f"{len(bad)} over-exposed (allowed but the policy says no), "
                 f"{len(violations) - len(bad)} other differences.")
    lines += ["", "| Request | Identity | Policy | App did | Kind | Severity | Decided by |",
              "|---|---|---|---|---|---|---|"]
    lines += [f"| `{v.request}` ({v.request_id}) | {v.identity} | {v.expected} | {v.actual} | {v.kind} | "
              f"{v.severity} | {v.rule} |" for v in violations]
    return "\n".join(lines) + "\n"


def suggest_policy(m: dict[str, Any]) -> str:
    """A first draft of policy.yaml written from what the app does today.
    It records bugs too, so every line needs a human decision."""
    rules = []
    for rid, entry in m["requests"].items():
        allow = ["owner"] + [i for i, a in entry["access"].items() if a != "owner" and category(a) == "grant"]
        rules.append({"id": rid, "allow": allow, "observed": entry["request"]})
    doc = {"authzhunt_policy": POLICY_VERSION,
           "roles": {"everyone": list(m.get("identities", []))},
           "default": ["owner"], "rules": rules}
    head = ("# DRAFT written from what the app does today, bugs included.\n"
            "# Go through every rule: remove identities that shouldn't have access, group identities into\n"
            "# roles, and replace per-request rules with path patterns like 'GET /admin/*'.\n"
            "# allow: owner | anyone | same-tenant | a role | role@same-tenant | an identity.\n"
            "# First matching rule wins; requests no rule matches fall to 'default'.\n")
    return head + yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=120)
