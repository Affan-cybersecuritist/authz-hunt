# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""Coverage table (module 6): which endpoint and bug family was tested, by what, and which
tool caught each bug that hand testing confirmed.

Sources for one app version are merged into results/private/coverage.csv, keyed by
(app, version, method, endpoint), so runs can be added one at a time:
- authzhunt: a results.json from `authzhunt run`
- manual:    the tester's own CSV (templates/manual-results.csv). Only this
             source can mark a bug confirmed.
- autorize:  the CSV that Burp Autorize's Export button writes
- other tools (hadrian, zap, ...): a CSV with method, endpoint and result
             (flagged / check / clean)

The table names confirmed bugs, so it stays private (git-ignored) until they're fixed.

Tool cells: flagged = the tool raised a lead, check = needs a look by hand,
clean = tried and nothing raised, blank = not tried.
"""
from __future__ import annotations

import csv
import json
import re
from collections import OrderedDict
from pathlib import Path
from urllib.parse import urlsplit

from .config import ConfigError

COLUMNS = ["app", "version", "endpoint", "method", "family", "tested_by_hand", "autorize", "hadrian", "zap",
           "authzhunt", "result", "notes"]
KEY = ("app", "version", "method", "endpoint")
RANK = {"": 0, "clean": 1, "check": 2, "flagged": 3}
MANUAL_RESULTS = {"vulnerable", "not vulnerable", "not tested"}

_ID_SEGMENT = re.compile(
    r"^(\{[^}]*\}|\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|[0-9a-fA-F]{16,}|(?=[^/]*\d)[0-9a-zA-Z_-]{20,})$")


def normalise_endpoint(path_or_url: str, operation: str = "") -> str:
    """'/api/notes/{alice_note}', 'http://localhost:8765/api/notes/7?x=1' -> '/api/notes/{id}'.

    Numbers, UUIDs, long hex or random-looking strings and {placeholders} become
    {id}, so the same endpoint lines up whichever tool tried it. A GraphQL
    operation name is kept after '#', since every operation shares one URL."""
    path = urlsplit(path_or_url).path if "://" in path_or_url else path_or_url.split("?", 1)[0]
    parts = [("{id}" if _ID_SEGMENT.match(seg) else seg) for seg in path.split("/")]
    out = "/".join(parts).rstrip("/") or "/"
    return f"{out}#{operation}" if operation else out


def _worst(a: str, b: str) -> str:
    return a if RANK.get(a, 0) >= RANK.get(b, 0) else b


# -------------------------------------------------------------- sources

AUTHZHUNT_FLAGGED = {"LEAK", "VULNERABLE_ACTION"}
AUTHZHUNT_CHECK = {"ACCEPTED_UNVERIFIED", "ALLOWED_NO_LEAK", "ACCEPTED_NO_EFFECT", "ERROR", "BASELINE_FAILED",
                   "VERIFY_INVALID"}
AUTHZHUNT_CLEAN = {"DENIED", "EXPECTED_ALLOWED"}


def from_authzhunt(path: str | Path) -> dict[tuple[str, str], dict]:
    """(method, endpoint) -> {family, cell} from an authzhunt results.json."""
    try:
        rows = json.loads(Path(path).read_text())
    except (OSError, ValueError) as e:
        raise ConfigError(f"can't read authzhunt results {path}: {e}") from e
    out: dict[tuple[str, str], dict] = {}
    for r in rows:
        v = r.get("verdict", "")
        if v == "OWNER":
            continue
        cell = "flagged" if v in AUTHZHUNT_FLAGGED else "check" if v in AUTHZHUNT_CHECK else \
            "clean" if v in AUTHZHUNT_CLEAN else "check"
        key = (r["method"].upper(), normalise_endpoint(r["path"], r.get("operation", "")))
        cur = out.setdefault(key, {"family": r.get("family", "unlabelled"), "cell": ""})
        cur["cell"] = _worst(cur["cell"], cell)
        if cur["family"] == "unlabelled":
            cur["family"] = r.get("family", "unlabelled")
    return out


AUTORIZE = {"bypassed!": "flagged", "enforced!": "clean"}


def _autorize_cell(status: str) -> str:
    s = status.strip().lower()
    if not s or s == "n/a":
        return ""
    if s in AUTORIZE:
        return AUTORIZE[s]
    if s.startswith("is enforced"):
        return "check"
    return "check"


def from_autorize(path: str | Path) -> dict[tuple[str, str], dict]:
    """Read Autorize's CSV export: ID,Method,URL,Original Length,Unauth Length,Unauth Status,
    then '<user> Length,<user> Status' for each extra user."""
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames or []
        if "Method" not in fields or "URL" not in fields:
            raise ConfigError(f"{path} doesn't look like an Autorize CSV export (no Method/URL columns)")
        status_cols = [c for c in fields if c.endswith("Status")]
        out: dict[tuple[str, str], dict] = {}
        for row in reader:
            cell = ""
            for c in status_cols:
                cell = _worst(cell, _autorize_cell(row.get(c) or ""))
            key = (row["Method"].upper(), normalise_endpoint(row["URL"]))
            cur = out.setdefault(key, {"family": "unlabelled", "cell": ""})
            cur["cell"] = _worst(cur["cell"], cell)
    return out


def from_tool_csv(path: str | Path) -> dict[tuple[str, str], dict]:
    """Generic tool CSV: method, endpoint (path or URL), result (flagged/check/clean), optional family."""
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        need = {"method", "endpoint", "result"}
        if not need <= set(reader.fieldnames or []):
            raise ConfigError(f"{path} needs the columns method, endpoint, result")
        out: dict[tuple[str, str], dict] = {}
        for n, row in enumerate(reader, start=2):
            cell = (row["result"] or "").strip().lower()
            if cell not in RANK:
                raise ConfigError(f"{path} line {n}: result must be flagged, check or clean, not {row['result']!r}")
            key = (row["method"].upper(), normalise_endpoint(row["endpoint"]))
            cur = out.setdefault(key, {"family": (row.get("family") or "unlabelled").strip(), "cell": ""})
            cur["cell"] = _worst(cur["cell"], cell)
    return out


def from_manual(path: str | Path) -> dict[tuple[str, str], dict]:
    """The tester's own results: method, endpoint, family, result (vulnerable / not vulnerable / not tested), notes."""
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        need = {"method", "endpoint", "result"}
        if not need <= set(reader.fieldnames or []):
            raise ConfigError(f"{path} needs the columns method, endpoint, family, result, notes")
        out: dict[tuple[str, str], dict] = {}
        for n, row in enumerate(reader, start=2):
            res = (row["result"] or "").strip().lower()
            if res not in MANUAL_RESULTS:
                raise ConfigError(f"{path} line {n}: result must be vulnerable, not vulnerable or not tested, "
                                  f"not {row['result']!r}")
            key = (row["method"].upper(), normalise_endpoint(row["endpoint"]))
            prev = out.get(key)
            # one confirmed bug on an endpoint makes the endpoint vulnerable
            if prev and prev["result"] == "vulnerable":
                continue
            out[key] = {"family": (row.get("family") or "unlabelled").strip() or "unlabelled", "result": res,
                        "notes": (row.get("notes") or "").strip()}
    return out


# -------------------------------------------------------------- merging

def load_table(path: str | Path) -> list[dict]:
    p = Path(path)
    if not p.exists():
        return []
    with open(p, newline="", encoding="utf-8") as f:
        return [{c: (row.get(c) or "") for c in COLUMNS} for row in csv.DictReader(f)]


def _result(row: dict) -> str:
    tools = [row[c] for c in ("autorize", "hadrian", "zap", "authzhunt")]
    if row["tested_by_hand"] == "vulnerable":
        return "confirmed bug"
    if row["tested_by_hand"] == "not vulnerable":
        return "no bug"
    if "flagged" in tools:
        return "unconfirmed lead"
    return ""


def _match(template: str, endpoint: str) -> bool:
    t, e = template.split("/"), endpoint.split("/")
    return len(t) == len(e) and template != endpoint and all(a == b or a == "{id}" for a, b in zip(t, e, strict=True))


def align(sources: list[dict], known: set[str]) -> list[dict]:
    """Map concrete endpoints onto a template seen elsewhere: '/api/orgs/org1/members'
    joins '/api/orgs/{id}/members' when that is the only template it fits. Slugs
    like 'org1' can't be told from words, so this uses what other sources saw."""
    templates = {e for e in known if "{id}" in e}
    for src in sources:
        for (_, e) in src:
            if "{id}" in e:
                templates.add(e)
    out = []
    for src in sources:
        new: dict = {}
        for (method, e), d in src.items():
            fits = [t for t in templates if _match(t, e)]
            key = (method, fits[0] if len(fits) == 1 else e)
            if key in new and "cell" in d:
                new[key] = dict(new[key], cell=_worst(new[key]["cell"], d["cell"]))
            elif key in new and d.get("result") != "vulnerable":
                continue
            else:
                new[key] = d
        out.append(new)
    return out


def merge(table: list[dict], app: str, version: str, *, authzhunt: dict | None = None, manual: dict | None = None,
          tools: dict[str, dict] | None = None) -> list[dict]:
    """Merge sources for one app version into the table. Columns a source didn't
    cover are left as they were, so sources can be added in any order."""
    tools = dict(tools or {})
    if authzhunt is not None:
        tools["authzhunt"] = authzhunt
    for name in tools:
        if name not in COLUMNS or name in {"app", "version", "endpoint", "method", "family", "tested_by_hand",
                                           "result", "notes"}:
            raise ConfigError(f"unknown tool column '{name}'; use one of autorize, hadrian, zap, authzhunt")
    rows: OrderedDict[tuple, dict] = OrderedDict((tuple(r[k] for k in KEY), r) for r in table)
    names = list(tools)
    aligned = align([tools[n] for n in names] + [manual or {}],
                    {r["endpoint"] for r in table if r["app"] == app and r["version"] == version})
    tools = dict(zip(names, aligned[:-1], strict=True))
    manual = aligned[-1]

    def row_for(method: str, endpoint: str, family: str) -> dict:
        k = (app, version, method, endpoint)
        if k not in rows:
            rows[k] = dict.fromkeys(COLUMNS, "") | {"app": app, "version": version, "method": method,
                                                     "endpoint": endpoint, "family": "unlabelled"}
        r = rows[k]
        if family and family != "unlabelled" and r["family"] in ("", "unlabelled"):
            r["family"] = family
        return r

    for name, data in tools.items():
        for (method, endpoint), d in data.items():
            row_for(method, endpoint, d["family"])[name] = d["cell"]
    for (method, endpoint), d in manual.items():
        r = row_for(method, endpoint, d["family"])
        if d["family"] != "unlabelled":
            r["family"] = d["family"]  # the tester's label wins
        r["tested_by_hand"] = d["result"]
        if d["notes"]:
            r["notes"] = d["notes"]
    for r in rows.values():
        r["result"] = _result(r)
    return sorted(rows.values(), key=lambda r: (r["app"], r["version"], r["endpoint"], r["method"]))


def write_table(rows: list[dict], path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)
    return p


# -------------------------------------------------------------- summary

TOOLS = ("authzhunt", "autorize", "hadrian", "zap")


def summary(rows: list[dict]) -> str:
    """Markdown: per app and family, what was tested and which tool caught each confirmed bug."""
    lines = ["# Coverage summary", "",
             "A tool **caught** a confirmed bug if it flagged that endpoint. A **wrong lead** is an endpoint it "
             "flagged that hand testing found safe. Only hand testing confirms bugs.", ""]
    used = [t for t in TOOLS if any(r[t] for r in rows)]
    apps = OrderedDict.fromkeys((r["app"], r["version"]) for r in rows)
    for app, version in apps:
        app_rows = [r for r in rows if r["app"] == app and r["version"] == version]
        lines += [f"## {app} {version}".rstrip(), ""]
        head = ["Family", "Endpoints", "Tested by hand", "Confirmed bugs"] + [f"{t}: caught" for t in used]
        lines += ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
        fams = sorted({r["family"] or "unlabelled" for r in app_rows})
        for fam in [*fams, "**all**"]:
            rs = app_rows if fam == "**all**" else [r for r in app_rows if (r["family"] or "unlabelled") == fam]
            bugs = [r for r in rs if r["result"] == "confirmed bug"]
            hand = [r for r in rs if r["tested_by_hand"] in ("vulnerable", "not vulnerable")]
            cells = [fam, str(len(rs)), str(len(hand)), str(len(bugs))]
            for t in used:
                tried = [r for r in bugs if r[t]]
                caught = [r for r in bugs if r[t] == "flagged"]
                cells.append(f"{len(caught)} of {len(bugs)}" + (f" ({len(bugs) - len(tried)} not tried)"
                                                                if len(tried) < len(bugs) else ""))
            lines.append("| " + " | ".join(cells) + " |")
        lines.append("")
        wrong = {t: [r for r in app_rows if r[t] == "flagged" and r["result"] == "no bug"] for t in used}
        if any(wrong.values()):
            lines.append("Wrong leads: " + ", ".join(f"{t} {len(v)}" for t, v in wrong.items()) + ".")
        only_hand = [r for r in app_rows if r["result"] == "confirmed bug"
                     and not any(r[t] == "flagged" for t in used)]
        if only_hand:
            lines.append("Found only by hand: " + ", ".join(f"`{r['method']} {r['endpoint']}`" for r in only_hand)
                         + ".")
        open_leads = [r for r in app_rows if r["result"] == "unconfirmed lead"]
        if open_leads:
            lines.append(f"Leads still to check by hand: {len(open_leads)}.")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def build(out_dir: str | Path, app: str, version: str, *, authzhunt_json=None, manual_csv=None, autorize_csv=None,
          tool_csvs: dict[str, str] | None = None) -> tuple[Path, Path]:
    if not (authzhunt_json or manual_csv or autorize_csv or tool_csvs):
        raise ConfigError("give at least one source: --authzhunt, --manual, --autorize or --tool")
    if not app:
        raise ConfigError("--app is required")
    tools = {name: from_tool_csv(p) for name, p in (tool_csvs or {}).items()}
    if autorize_csv:
        tools["autorize"] = from_autorize(autorize_csv)
    out = Path(out_dir)
    table = merge(load_table(out / "coverage.csv"), app, version or "",
                  authzhunt=from_authzhunt(authzhunt_json) if authzhunt_json else None,
                  manual=from_manual(manual_csv) if manual_csv else None, tools=tools)
    c = write_table(table, out / "coverage.csv")
    m = out / "coverage.md"
    m.write_text(summary(table))
    return c, m
