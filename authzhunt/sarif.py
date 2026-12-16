# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""SARIF 2.1.0 output, so results show up in GitHub code scanning, GitLab, or
any security dashboard that reads SARIF.

Findings are dynamic (found by sending requests), so each result points at the
line in the requests file that defines the request. That is where a reviewer
fixes a false positive or adds an `allowed:` entry.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import __author__, __url__, __version__
from .engine import Result
from .oracle import CANDIDATES, REVIEW
from .requests_file import FAMILIES

if TYPE_CHECKING:
    from .accessmap import Change, Violation

INFO_URI = "https://owasp.org/API-Security/editions/2023/en/0x11-t10/"

# family -> (OWASP API Top 10 2023 id, CWE)
TAXONOMY = {
    "direct": ("API1:2023", "CWE-639"),
    "action": ("API1:2023", "CWE-639"),
    "tenant": ("API1:2023", "CWE-639"),
    "workflow": ("API1:2023", "CWE-639"),
    "chained": ("API1:2023", "CWE-639"),
    "rebinding": ("API1:2023", "CWE-639"),
    "bfla": ("API5:2023", "CWE-285"),
    "mass_assignment": ("API3:2023", "CWE-915"),
    "unlabelled": ("API1:2023", "CWE-285"),
}


def _rule_id(family: str) -> str:
    return f"authz/{family}"


def _line_of(requests_text: str, request_id: str) -> int:
    """1-based line where `id: <request_id>` appears; 1 if not found (mutation
    variants are named `<base>~<kind>`, so fall back to the base request)."""
    for rid in (request_id, request_id.split("~")[0]):
        m = re.search(rf"^\s*-?\s*id:\s*['\"]?{re.escape(rid)}['\"]?\s*$", requests_text, re.M)
        if m:
            return requests_text.count("\n", 0, m.start()) + 1
    return 1


DRIFT_RULE: dict[str, Any] = {
    "id": "authz/drift-widened",
    "name": "access-widened",
    "shortDescription": {"text": "Access widened since the baseline access map"},
    "fullDescription": {"text": "An identity can now do something it was refused in the committed baseline "
                                "map. Either a check was removed, or the map needs updating on purpose."},
    "helpUri": INFO_URI,
    "properties": {"tags": ["security", "API1:2023", "CWE-285", "regression"], "security-severity": "8.1"},
}
POLICY_RULE: dict[str, Any] = {
    "id": "authz/policy-over-exposed",
    "name": "policy-over-exposed",
    "shortDescription": {"text": "Allowed where the access policy says no"},
    "fullDescription": {"text": "The app allowed an identity to do something the team's policy file denies."},
    "helpUri": INFO_URI,
    "properties": {"tags": ["security", "API1:2023", "CWE-285"], "security-severity": "8.1"},
}


def _loc(uri: str, text: str, request_id: str) -> list[dict]:
    return [{"physicalLocation": {"artifactLocation": {"uri": uri},
                                  "region": {"startLine": _line_of(text, request_id)}}}]


def to_sarif(results: list[Result], requests_path: str | Path | None = None,
             include_review: bool = False, changes: list[Change] | None = None,
             violations: list[Violation] | None = None) -> str:
    text = ""
    uri = "requests.yaml"
    if requests_path:
        p = Path(requests_path)
        uri = p.as_posix()
        try:
            text = p.read_text()
        except OSError:
            text = ""

    picked = [r for r in results if r.verdict in CANDIDATES or (include_review and r.verdict in REVIEW)]
    families = sorted({r.family for r in picked})
    rules = []
    for fam in families:
        owasp, cwe = TAXONOMY.get(fam, ("API1:2023", "CWE-285"))
        rules.append({
            "id": _rule_id(fam),
            "name": fam,
            "shortDescription": {"text": f"Broken authorization: {FAMILIES.get(fam, fam)}"},
            "fullDescription": {"text": f"A request replayed as another identity succeeded where it should "
                                        f"have been refused ({owasp}, {cwe})."},
            "helpUri": INFO_URI,
            "properties": {"tags": ["security", owasp, cwe], "security-severity": "8.1"},
        })

    sarif_results: list[dict[str, Any]] = []
    for r in picked:
        confirmed = r.verdict in CANDIDATES
        msg = (f"{r.method} {r.path} replayed as '{r.identity}' gave {r.verdict.value}"
               f" (status {r.status}). {r.detail}")
        if r.canaries_found:
            msg += f" Canaries: {', '.join(r.canaries_found)}."
        sarif_results.append({
            "ruleId": _rule_id(r.family),
            "level": "error" if confirmed else "note",
            "message": {"text": msg},
            "locations": _loc(uri, text, r.request_id),
            "partialFingerprints": {"authzhunt/v1": f"{r.request_id}|{r.identity}|{r.verdict.value}"},
            "properties": {"request_id": r.request_id, "identity": r.identity, "verdict": r.verdict.value,
                           "status": r.status, "reproduce": r.curl},
        })

    wide = [c for c in changes or [] if c.severity in ("high", "medium")]
    if wide:
        rules.append(DRIFT_RULE)
    for c in wide:
        sarif_results.append({
            "ruleId": DRIFT_RULE["id"], "level": "error" if c.severity == "high" else "warning",
            "message": {"text": f"{c.request} as '{c.identity}': {c.before or 'absent'} in the baseline, "
                                f"{c.after} now."},
            "locations": _loc(uri, text, c.request_id),
            "partialFingerprints": {"authzhunt/v1": f"drift|{c.request_id}|{c.identity}|{c.after}"},
            "properties": {"request_id": c.request_id, "identity": c.identity, "before": c.before,
                           "after": c.after},
        })
    over = [v for v in violations or [] if v.kind == "over-exposed"]
    if over:
        rules.append(POLICY_RULE)
    for v in over:
        sarif_results.append({
            "ruleId": POLICY_RULE["id"], "level": "error" if v.severity == "high" else "warning",
            "message": {"text": f"{v.request} as '{v.identity}': the app gave '{v.actual}', the policy "
                                f"({v.rule}) says deny."},
            "locations": _loc(uri, text, v.request_id),
            "partialFingerprints": {"authzhunt/v1": f"policy|{v.request_id}|{v.identity}|{v.actual}"},
            "properties": {"request_id": v.request_id, "identity": v.identity, "actual": v.actual},
        })

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "authzhunt", "version": __version__, "organization": __author__,
                                "informationUri": __url__,
                                "rules": rules}},
            "results": sarif_results,
        }],
    }
    return json.dumps(doc, indent=2)


