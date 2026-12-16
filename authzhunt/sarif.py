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

from . import __version__
from .engine import Result
from .oracle import CANDIDATES, REVIEW
from .requests_file import FAMILIES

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


def to_sarif(results: list[Result], requests_path: str | Path | None = None,
             include_review: bool = False) -> str:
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

    sarif_results = []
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
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": {"startLine": _line_of(text, r.request_id)},
            }}],
            "partialFingerprints": {"authzhunt/v1": f"{r.request_id}|{r.identity}|{r.verdict.value}"},
            "properties": {"request_id": r.request_id, "identity": r.identity, "verdict": r.verdict.value,
                           "status": r.status, "reproduce": r.curl},
        })

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "authzhunt", "version": __version__,
                                "informationUri": "https://github.com/Affan-cybersecuritist/authz-hunt",
                                "rules": rules}},
            "results": sarif_results,
        }],
    }
    return json.dumps(doc, indent=2)


