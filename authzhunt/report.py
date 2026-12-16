# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""Write results as JSON (for scripts) and Markdown (for people)."""
from __future__ import annotations

import json
from collections import OrderedDict
from dataclasses import asdict
from pathlib import Path

from . import signed
from .accessmap import Change, Violation, build_map, drift_markdown, dump_map, policy_markdown
from .engine import Result
from .html_report import to_html
from .oracle import CANDIDATES, REVIEW, Verdict
from .requests_file import FAMILIES
from .sarif import to_sarif

SHORT = {
    Verdict.LEAK: "LEAK",
    Verdict.VULNERABLE_ACTION: "ACTION",
    Verdict.ACCEPTED_NO_EFFECT: "2xx-noop",
    Verdict.ACCEPTED_UNVERIFIED: "2xx?",
    Verdict.ALLOWED_NO_LEAK: "2xx",
    Verdict.DENIED: "denied",
    Verdict.EXPECTED_ALLOWED: "allowed",
    Verdict.ERROR: "ERROR",
    Verdict.BASELINE_FAILED: "BASELINE?",
    Verdict.VERIFY_INVALID: "VERIFY?",
    Verdict.OWNER: "owner",
}


def to_json(results: list[Result]) -> str:
    rows = []
    for r in results:
        d = asdict(r)
        d["verdict"] = r.verdict.value
        rows.append(d)
    return json.dumps(rows, indent=2)


def to_markdown(results: list[Result], target: str) -> str:
    identities = list(OrderedDict.fromkeys(r.identity for r in results))
    by_req: OrderedDict[str, dict[str, Result]] = OrderedDict()
    for r in results:
        by_req.setdefault(r.request_id, {})[r.identity] = r

    candidates = [r for r in results if r.verdict in CANDIDATES]
    review = [r for r in results if r.verdict in REVIEW]

    lines = [f"# Authorization replay: {target}", ""]
    lines.append(f"{len(by_req)} requests replayed as {len(identities)} identities. "
                 f"{len(candidates)} candidate findings, {len(review)} results to look at by hand.")
    lines += ["", "Candidates are leads, not findings. Confirm each one by hand in Burp before you call it a bug.", ""]

    lines += ["## Matrix", "", "| Request | Family | " + " | ".join(identities) + " |",
              "|---|---|" + "---|" * len(identities)]
    for rid, cells in by_req.items():
        any_r = next(iter(cells.values()))
        row = [f"`{any_r.method} {any_r.path}` ({rid})", any_r.family]
        for ident in identities:
            c = cells.get(ident)
            row.append("·" if c is None else SHORT[c.verdict] + (f" {c.status}" if c.status else ""))
        lines.append("| " + " | ".join(row) + " |")

    lines += ["", "Key: LEAK = response holds another user's canary; ACTION = verify check shows the change "
              "happened; 2xx? = state change accepted, not verified; 2xx = read allowed without a foreign "
              "canary; BASELINE? = the owner's own request failed; VERIFY? = verify check holds before the attack; "
              "· = not tried for this request.",
              ""]

    lines += ["## Candidate findings", ""]
    if not candidates:
        lines.append("None.")
    for r in candidates:
        lines += [f"### {r.request_id} as {r.identity}: {r.verdict.value}",
                  f"- Request: `{r.method} {r.path}` (family: {FAMILIES.get(r.family, r.family)})",
                  f"- Status: {r.status}",
                  f"- Why: {r.detail}" + (f" (canaries: {', '.join(r.canaries_found)})" if r.canaries_found else ""),
                  f"- Reproduce: `{r.curl}`", ""]

    lines += ["## Look at by hand", ""]
    if not review:
        lines.append("Nothing.")
    for r in review:
        lines.append(f"- {r.request_id} as {r.identity}: {r.verdict.value} {r.status or ''}. {r.detail}".rstrip())

    owner_notes = [r for r in results if r.verdict is Verdict.OWNER and r.detail and "not sent" not in r.detail]
    if owner_notes:
        lines += ["", "## Blind spots", ""]
        lines += [f"- {r.request_id}: {r.detail}" for r in owner_notes]
    return "\n".join(lines) + "\n"


def load_results(path: str | Path) -> list[Result]:
    """Read results.json back, e.g. to rebuild the HTML report or SARIF."""
    rows = json.loads(Path(path).read_text())
    out = []
    for row in rows:
        row = dict(row)
        row["verdict"] = Verdict(row["verdict"])
        out.append(Result(**row))
    return out


def write_reports(results: list[Result], target: str, out_dir: str | Path,
                  requests_path: str | Path | None = None, changes: list[Change] | None = None,
                  violations: list[Violation] | None = None, baseline_name: str = "baseline") -> tuple[Path, Path]:
    """Write results.json, report.md, report.html, results.sarif and authz-map.yaml,
    plus drift.md / policy.md when a baseline or policy was compared.
    Returns (results.json, report.md) for scripts that read them."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    j, m = out / "results.json", out / "report.md"
    j.write_text(to_json(results), encoding="utf-8")
    m.write_text(signed(to_markdown(results, target)), encoding="utf-8")
    (out / "report.html").write_text(to_html(results, target, changes=changes, violations=violations),
                                     encoding="utf-8")
    (out / "results.sarif").write_text(to_sarif(results, requests_path, changes=changes, violations=violations),
                                       encoding="utf-8")
    (out / "authz-map.yaml").write_text(dump_map(build_map(results, target)), encoding="utf-8")
    if changes is not None:
        (out / "drift.md").write_text(signed(drift_markdown(changes, baseline_name, target)), encoding="utf-8")
    if violations is not None:
        (out / "policy.md").write_text(signed(policy_markdown(violations, target)), encoding="utf-8")
    return j, m
