# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""A single-file HTML report: open it in any browser, attach it to a ticket.

Everything in it comes from the target app (paths, status lines, details), so
every value is HTML-escaped. The page loads nothing from the network and runs
one small inline script for the filter buttons and copy buttons.
"""
from __future__ import annotations

import base64
import hashlib
import html
from collections import OrderedDict
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from . import __author__, __url__, __version__
from .engine import Result
from .oracle import CANDIDATES, REVIEW, Verdict
from .requests_file import FAMILIES

if TYPE_CHECKING:
    from .accessmap import Change, Violation

# verdict -> (short label, css class)
CELL = {
    Verdict.LEAK: ("LEAK", "bad"),
    Verdict.VULNERABLE_ACTION: ("ACTION", "bad"),
    Verdict.ACCEPTED_NO_EFFECT: ("2xx no effect", "look"),
    Verdict.ACCEPTED_UNVERIFIED: ("2xx unverified", "look"),
    Verdict.ALLOWED_NO_LEAK: ("2xx", "look"),
    Verdict.DENIED: ("denied", "ok"),
    Verdict.EXPECTED_ALLOWED: ("allowed", "ok"),
    Verdict.ERROR: ("error", "look"),
    Verdict.BASELINE_FAILED: ("baseline failed", "look"),
    Verdict.VERIFY_INVALID: ("verify invalid", "look"),
    Verdict.OWNER: ("owner", "owner"),
}

CSS = """
:root{--bg:#fff;--fg:#1b1f24;--muted:#59636e;--line:#d1d9e0;--card:#f6f8fa;
--bad:#cf222e;--bad-bg:#ffebe9;--look:#9a6700;--look-bg:#fff8c5;--ok:#1a7f37;--ok-bg:#dafbe1}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;--line:#30363d;
--card:#151b23;--bad:#ff7b72;--bad-bg:#3c1618;--look:#d29922;--look-bg:#2e2410;--ok:#3fb950;--ok-bg:#12261e}}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;
background:var(--bg);color:var(--fg)}main{max-width:1200px;margin:0 auto;padding:24px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:32px 0 12px}.muted{color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:20px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.card b{display:block;font-size:26px}.card.bad b{color:var(--bad)}.card.look b{color:var(--look)}
.note{border-left:3px solid var(--look);background:var(--card);padding:8px 12px;border-radius:4px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid var(--line);
padding:6px 8px;text-align:left;vertical-align:top}th{background:var(--card);position:sticky;top:0}
td.c{text-align:center;white-space:nowrap}.bad{background:var(--bad-bg);color:var(--bad);font-weight:600}
.look{background:var(--look-bg);color:var(--look)}.ok{background:var(--ok-bg);color:var(--ok)}
.owner{color:var(--muted)}code{font:12px ui-monospace,SFMono-Regular,Consolas,monospace}
.wrap{overflow-x:auto}.filters button{font:inherit;border:1px solid var(--line);background:var(--card);
color:var(--fg);border-radius:6px;padding:4px 10px;margin-right:6px;cursor:pointer}
.filters button.on{border-color:var(--fg)}details{border:1px solid var(--line);border-radius:8px;
padding:10px 14px;margin:10px 0}summary{cursor:pointer;font-weight:600}
pre{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:10px;overflow-x:auto;
white-space:pre-wrap;word-break:break-all}.copy{float:right;font-size:12px}
.tag{display:inline-block;border-radius:10px;padding:0 8px;font-size:12px;margin-left:6px}
footer{margin-top:40px;font-size:12px}
"""

JS = """
document.querySelectorAll('.filters button').forEach(b=>b.addEventListener('click',()=>{
document.querySelectorAll('.filters button').forEach(x=>x.classList.remove('on'));b.classList.add('on');
const f=b.dataset.f;document.querySelectorAll('tr[data-kind]').forEach(r=>{
r.hidden=!(f==='all'||r.dataset.kind.split(' ').includes(f))})}));
document.querySelectorAll('button.copy').forEach(b=>b.addEventListener('click',()=>{
navigator.clipboard.writeText(b.nextElementSibling.textContent).then(()=>{b.textContent='Copied';
setTimeout(()=>b.textContent='Copy',1500)})}));
"""


def _sha(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


# Only the exact inline style and script above may run; nothing loads from the network.
CSP = f"default-src 'none'; style-src {_sha(CSS)}; script-src {_sha(JS)}"


def e(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _drift_html(changes: list[Change]) -> list[str]:
    sev_css = {"high": "bad", "medium": "bad", "review": "look", "info": "ok"}
    out = ["<h2>Changes since the baseline map</h2>"]
    if not changes:
        return [*out, "<p>No change in who can do what.</p>"]
    out.append("<div class=wrap><table><thead><tr><th>Request</th><th>Identity</th><th>Before</th><th>After</th>"
               "<th>Change</th></tr></thead><tbody>")
    for c in changes:
        out.append(f"<tr><td><code>{e(c.request)}</code><div class=muted>{e(c.request_id)}</div></td>"
                   f"<td>{e(c.identity)}</td><td>{e(c.before or '-')}</td><td>{e(c.after or '-')}</td>"
                   f"<td class='c {sev_css[c.severity]}'>{e(c.kind)} ({e(c.severity)})</td></tr>")
    return [*out, "</tbody></table></div>"]


def _policy_html(violations: list[Violation]) -> list[str]:
    sev_css = {"high": "bad", "medium": "bad", "review": "look", "info": "ok"}
    out = ["<h2>Policy check</h2>"]
    if not violations:
        return [*out, "<p>The app did exactly what the policy says.</p>"]
    out.append("<div class=wrap><table><thead><tr><th>Request</th><th>Identity</th><th>Policy</th><th>App did</th>"
               "<th>Result</th><th>Decided by</th></tr></thead><tbody>")
    for v in violations:
        out.append(f"<tr><td><code>{e(v.request)}</code><div class=muted>{e(v.request_id)}</div></td>"
                   f"<td>{e(v.identity)}</td><td>{e(v.expected)}</td><td>{e(v.actual)}</td>"
                   f"<td class='c {sev_css[v.severity]}'>{e(v.kind)} ({e(v.severity)})</td><td>{e(v.rule)}</td></tr>")
    return [*out, "</tbody></table></div>"]


def to_html(results: list[Result], target: str, generated: datetime | None = None,
            changes: list[Change] | None = None, violations: list[Violation] | None = None) -> str:
    generated = generated or datetime.now(timezone.utc)
    identities = list(OrderedDict.fromkeys(r.identity for r in results))
    by_req: OrderedDict[str, dict[str, Result]] = OrderedDict()
    for r in results:
        by_req.setdefault(r.request_id, {})[r.identity] = r
    candidates = [r for r in results if r.verdict in CANDIDATES]
    review = [r for r in results if r.verdict in REVIEW]
    denied = sum(r.verdict is Verdict.DENIED for r in results)

    out: list[str] = [
        "<!doctype html><html lang=en><head><meta charset=utf-8>",
        "<meta name=viewport content='width=device-width,initial-scale=1'>",
        f"<meta http-equiv=Content-Security-Policy content=\"{CSP}\">",
        f"<title>authzhunt report: {e(target)}</title><style>{CSS}</style></head><body><main>",
        f"<h1>Authorization replay: {e(target)}</h1>",
        f"<div class=muted>Generated {e(generated.strftime('%Y-%m-%d %H:%M UTC'))} by authzhunt {e(__version__)}"
        "</div>",
        "<div class=cards>",
        f"<div class=card><b>{len(by_req)}</b>requests replayed</div>",
        f"<div class=card><b>{len(identities)}</b>identities</div>",
        f"<div class='card bad'><b>{len(candidates)}</b>candidate findings</div>",
        f"<div class='card look'><b>{len(review)}</b>to check by hand</div>",
        f"<div class=card><b>{denied}</b>correctly denied</div>",
        "</div>",
        "<p class=note>Candidates are leads, not findings. Reproduce each one by hand (for example in Burp "
        "Repeater) before you call it a bug.</p>",
    ]
    if changes is not None:
        out += _drift_html(changes)
    if violations is not None:
        out += _policy_html(violations)
    out += [
        "<h2>Matrix</h2>",
        "<div class=filters><button class=on data-f=all>All requests</button>"
        "<button data-f=bad>With candidates</button><button data-f=look>Needs a look</button></div>",
        "<div class=wrap><table><thead><tr><th>Request</th><th>Family</th>",
    ]
    out += [f"<th>{e(i)}</th>" for i in identities]
    out.append("</tr></thead><tbody>")
    for rid, cells in by_req.items():
        first = next(iter(cells.values()))
        kinds = {CELL[c.verdict][1] for c in cells.values()} & {"bad", "look"}
        label = f"{first.method} {first.path}" + (f" ({first.operation})" if first.operation else "")
        out.append(f"<tr data-kind='{' '.join(sorted(kinds)) or 'none'}'><td><code>{e(label)}</code>"
                   f"<div class=muted>{e(rid)}</div></td>"
                   f"<td title='{e(FAMILIES.get(first.family, first.family))}'>{e(first.family)}</td>")
        for ident in identities:
            c = cells.get(ident)
            if c is None:
                out.append("<td class=c title='not tried for this request'>&middot;</td>")
                continue
            text, css = CELL[c.verdict]
            status = f" {c.status}" if c.status else ""
            out.append(f"<td class='c {css}' title='{e(c.detail)}'>{e(text)}{e(status)}</td>")
        out.append("</tr>")
    out.append("</tbody></table></div>")
    out.append("<p class=muted>LEAK: the response holds a canary this identity must not see. ACTION: the verify "
               "check shows the change happened. 2xx: allowed, but no foreign canary, so look by hand. "
               "Hover a cell for the reason.</p>")

    out.append(f"<h2>Candidate findings ({len(candidates)})</h2>")
    if not candidates:
        out.append("<p>None.</p>")
    for r in candidates:
        canaries = f" Canaries found: {', '.join(r.canaries_found)}." if r.canaries_found else ""
        out += [
            "<details open>",
            f"<summary>{e(r.request_id)} as {e(r.identity)}<span class='tag bad'>{e(r.verdict.value)}</span>"
            f"</summary>",
            f"<p><code>{e(r.method)} {e(r.path)}</code> &middot; family: {e(FAMILIES.get(r.family, r.family))}"
            f" &middot; status {e(r.status)}</p>",
            f"<p>{e(r.detail)}{e(canaries)}</p>",
            "<div><button class=copy>Copy</button>",
            f"<pre>{e(r.curl)}</pre></div>",
            "</details>",
        ]

    out.append(f"<h2>Check by hand ({len(review)})</h2>")
    if not review:
        out.append("<p>Nothing.</p>")
    else:
        out.append("<table><thead><tr><th>Request</th><th>Identity</th><th>Result</th><th>Why</th></tr></thead>"
                   "<tbody>")
        for r in review:
            out.append(f"<tr><td>{e(r.request_id)}</td><td>{e(r.identity)}</td>"
                       f"<td>{e(CELL[r.verdict][0])} {e(r.status or '')}</td><td>{e(r.detail)}</td></tr>")
        out.append("</tbody></table>")

    blind = [r for r in results if r.verdict is Verdict.OWNER and r.detail and "not sent" not in r.detail]
    if blind:
        out.append("<h2>Blind spots</h2><ul>")
        out += [f"<li>{e(r.request_id)}: {e(r.detail)}</li>" for r in blind]
        out.append("</ul>")

    out.append("<footer class=muted>Identity tokens are never written to this report; reproduce commands use "
               f"placeholders.<br>authzhunt {e(__version__)} by {e(__author__)} · "
               f"<a href=\"{e(__url__)}\">{e(__url__)}</a></footer>")
    out.append(f"</main><script>{JS}</script></body></html>")
    return "\n".join(out) + "\n"
