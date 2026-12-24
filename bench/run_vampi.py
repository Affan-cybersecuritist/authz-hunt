# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""Score authzhunt against VAmPI, an API built by someone else to measure API security tools.

VAmPI ships a switch: vulnerable=1 plants its bugs, vulnerable=0 fixes them. That gives
an outside ground truth for both missed bugs (false negatives) and false alarms (false
positives), which a demo app written alongside the tool can't give.

    docker run -d -p 5001:5000 -e vulnerable=1 erev0s/vampi
    docker run -d -p 5002:5000 -e vulnerable=0 erev0s/vampi
    python bench/run_vampi.py            # writes bench/vampi/RESULTS.md

Only talks to localhost.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import httpx
import yaml

from authzhunt import __version__
from authzhunt.accessmap import build_map, check_policy, diff_maps, exposed, load_policy, widened
from authzhunt.config import check_host_allowed, load_config
from authzhunt.engine import Result, Runner
from authzhunt.oracle import CANDIDATES, Verdict
from authzhunt.requests_file import load_requests

HERE = Path(__file__).resolve().parent / "vampi"
PASSWORDS = {"name1": ("pass1", "bench-name1-CANARY-pw-7c1e"),
             "name2": ("pass2", "bench-name2-CANARY-pw-3b9d"),
             "admin": ("pass1", "bench-admin-CANARY-pw-a52f")}
BOOKS = {"name1": ("bench-name1-book", "CANARY-book-name1-41f0"),
         "name2": ("bench-name2-book", "CANARY-book-name2-88c2")}


def prepare(base: str) -> None:
    """Reset VAmPI's database and plant the passwords and books the config expects."""
    check_host_allowed(base, {"127.0.0.1", "localhost"})
    with httpx.Client(base_url=base, timeout=15) as c:
        c.get("/createdb").raise_for_status()
        for user, (old, new) in PASSWORDS.items():
            tok = c.post("/users/v1/login", json={"username": user, "password": old}).json()["auth_token"]
            auth = {"Authorization": f"Bearer {tok}"}
            c.put(f"/users/v1/{user}/password", json={"password": new}, headers=auth).raise_for_status()
            if user in BOOKS:
                title, secret = BOOKS[user]
                c.post("/books/v1", json={"book_title": title, "secret": secret}, headers=auth).raise_for_status()
        c.post("/users/v1/register", json={"username": "bench-victim", "password": "bench-victim-pass",
                                           "email": "victim@authzhunt.test"}).raise_for_status()


def scan(base: str) -> list[Result]:
    cfg = load_config(HERE / "config.yaml", {"base_url": base})
    reqs = load_requests(HERE / "requests.yaml", set(cfg.identities))
    return Runner(cfg).run(reqs)


def score(results: list[Result], expected: set[str]) -> dict:
    rows = [r for r in results if r.verdict is not Verdict.OWNER]
    flagged = {f"{r.request_id}:{r.identity}" for r in rows if r.verdict in CANDIDATES}
    seen = {f"{r.request_id}:{r.identity}" for r in rows}
    tp, fp, fn = flagged & expected, flagged - expected, expected - flagged
    return {"tp": sorted(tp), "fp": sorted(fp), "fn": sorted(fn), "tn": len(seen - flagged - expected),
            "unseen": sorted(expected - seen)}


def naive(results: list[Result], expected: set[str]) -> dict:
    """What a status-code-only check (the usual 'did the other user get a 2xx?') would report."""
    rows = [r for r in results if r.verdict is not Verdict.OWNER and r.status is not None]
    flagged = {f"{r.request_id}:{r.identity}" for r in rows if 200 <= r.status < 300}
    return {"tp": sorted(flagged & expected), "fp": sorted(flagged - expected), "fn": sorted(expected - flagged)}


def pct(a: int, b: int) -> str:
    return "n/a" if b == 0 else f"{100 * a / b:.0f}%"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--vulnerable", default="http://127.0.0.1:5001")
    ap.add_argument("--secure", default="http://127.0.0.1:5002")
    ap.add_argument("--out", default=str(HERE / "RESULTS.md"))
    args = ap.parse_args(argv)

    truth = yaml.safe_load((HERE / "expected.yaml").read_text())
    policy = load_policy(HERE / "policy.yaml")
    runs, maps, scores, naives = {}, {}, {}, {}
    for mode, base in (("vulnerable", args.vulnerable), ("secure", args.secure)):
        try:
            prepare(base)
        except httpx.HTTPError as e:
            print(f"Can't set up VAmPI ({mode}) at {base}: {type(e).__name__}. Start it first:\n"
                  "  docker run -d -p 5001:5000 -e vulnerable=1 erev0s/vampi\n"
                  "  docker run -d -p 5002:5000 -e vulnerable=0 erev0s/vampi", file=sys.stderr)
            return 1
        runs[mode] = scan(base)
        maps[mode] = build_map(runs[mode], f"VAmPI ({mode})")
        scores[mode] = score(runs[mode], set(truth[mode]))
        naives[mode] = naive(runs[mode], set(truth[mode]))

    drift = widened(diff_maps(maps["secure"], maps["vulnerable"]))
    lines = [
        "# authzhunt on VAmPI",
        "",
        f"authzhunt {__version__} against [VAmPI](https://github.com/erev0s/VAmPI), an API written by someone "
        "else to measure API security tools, in its vulnerable and its fixed mode. Generated by "
        "`python bench/run_vampi.py`; rerun it to check these numbers.",
        "",
        "Read these numbers for what they are: four documented bugs and 22 request and identity pairs, "
        "with a requests file written for this app. They show the tool works on an app it was not built "
        "around and does not mistake an accepted request for a granted one. They are not a large-scale "
        "accuracy claim.",
        "",
        "| Mode | Bugs present | Found | Missed | False alarms | Correctly quiet | Precision | Recall |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for mode, s in scores.items():
        tp, fp, fn = len(s["tp"]), len(s["fp"]), len(s["fn"])
        lines.append(f"| {mode} | {tp + fn} | {tp} | {fn} | {fp} | {s['tn']} | {pct(tp, tp + fp)} | "
                     f"{pct(tp, tp + fn)} |")
    lines += ["", "### Compared with a status-code-only check", "",
              "Flagging every non-owner request that gets a 2xx answer, which is how many quick authorization "
              "checks work, on the same requests:", "",
              "| Mode | Found | Missed | False alarms |", "|---|---|---|---|"]
    for mode, s in naives.items():
        lines.append(f"| {mode} | {len(s['tp'])} | {len(s['fn'])} | {len(s['fp'])} |")
    lines += ["", "The false alarms are requests the server accepts without granting anything: in fixed mode, "
              "VAmPI answers 204 when another user changes a password (it changes their own instead) and 200 "
              "when anyone registers with `admin: true` (it ignores the field). authzhunt checks the effect, "
              "so it marks those ACCEPTED_NO_EFFECT instead of raising them.", ""]
    lines += ["## VAmPI's documented authorization bugs", "",
              "| Bug (VAmPI's name) | Request | Vulnerable mode | Fixed mode |", "|---|---|---|---|"]
    for rid, name in truth["documented"].items():
        cells = []
        for mode in ("vulnerable", "secure"):
            hits = [x.split(":")[1] for x in scores[mode]["tp"] if x.startswith(rid + ":")]
            cells.append(("found as " + ", ".join(hits)) if hits else "not flagged")
        lines.append(f"| {name} | `{rid}` | {cells[0]} | {cells[1]} |")
    lines += ["", "Out of scope (not authorization bugs): SQL injection, user and password enumeration, ReDoS, "
              "rate limiting, weak JWT signing key.", "",
              "## Regression gate", "",
              f"Treating the fixed mode as the committed baseline and the vulnerable mode as a new release, "
              f"`--baseline` flags **{len(drift)}** widened accesses.", "",
              "## Policy check", ""]
    for mode in ("vulnerable", "secure"):
        lines.append(f"- {mode}: {len(exposed(check_policy(maps[mode], policy)))} accesses that "
                     "`bench/vampi/policy.yaml` denies")
    lines += ["", "## Every miss and false alarm", ""]
    any_issue = False
    label = {"fn": "missed", "fp": "false alarm", "unseen": "not tested"}
    for mode, s in scores.items():
        for kind in ("fn", "fp", "unseen"):
            for item in s[kind]:
                any_issue = True
                lines.append(f"- {mode}: {item} ({label[kind]})")
    if not any_issue:
        lines.append("None.")
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    bad = any(scores[m]["fn"] or scores[m]["fp"] for m in scores)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
