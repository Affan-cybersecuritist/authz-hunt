# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""Command line: `authzhunt run|demo|diff|check|map|report|seed|import-har|import-openapi|coverage`.

Exit codes for `run`, `diff` and `check` (so they can gate a CI pipeline):
  0  nothing at or above the --fail-on level
  1  bad config or input
  2  something to stop for: candidate findings, access that widened since the
     baseline map, or access the policy denies
"""
from __future__ import annotations

import argparse
import os
import sys
import webbrowser
from pathlib import Path

import httpx
import yaml

from . import __author__, __version__, signed
from .accessmap import (
    build_map,
    check_policy,
    diff_maps,
    drift_markdown,
    dump_map,
    exposed,
    load_map,
    load_policy,
    policy_markdown,
    suggest_policy,
    widened,
)
from .config import DEFAULT_AUTH_HEADERS, ConfigError, load_config
from .coverage import build as build_coverage
from .engine import Result, Runner
from .openapi import load_spec, openapi_to_requests, render
from .oracle import CANDIDATES, REVIEW, Verdict
from .report import load_results, write_reports
from .requests_file import har_to_requests, load_requests
from .seed import seed_files


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="authzhunt",
        description="Replay requests as other users to find broken object- and function-level "
                    "authorization (OWASP API1/API3/API5) in apps you run locally.")
    p.add_argument("--version", action="version", version=f"authzhunt {__version__} by {__author__}")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="COMMAND")

    run = sub.add_parser("run", help="replay requests as every identity and write reports")
    run.add_argument("--config", required=True, help="target config: base_url, identities, canaries")
    run.add_argument("--requests", required=True, action="append",
                     help="requests file (repeat to combine several)")
    run.add_argument("--out", default="out", help="folder for report.html, report.md, results.json, "
                                                  "results.sarif")
    run.add_argument("--base-url", help="override base_url from the config (must still be a local host)")
    run.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                     help="extra local host name, e.g. a docker compose service; never a public site")
    run.add_argument("--baseline", metavar="MAP", help="committed authz-map.yaml; report and fail on access that "
                                                       "widened since it")
    run.add_argument("--policy", help="policy.yaml saying who may do what; report and fail on access it denies")
    run.add_argument("--write-map", metavar="PATH", help="also save this run's access map here, e.g. to update "
                                                         "the committed baseline on purpose")
    run.add_argument("--fail-on", choices=["candidates", "review", "drift", "never"], default="candidates",
                     help="when to exit with code 2. candidates (default): candidate findings, widened access or "
                          "policy violations; review: also results to check by hand; drift: only widened "
                          "access or policy violations")
    run.add_argument("--open", action="store_true", help="open report.html when done")

    demo = sub.add_parser("demo", help="start the bundled vulnerable API and scan it (needs the demo extra)")
    demo.add_argument("--hardened", action="store_true", help="scan the fixed version; expect 0 findings")
    demo.add_argument("--drift", action="store_true",
                      help="scan the fixed version as the baseline, then the vulnerable one as a new release, "
                           "and show what widened")
    demo.add_argument("--out", default="out/demo")
    demo.add_argument("--open", action="store_true", help="open report.html when done")

    df = sub.add_parser("diff", help="compare two access maps and list access that widened, narrowed or appeared")
    df.add_argument("old", help="baseline authz-map.yaml (e.g. from main)")
    df.add_argument("new", help="authz-map.yaml from the change under review")
    df.add_argument("--out", help="write the Markdown report here instead of printing")
    df.add_argument("--fail-on", choices=["widened", "never"], default="widened")

    ck = sub.add_parser("check", help="compare an access map with a policy file")
    ck.add_argument("map", help="authz-map.yaml from a run")
    ck.add_argument("--policy", required=True, help="policy.yaml")
    ck.add_argument("--out", help="write the Markdown report here instead of printing")
    ck.add_argument("--fail-on", choices=["exposed", "never"], default="exposed")

    mp = sub.add_parser("map", help="build authz-map.yaml from an earlier results.json")
    mp.add_argument("results", help="results.json from an earlier run")
    mp.add_argument("--name", default="target")
    mp.add_argument("--out", help="write here instead of printing")
    mp.add_argument("--suggest-policy", metavar="PATH",
                    help="also write a draft policy.yaml from what the app does today (review every line)")

    rep = sub.add_parser("report", help="rebuild report.html, report.md and results.sarif from results.json")
    rep.add_argument("results", help="results.json from an earlier run")
    rep.add_argument("--name", default="target", help="target name for the report title")
    rep.add_argument("--requests", help="requests file, so SARIF results point at the right lines")
    rep.add_argument("--out", help="output folder (default: next to results.json)")

    sd = sub.add_parser("seed", help="create test users' data through the app's API and write a ready config")
    sd.add_argument("--config", required=True, help="base config: base_url and identities")
    sd.add_argument("--recipe", required=True, help="YAML list of seeding steps")
    sd.add_argument("--out", default="out/seeded.config.yaml", help="where to write the filled-in config")

    har = sub.add_parser("import-har", help="turn a HAR export (browser or Burp) into a requests file")
    har.add_argument("har")
    har.add_argument("--owner", required=True, help="identity that made these requests")
    har.add_argument("--host", required=True, help="host:port to keep, e.g. localhost:3000")
    har.add_argument("--out", help="write here instead of printing")

    oa = sub.add_parser("import-openapi", help="turn an OpenAPI 3 / Swagger 2 spec into a draft requests file")
    oa.add_argument("spec", help="openapi.json or .yaml (e.g. saved from /openapi.json or /api/schema/)")
    oa.add_argument("--owner", required=True, help="identity whose objects the requests use")
    oa.add_argument("--skip", help="regex of paths to leave out, e.g. 'login|logout|health'")
    oa.add_argument("--out", help="write here instead of printing")

    cov = sub.add_parser("coverage", help="merge results from authzhunt, hand testing and other tools into a "
                                          "coverage table")
    cov.add_argument("--app", required=True, help="app name, e.g. myapp")
    cov.add_argument("--version", default="", help="app version you tested, e.g. 0.9.2")
    cov.add_argument("--authzhunt", help="results.json from authzhunt run")
    cov.add_argument("--manual", help="your hand-testing CSV (templates/manual-results.csv)")
    cov.add_argument("--autorize", help="CSV from Autorize's Export button")
    cov.add_argument("--tool", action="append", default=[], metavar="NAME=CSV",
                     help="another tool's results as method,endpoint,result CSV, e.g. hadrian=hadrian.csv")
    cov.add_argument("--out", default="results/private",
                     help="git ignores results/private; copy a table out only once its bugs are fixed")
    return p


def _summary(results: list[Result], n_requests: int, out: Path) -> tuple[int, int]:
    cand = sum(r.verdict in CANDIDATES for r in results)
    review = sum(r.verdict in REVIEW for r in results)
    print(f"{n_requests} requests replayed. {cand} candidate findings, {review} to check by hand.")
    print(f"Report: {out / 'report.html'}  (also report.md, results.json, results.sarif)")
    for line in session_warnings(results):
        print(f"warning: {line}", file=sys.stderr)
    return cand, review


def session_warnings(results: list[Result]) -> list[str]:
    """Spot setups that would hide bugs: an owner who can't do their own request, or a
    test user refused with 401 everywhere (an expired token makes every bug look 'denied')."""
    out: list[str] = []
    failed = sorted({r.identity for r in results if r.verdict is Verdict.BASELINE_FAILED})
    if failed:
        n = sum(r.verdict is Verdict.BASELINE_FAILED for r in results)
        out.append(f"{n} requests were skipped because the owner's own request failed ({', '.join(failed)}). "
                   "Check that identity's token or login block.")
    by_id: dict[str, list[Result]] = {}
    for r in results:
        if r.identity != "anonymous" and r.status is not None and r.verdict is not Verdict.OWNER:
            by_id.setdefault(r.identity, []).append(r)
    for ident, rs in sorted(by_id.items()):
        if len(rs) >= 3 and all(r.status == 401 for r in rs):
            out.append(f"{ident} got 401 on all {len(rs)} requests sent as them. Their session is probably "
                       "invalid, so bugs reachable as them would show as denied.")
    return out


def _step_summary(text: str) -> None:
    """In GitHub Actions, put the Markdown on the run's summary page."""
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(text + "\n")


def _emit(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text, encoding="utf-8")
        print(f"Wrote {out}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.cmd == "coverage":
            tools = {}
            for t in args.tool:
                name, sep, path = t.partition("=")
                if not sep or not name or not path:
                    raise ConfigError(f"--tool needs NAME=CSV, got {t!r}")
                tools[name.strip().lower()] = path
            c, m = build_coverage(args.out, args.app, args.version, authzhunt_json=args.authzhunt,
                                  manual_csv=args.manual, autorize_csv=args.autorize, tool_csvs=tools)
            print(f"Coverage table: {c}  Summary: {m}")
            return 0
        if args.cmd == "import-har":
            data = har_to_requests(args.har, args.owner, args.host, set(DEFAULT_AUTH_HEADERS))
            _emit(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), args.out)
            return 0
        if args.cmd == "import-openapi":
            data, variables = openapi_to_requests(load_spec(args.spec), args.owner, args.skip)
            _emit(render(data, variables, Path(args.spec).name), args.out)
            return 0
        if args.cmd == "seed":
            path = seed_files(args.config, args.recipe, args.out)
            print(f"Seeded. Config with tokens, canaries and IDs: {path} (don't commit it)")
            return 0
        if args.cmd == "diff":
            old, new = load_map(args.old), load_map(args.new)
            diffs = diff_maps(old, new)
            md = signed(drift_markdown(diffs, old.get("target", args.old), new.get("target", args.new)))
            _emit(md, args.out)
            _step_summary(md)
            return 2 if args.fail_on == "widened" and widened(diffs) else 0
        if args.cmd == "check":
            amap = load_map(args.map)
            found = check_policy(amap, load_policy(args.policy))
            md = signed(policy_markdown(found, amap.get("target", args.map)))
            _emit(md, args.out)
            _step_summary(md)
            return 2 if args.fail_on == "exposed" and exposed(found) else 0
        if args.cmd == "map":
            amap = build_map(load_results(args.results), args.name)
            _emit(dump_map(amap), args.out)
            if args.suggest_policy:
                Path(args.suggest_policy).write_text(suggest_policy(amap), encoding="utf-8")
                print(f"Draft policy: {args.suggest_policy} (review every rule before using it)", file=sys.stderr)
            return 0
        if args.cmd == "report":
            results = load_results(args.results)
            out = Path(args.out) if args.out else Path(args.results).parent
            write_reports(results, args.name, out, args.requests)
            print(f"Report: {out / 'report.html'}")
            return 0
        if args.cmd == "demo":
            from .demo import run_demo

            out = Path(args.out)
            if args.drift:
                before, before_name, _ = run_demo(hardened=True)
                results, name, paths = run_demo(hardened=False)
                demo_changes = diff_maps(build_map(before, before_name), build_map(results, name))
                write_reports(results, name, out, paths[0], changes=demo_changes, baseline_name=before_name)
                _summary(results, len({r.request_id for r in results}), out)
                print(f"{len(widened(demo_changes))} accesses widened since the hardened baseline: {out / 'drift.md'}")
            else:
                results, name, paths = run_demo(args.hardened)
                write_reports(results, name, out, paths[0])
                _summary(results, len({r.request_id for r in results}), out)
            if args.open:
                webbrowser.open((out / "report.html").resolve().as_uri())
            return 0

        overrides: dict = {}
        if args.base_url:
            overrides["base_url"] = args.base_url
        if args.allow_host:
            overrides["allowed_hosts"] = args.allow_host
        cfg = load_config(args.config, overrides)
        reqs = [r for path in args.requests for r in load_requests(path, set(cfg.identities))]
        ids = [r.id for r in reqs]
        if len(ids) != len(set(ids)):
            dupes = sorted({i for i in ids if ids.count(i) > 1})
            raise ConfigError(f"request ids repeat across files: {dupes}")
        baseline = load_map(args.baseline) if args.baseline else None
        policy = load_policy(args.policy) if args.policy else None
        runner = Runner(cfg)
        runner.preflight()
        results = runner.run(reqs)
        current = build_map(results, cfg.name)
        changes = diff_maps(baseline, current) if baseline else None
        violations = check_policy(current, policy) if policy else None
        out = Path(args.out)
        write_reports(results, cfg.name, out, args.requests[0], changes=changes, violations=violations,
                      baseline_name=args.baseline or "baseline")
        if args.write_map:
            Path(args.write_map).write_text(dump_map(current), encoding="utf-8")
            print(f"Access map saved to {args.write_map}")
        cand, review = _summary(results, len(reqs), out)
        drift = len(widened(changes or [])) + len(exposed(violations or []))
        if changes is not None:
            print(f"{len(widened(changes))} accesses widened since the baseline (see drift.md)")
            _step_summary(signed(drift_markdown(changes, args.baseline, cfg.name)))
        if violations is not None:
            print(f"{len(exposed(violations))} accesses the policy denies (see policy.md)")
            _step_summary(signed(policy_markdown(violations, cfg.name)))
        if args.open:
            webbrowser.open((out / "report.html").resolve().as_uri())
        if args.fail_on == "never":
            return 0
        if drift:
            return 2
        if args.fail_on == "candidates" and cand:
            return 2
        if args.fail_on == "review" and (cand or review):
            return 2
        return 0
    except ConfigError as e:
        print(f"config problem: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"can't read or write a file: {e}", file=sys.stderr)
        return 1
    except yaml.YAMLError as e:
        where = getattr(e, "problem_mark", None)
        at = f" (line {where.line + 1}, column {where.column + 1})" if where else ""
        print(f"config problem: a YAML file isn't valid{at}: {getattr(e, 'problem', None) or e}", file=sys.stderr)
        return 1
    except httpx.HTTPError as e:
        print(f"network problem talking to the app: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
