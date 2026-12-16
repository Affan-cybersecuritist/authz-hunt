"""Command line: `python -m authzhunt run|seed|import-har ...`."""
from __future__ import annotations

import argparse
import sys

import yaml

from .coverage import build as build_coverage
from .config import DEFAULT_AUTH_HEADERS, ConfigError, load_config
from .engine import Runner
from .oracle import CANDIDATES
from .report import write_reports
from .requests_file import har_to_requests, load_requests
from .seed import seed_files


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="authzhunt", description="Replay requests as other users to find "
                                "broken object- and function-level authorization in apps you run locally.")
    sub = p.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="replay requests and write a report")
    run.add_argument("--config", required=True)
    run.add_argument("--requests", required=True)
    run.add_argument("--out", default="out")

    sd = sub.add_parser("seed", help="create test users' data through the app's API and write a ready config")
    sd.add_argument("--config", required=True, help="base config: base_url and identities")
    sd.add_argument("--recipe", required=True, help="YAML list of seeding steps")
    sd.add_argument("--out", default="out/seeded.config.yaml", help="where to write the filled-in config")

    har = sub.add_parser("import-har", help="turn a HAR export into a requests file to edit")
    har.add_argument("har")
    har.add_argument("--owner", required=True, help="identity that made these requests")
    har.add_argument("--host", required=True, help="host:port to keep, e.g. localhost:3000")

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

    args = p.parse_args(argv)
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
            yaml.safe_dump(data, sys.stdout, sort_keys=False, allow_unicode=True)
            return 0
        if args.cmd == "seed":
            path = seed_files(args.config, args.recipe, args.out)
            print(f"Seeded. Config with tokens, canaries and IDs: {path} (don't commit it)")
            return 0
        cfg = load_config(args.config)
        reqs = load_requests(args.requests, set(cfg.identities))
        results = Runner(cfg).run(reqs)
        j, m = write_reports(results, cfg.name, args.out)
        n = sum(r.verdict in CANDIDATES for r in results)
        print(f"{len(reqs)} requests replayed. {n} candidate findings. Report: {m}  Data: {j}")
        return 2 if n else 0
    except ConfigError as e:
        print(f"config problem: {e}", file=sys.stderr)
        return 1
