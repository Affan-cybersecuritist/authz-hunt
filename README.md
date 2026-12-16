# authzhunt

[![CI](https://github.com/Affan-cybersecuritist/authz-hunt/actions/workflows/ci.yml/badge.svg)](https://github.com/Affan-cybersecuritist/authz-hunt/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)

**Find broken authorization in web APIs by replaying each user's requests as every other user, and proving the leak with data, not status codes.**

Broken object-level authorization (BOLA/IDOR) and broken function-level authorization (BFLA) are #1 and #5 in the [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/). Scanners are bad at them because "can Bob read Alice's invoice?" depends on who owns what, which a scanner can't know. authzhunt asks you for that knowledge once, then tests every request against every identity.

```
$ authzhunt demo
15 requests replayed. 24 candidate findings, 6 to check by hand.
Report: out/demo/report.html  (also report.md, results.json, results.sarif)
```

## Why it's different

Most authorization testers (Burp Autorize, AuthMatrix) judge a replay by its status code or response length. That misleads in both directions: plenty of apps answer `200` with an empty body, or `404` for "not yours". authzhunt uses **canaries** instead.

| Problem | How authzhunt handles it |
|---|---|
| Is a `200` a leak or an empty page? | Each user's private objects hold a unique canary string. A response that contains another user's canary is a leak, with proof attached. |
| Did Bob's `DELETE` really delete Alice's note? | A `verify` check looks at the object as its owner afterwards; a `reset` step puts it back before the next identity. |
| An expired session looks "secure" | The owner's own request runs first. If it fails, the result is `BASELINE_FAILED`, not "denied". |
| GraphQL says no with `200` + `errors` | Treated as a refusal; queries count as reads and mutations as state changes. |
| Writing tests for 80 endpoints | `import-openapi` drafts them from the API spec; `import-har` from a Burp or browser capture. |
| Recording one user is enough? | Mutations turn one request into attacks: ID swaps, owner-field rebinding, mass assignment, IDs harvested from another endpoint. |
| Fitting into a pipeline | SARIF for GitHub code scanning, `--fail-on` exit codes, a Docker image. |
| Pointing it at the wrong site | Requests go only to localhost, private IPs and local names (Docker services, `*.local`, `*.internal`). Public hosts are refused, even with an override. |

## Quick start

```bash
pip install "authzhunt[demo] @ git+https://github.com/Affan-cybersecuritist/authz-hunt"
authzhunt demo --open          # scans a bundled API with 11 planted bugs and opens the report
authzhunt demo --hardened      # same API with the bugs fixed: 0 candidate findings
```

Or with Docker:

```bash
docker build -t authzhunt .
docker run --rm -v "$PWD/out:/work/out" authzhunt demo --out out/demo
docker compose up --build --abort-on-container-exit scan   # scanner and API in separate containers
```

## Testing your own app

Run the app locally (most open-source apps ship a `docker compose` file), create two or more test users, and then:

```bash
# 1. Draft requests from the API spec (or from a HAR capture with import-har)
authzhunt import-openapi openapi.json --owner alice --skip "login|logout|health" --out requests.yaml

# 2. Log the test users in and seed canaries through the app's own API (or write the config by hand)
authzhunt seed --config base.yaml --recipe recipe.yaml --out out/seeded.config.yaml

# 3. Replay every request as every identity
authzhunt run --config out/seeded.config.yaml --requests requests.yaml --out out/run --open
```

A config names the users and their canaries:

```yaml
name: my-app
base_url: http://localhost:8000
identities:
  alice: {tenant: org1, role: user,  headers: {Authorization: "Bearer ..."}}
  bob:   {tenant: org1, role: user,  headers: {Authorization: "Bearer ..."}}
  carol: {tenant: org2, role: user,  headers: {Authorization: "Bearer ..."}}
canaries:
  - {value: CANARY-alice-invoice-7f3a, owner: alice}
  - {value: CANARY-carol-contact-91bd, owner: carol}
variables:
  invoice_id: "42"
```

A request says what one user legitimately did; authzhunt tries it as everyone else:

```yaml
requests:
  - id: delete-invoice
    owner: alice
    method: DELETE
    path: /api/invoices/{invoice_id}
    family: action
    verify: {method: GET, path: /api/invoices/{invoice_id}, as: alice, expect_status: 404}
    reset: [{method: POST, path: /api/test/reset}]
```

Candidates are leads, not findings. Reproduce each one by hand (the report gives a `curl` line, with tokens replaced by placeholders) before calling it a bug. The [walkthrough](docs/walkthrough.md) goes through all of this step by step on the demo API.

## Output

Every run writes four files:

- **`report.html`**: a single self-contained page with a request × identity matrix, filters, and each candidate with its evidence and a copyable reproduce command. It loads nothing from the network, escapes every value from the target, and carries a hash-based Content-Security-Policy.
- **`results.sarif`**: SARIF 2.1.0, tagged with OWASP API Top 10 and CWE ids; each result points at the request's line in your requests file.
- **`report.md`** and **`results.json`**: for pull requests and scripts. `authzhunt report results.json` rebuilds the others.

Exit codes for `run`: `0` clean, `1` bad input, `2` candidates found (`--fail-on review` also fails on results to check by hand; `--fail-on never` always exits 0).

## How it works

```mermaid
flowchart LR
    A[OpenAPI spec / HAR / YAML] --> B[Requests]
    S[Seeding recipe] --> C[Config: identities, canaries, IDs]
    B --> M[Mutations: ID swap, rebind, mass assign]
    M --> R[Replay engine]
    C --> R
    R -->|owner first, then every other identity| APP[(Your app on localhost)]
    APP --> O{Oracle}
    O -->|foreign canary| L[LEAK]
    O -->|verify check holds| V[VULNERABLE_ACTION]
    O -->|3xx/4xx| D[DENIED]
    O -->|2xx, no canary| K[Check by hand]
    L & V & D & K --> REP[HTML, SARIF, Markdown, JSON]
```

More detail in [docs/architecture.md](docs/architecture.md). Test cases follow the six BOLA families from *Broken Object Level Authorization in the Wild* (APIsec Research Labs, 2026): direct reference, action-level, tenant isolation, workflow context, chained disclosure and object rebinding, plus BFLA and mass assignment.

## Commands

| Command | What it does |
|---|---|
| `authzhunt run` | Replay requests as every identity and write the reports |
| `authzhunt demo` | Start the bundled vulnerable API and scan it |
| `authzhunt import-openapi` | Draft a requests file from an OpenAPI 3 / Swagger 2 spec |
| `authzhunt import-har` | Turn a Burp or browser HAR export into a requests file |
| `authzhunt seed` | Log test users in and create canary-marked data through the app's API |
| `authzhunt coverage` | Merge authzhunt, Autorize, other tools and hand-testing results into one table per BOLA family |
| `authzhunt report` | Rebuild HTML, Markdown and SARIF from `results.json` |

## Project layout

```
authzhunt/            the tool: config, requests, mutations, engine, oracle, reports, importers, CLI
authzhunt/testbed.py  deliberately vulnerable demo API (11 known bugs) and its hardened twin
authzhunt/examples/   config, requests, seeding recipe and mutation examples for the demo API
docs/                 architecture, a beginner walkthrough, and a filled-in threat model
templates/            threat model, finding report, disclosure log, coverage and hand-testing sheets
tests/                unit and end-to-end tests (the demo API is the ground truth)
```

## Development

```bash
pip install -e ".[dev]"
pytest --cov          # 97 tests, about 94% line coverage
ruff check . && mypy authzhunt
```

CI runs lint, type checks, tests on Python 3.10 to 3.13, the demo end to end, a package build and a Docker build. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Responsible use

authzhunt is for apps you run yourself or are authorized to test. It refuses non-local hosts by design; please don't patch that out. If you find a bug in someone else's software with it, report it privately to the maintainers first (see [templates/disclosure-log.md](templates/disclosure-log.md)). To report a security problem in authzhunt itself, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 Mohamed Affan
