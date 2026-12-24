# authzhunt

[![CI](https://github.com/Affan-cybersecuritist/authz-hunt/actions/workflows/ci.yml/badge.svg)](https://github.com/Affan-cybersecuritist/authz-hunt/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)

**Authorization regression testing for web APIs. authzhunt learns who can do what in your app, saves it as an access map your team reviews like code, and fails the pull request that quietly gives someone access they didn't have.**

Broken object-level authorization (BOLA/IDOR) and broken function-level authorization (BFLA) are #1 and #5 in the [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/). They are rarely written on purpose. They creep in when someone refactors a handler, adds an endpoint or changes a query, and nobody notices that Bob can now read Alice's invoice. Pentests catch them once a year; scanners can't catch them at all, because "should Bob see this?" depends on who owns what.

authzhunt does three things:

1. **Find:** replays each user's requests as every other user and proves a leak with planted data (canaries), not status codes.
2. **Record:** writes `authz-map.yaml`, a reviewable map of which identity could do what on every request.
3. **Gate:** on every change, compares the new map with the committed one (and, if you have one, with a `policy.yaml` that says who *should* have access) and fails the build on any access that widened.

```
$ authzhunt demo --drift
15 requests replayed. 24 candidate findings, 6 to check by hand.
Report: out/demo/report.html  (also report.md, results.json, results.sarif)
22 accesses widened since the hardened baseline: out/demo/drift.md
```

```
| Request                                  | Identity | Before | After | Severity |
|------------------------------------------|----------|--------|-------|----------|
| `GET /api/admin/users` (admin-user-list) | alice    | deny   | leak  | high     |
| `DELETE /api/notes/{alice_note}`         | bob      | deny   | write | high     |
```

## Where it fits

authzhunt is a pre-release test. It runs in CI or on a laptop against a local copy of the app with test users, the same place unit tests run. It is not a firewall or a runtime protection layer: it never sits in front of production traffic and refuses to send requests to public hosts.

| | Finds a bug today | Keeps a reviewable record of access | Fails the PR that widens access | Proof beyond status codes | Runs headless in CI |
|---|:-:|:-:|:-:|:-:|:-:|
| Burp Autorize | yes | no | no | no | no |
| Burp AuthMatrix | yes | expected access, saved inside Burp | no | no | no |
| Spec-driven API authz testers | yes | no | no | some | yes |
| **authzhunt** | yes | **`authz-map.yaml`** | **`--baseline`, `--policy`** | **canaries + verify checks** | yes |

## How it decides

Most authorization testers (Burp Autorize, AuthMatrix) judge a replay by its status code or response length. That misleads in both directions: plenty of apps answer `200` with an empty body, or `404` for "not yours". authzhunt uses **canaries** instead.

| Problem | How authzhunt handles it |
|---|---|
| Is a `200` a leak or an empty page? | Each user's private objects hold a unique canary string. A response that contains another user's canary is a leak, with proof attached. |
| Did Bob's `DELETE` really delete Alice's note? | A `verify` check looks at the object as its owner afterwards; a `reset` step puts it back before the next identity. |
| An expired session looks "secure" | The owner's own request runs first. If it fails, the result is `BASELINE_FAILED`, not "denied". |
| GraphQL says no with `200` + `errors` | Treated as a refusal; queries count as reads and mutations as state changes. |
| Writing tests for 80 endpoints | `import-openapi` drafts them from the API spec; `import-har` from a Burp or browser capture. |
| Recording one user is enough? | Mutations turn one request into attacks: ID swaps, owner-field rebinding, mass assignment, IDs harvested from another endpoint. |
| Fitting into a pipeline | A GitHub Action, SARIF for code scanning, exit codes, the run's summary page, a Docker image. |
| Pointing it at the wrong site | Requests go only to localhost, private IPs and local names (Docker services, `*.local`, `*.internal`). Public hosts are refused, even with an override. |

## Tested on an app it wasn't built for

The demo API ships with this repo, so finding its bugs proves little. [`bench/`](bench/) scores authzhunt on [VAmPI](https://github.com/erev0s/VAmPI), an intentionally vulnerable API that someone else wrote to measure API security tools. VAmPI has a switch that turns its bugs on and off, which gives a ground truth for missed bugs and for false alarms. CI reruns it on every push.

| VAmPI mode | Authorization bugs present | Found | Missed | False alarms |
|---|:-:|:-:|:-:|:-:|
| vulnerable | 8 | 8 | 0 | 0 |
| fixed | 3 | 3 | 0 | 0 |

A check that flags any non-owner `2xx`, on the same requests, raises 3 and 6 false alarms. In fixed mode VAmPI answers `204` when Bob "changes" Alice's password (it changes Bob's own) and `200` when anyone registers with `admin: true` (it drops the field). authzhunt checks the effect and marks those `ACCEPTED_NO_EFFECT`. The 3 bugs left in fixed mode are VAmPI's debug endpoint, which its own source keeps open in both modes.

This is a small benchmark (4 documented authorization bugs, 22 request and identity pairs) with a requests file written for VAmPI. Full table: [bench/vampi/RESULTS.md](bench/vampi/RESULTS.md).

To rerun it yourself:

```bash
git clone https://github.com/Affan-cybersecuritist/authz-hunt && cd authz-hunt && pip install .
docker run -d -p 5001:5000 -e vulnerable=1 erev0s/vampi
docker run -d -p 5002:5000 -e vulnerable=0 erev0s/vampi
python bench/run_vampi.py      # prints the tables and exits 1 on any miss or false alarm
```

## Quick start

```bash
pip install "authzhunt[demo] @ git+https://github.com/Affan-cybersecuritist/authz-hunt"
authzhunt demo --open          # scans a bundled API with 11 planted bugs and opens the report
authzhunt demo --hardened      # same API with the bugs fixed: 0 candidate findings
authzhunt demo --drift         # treat the fixed API as main and the vulnerable one as a PR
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

### Real logins

Hard-coded tokens expire mid-run, and an expired token looks exactly like a refusal. An identity can log itself in instead, with the password read from an environment variable (a CI secret) so it never sits in a file:

```yaml
identities:
  alice:
    login:
      path: /api/login
      body: {email: alice@test.local, password: "{env:ALICE_PASSWORD}"}
      token: data.access_token      # JSON path in the response; or cookie: sessionid
      refresh_after: 600            # seconds; log in again before the app's session runs out
```

authzhunt logs in before the identity's first request, logs in again after `refresh_after`, and on a `401` logs in once more and retries before calling it a refusal. Cookies never carry over from one identity's request to the next.

Candidates are leads, not findings. Reproduce each one by hand (the report gives a `curl` line, with tokens replaced by placeholders) before calling it a bug. The [walkthrough](docs/walkthrough.md) goes through all of this step by step on the demo API.

## Gate pull requests on access drift

Record the access map once from a known-good build and commit it:

```bash
authzhunt run --config ci.config.yaml --requests requests.yaml --write-map authz-map.yaml
```

Then on every pull request:

```yaml
# .github/workflows/authz.yml
- run: docker compose up -d            # start the app with test users
- uses: Affan-cybersecuritist/authz-hunt@main
  with:
    config: ci.config.yaml
    requests: requests.yaml
    baseline: authz-map.yaml           # fail on access that widened
    policy: policy.yaml                # optional: fail on access the policy denies
    fail-on: drift
```

A widened line means either a check was lost or the change is intended. If it's intended, re-run with `--write-map` and commit the new map, so the reviewer sees exactly who gained access in the diff. A policy reads like this:

```yaml
authzhunt_policy: 1
roles:   {admin: [dave], signed-in: [alice, bob, dave, carol]}
tenants: {org1: [alice, bob, dave], org2: [carol]}
default: [owner]
rules:
  - {match: "GET /api/admin/*", allow: [admin]}
  - {match: "* /api/notes/*",   allow: [owner, admin@same-tenant]}
```

`authzhunt map results.json --suggest-policy policy.yaml` drafts one from what the app does today. More in [docs/regression-gate.md](docs/regression-gate.md).

## Output

Every run writes:

- **`report.html`**: a single self-contained page with a request × identity matrix, filters, and each candidate with its evidence and a copyable reproduce command. It loads nothing from the network, escapes every value from the target, and carries a hash-based Content-Security-Policy.
- **`results.sarif`**: SARIF 2.1.0, tagged with OWASP API Top 10 and CWE ids; each result points at the request's line in your requests file.
- **`authz-map.yaml`**: who could do what, for committing as a baseline.
- **`drift.md`** / **`policy.md`**: with `--baseline` / `--policy`, what widened or broke the policy. Both also appear in the HTML report, in SARIF and on the GitHub Actions summary page.
- **`report.md`** and **`results.json`**: for pull requests and scripts. `authzhunt report results.json` rebuilds the others.

Exit codes for `run`, `diff` and `check`: `0` clean, `1` bad input, `2` something to stop for. `--fail-on candidates` (default) stops on candidates, widened access or policy violations; `drift` only on widened access or policy violations; `review` also on results to check by hand; `never` always exits 0.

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
    L & V & D & K --> MAP[authz-map.yaml]
    MAP --> DIFF{Compare}
    BASE[Committed baseline map] --> DIFF
    POL[policy.yaml] --> DIFF
    DIFF -->|widened / denied by policy| FAIL[Fail the PR]
    MAP --> REP[HTML, SARIF, Markdown, JSON]
```

More detail in [docs/architecture.md](docs/architecture.md). Test cases follow the six BOLA families from *Broken Object Level Authorization in the Wild* (APIsec Research Labs, 2026): direct reference, action-level, tenant isolation, workflow context, chained disclosure and object rebinding, plus BFLA and mass assignment.

## Commands

| Command | What it does |
|---|---|
| `authzhunt run` | Replay requests as every identity and write the reports |
| `authzhunt demo` | Start the bundled vulnerable API and scan it (`--drift` shows a regression against the fixed version) |
| `authzhunt diff` | Compare two access maps: what widened, narrowed or appeared |
| `authzhunt check` | Compare an access map with a policy file |
| `authzhunt map` | Build an access map from `results.json`; `--suggest-policy` drafts a policy |
| `authzhunt import-openapi` | Draft a requests file from an OpenAPI 3 / Swagger 2 spec |
| `authzhunt import-har` | Turn a Burp or browser HAR export into a requests file |
| `authzhunt seed` | Log test users in and create canary-marked data through the app's API |
| `authzhunt coverage` | Merge authzhunt, Autorize, other tools and hand-testing results into one table per BOLA family |
| `authzhunt report` | Rebuild HTML, Markdown and SARIF from `results.json` |

## Project layout

```
authzhunt/            the tool: config, requests, mutations, engine, oracle, reports, importers, CLI
authzhunt/testbed.py  deliberately vulnerable demo API (11 known bugs) and its hardened twin
authzhunt/examples/   config, requests, policy, baseline map, seeding recipe and mutations for the demo API
action.yml            the GitHub Action
docs/                 architecture, a beginner walkthrough, and a filled-in threat model
templates/            threat model, finding report, disclosure log, coverage and hand-testing sheets
tests/                unit and end-to-end tests (the demo API is the ground truth)
bench/                the VAmPI benchmark: config, requests, policy, ground truth and runner
```

## Development

```bash
pip install -e ".[dev]"
pytest --cov          # 154 tests, about 95% line coverage
ruff check . && mypy authzhunt
```

CI runs lint, type checks, tests on Python 3.10 to 3.15, the demo end to end, the GitHub Action against the fixed and the vulnerable demo API (it must pass one and fail the other), the VAmPI benchmark, a package build and a Docker build. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Known limitations

- It tests only the requests you give it. An endpoint missing from the requests file is untested, and the access map shows it as missing rather than safe.
- It needs setup a scanner doesn't: two or more test users, planted canary data, and `verify` checks for actions. That setup is what lets it prove a leak instead of guessing, and it is also the main cost.
- Results depend on a repeatable test database. A baseline taken against different seed data will drift for reasons that have nothing to do with authorization.
- No real-world finding yet. The benchmark above uses known, planted bugs.

## Responsible use

authzhunt is for apps you run yourself or are authorized to test. It refuses non-local hosts by design; please don't patch that out. If you find a bug in someone else's software with it, report it privately to the maintainers first (see [templates/disclosure-log.md](templates/disclosure-log.md)). To report a security problem in authzhunt itself, see [SECURITY.md](SECURITY.md).

## Author

Designed and built by Mohamed Affan ([@Affan-cybersecuritist](https://github.com/Affan-cybersecuritist)). Every report authzhunt writes ends with this project's name and link.

## License

[MIT](LICENSE) © 2026 Mohamed Affan
