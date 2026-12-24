# Changelog

All notable changes to this project are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [semantic versioning](https://semver.org/).

## [0.4.1] - 2026-12-24

### Fixed
- `run` checks that the app is reachable first and says so plainly, instead of a traceback.
- A broken YAML file gives the line and column, not a traceback.
- A verify check or reset step that can't reach the app marks that result `ERROR` instead of stopping the run.

### Added
- Warnings when an owner's own request fails or a test user gets `401` on every request, since an expired session would make bugs look denied.

## [0.4.0] - 2026-12-16

### Added
- Benchmark on VAmPI, an outside intentionally vulnerable API, in its vulnerable and fixed modes (`bench/run_vampi.py`), with a status-code-only comparison. It runs in CI and fails on any miss or false alarm.
- Real logins: an identity's `login` block logs it in, refreshes the session after `refresh_after` seconds, and logs in again once on a `401`. Token from a JSON path or a cookie.
- `{env:NAME}` in identity headers and login bodies, so passwords and tokens come from CI secrets. A missing variable stops the run with a clear error.
- `verify` checks can send a `body` and match regular expressions (`expect_match`).
- Every report, the access map, SARIF and `--version` name the author and the project link. `CITATION.cff`.

### Fixed
- A session cookie set during one identity's request no longer rides along on the next identity's request.

## [0.3.0] - 2026-12-16

### Added
- Access maps: every run writes `authz-map.yaml`, a reviewable record of which identity could do what on every request.
- Drift gate: `run --baseline authz-map.yaml` and `authzhunt diff` report access that widened, narrowed or appeared since a committed map, and fail the build on widened access.
- Policy checks: `run --policy policy.yaml` and `authzhunt check` compare what the app did with who should have access, using roles, tenants (`same-tenant`, `admin@same-tenant`), identities and path globs.
- `authzhunt map --suggest-policy` drafts a policy from today's behaviour.
- `demo --drift`: the fixed demo API as the baseline and the vulnerable one as a new release.
- GitHub Action (`action.yml`), with a CI job proving it passes the fixed API and fails the vulnerable one.
- Drift and policy results in the HTML report, SARIF (`authz/drift-widened`, `authz/policy-over-exposed`) and the GitHub Actions summary page.
- `--write-map` and `--fail-on drift`.

## [0.2.0] - 2026-12-16

### Added
- Self-contained HTML report (`report.html`) with a filterable matrix, evidence for each candidate and copyable reproduce commands. Every value is escaped and a hash-based CSP blocks any other script.
- SARIF 2.1.0 output (`results.sarif`) tagged with OWASP API Top 10 and CWE ids, pointing at each request's line.
- `import-openapi`: draft a requests file from an OpenAPI 3 or Swagger 2 spec, with each endpoint's family guessed from its shape.
- `demo`: start the bundled vulnerable API and scan it in one command (`--hardened` for the fixed version).
- `report`: rebuild all reports from `results.json`.
- `run` options: `--fail-on` for CI gating, `--base-url`, `--allow-host`, `--open`, and several `--requests` files in one run.
- Dockerfile (non-root) and a compose file that scans the demo API from a second container.
- CI: ruff (including security rules), mypy, tests on Python 3.10 to 3.15 with a coverage floor, the demo end to end, package and Docker builds. CodeQL and Dependabot.
- `SECURITY.md`, `CONTRIBUTING.md`, architecture notes, MIT license.

### Changed
- `allowed_hosts` now accepts only local names (single-label Docker service names, `*.local`, `*.internal`, `*.test`) and private IPs.
- The demo API and examples moved into the package (`authzhunt/testbed.py`, `authzhunt/examples/`) so the installed tool can run the demo.

## [0.1.0] - 2026-12-14

### Added
- Replay engine with canary-based leak detection, verify and reset checks for state changes, and an owner baseline.
- HAR import, seeding recipes, request mutations (ID swap, rebind, mass assignment, harvested IDs) and GraphQL support.
- Coverage table merging authzhunt, Autorize, other tools and hand-testing results.
- Deliberately vulnerable demo API with a hardened twin, and 70 tests.
