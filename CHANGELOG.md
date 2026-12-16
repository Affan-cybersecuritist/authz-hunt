# Changelog

All notable changes to this project are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [semantic versioning](https://semver.org/).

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
