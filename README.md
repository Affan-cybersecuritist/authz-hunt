# authz-hunt

**An authorization bug hunt in open-source, multi-user web apps, and the small tool built for it.**

Broken object-level authorization (BOLA, also called IDOR) and broken function-level authorization (BFLA) are #1 and #5 in the OWASP API Security Top 10. This project tests real open-source apps for them. Every app runs locally in Docker; no hosted instance is ever touched. Confirmed bugs are reported privately to the maintainers before anything about them is published.

## Results

| App | Version | Endpoints tested | Findings | Status |
|---|---|---|---|---|
| (filled in as testing happens; unfixed bugs are listed only as "reported, under coordinated disclosure") | | | | |

The coverage table (`results/coverage.csv`, coming) shows, for each BOLA family, what automated tools caught and what only manual testing found.

## Method

1. **Pick targets** with real multi-user features (teams, workspaces, sharing), an API, and an active maintainer with a private reporting channel.
2. **Threat-model** each app in one page (STRIDE) before testing: who owns what, who should see what.
3. **Seed** two organisations with an admin and normal users, and put a unique *canary* string in every private object.
4. **Record** what each user legitimately does (Burp or browser HAR export).
5. **Replay** every request as every other user with `authzhunt`, and flag responses that contain someone else's canary.
6. **Confirm by hand** in Burp, then write the report with the template in `templates/finding-report.md`.

Test cases follow the six BOLA families from *Broken Object Level Authorization in the Wild* (APIsec Research Labs, arXiv 2605.25865, 2026): direct reference, action-level, tenant isolation, workflow-context, chained disclosure, object rebinding, plus BFLA.

## The tool: authzhunt

Most authorization testers decide "vulnerable" from status codes, which misleads both ways: apps return 200 with an empty body, or 404 for "not yours". authzhunt uses **canaries** instead. Each user's private objects hold a unique string. If Bob's response contains a string that only Alice's object holds, Bob saw Alice's data. For requests that change state (edit, delete), a `verify` check looks at the object as its owner afterwards, and a `reset` step restores it.

It also:
- refuses to send anything to hosts other than localhost or local Docker service names,
- checks that the owner's own request works first, so an expired session isn't read as "secure",
- flags requests whose responses hold no canary, where a leak couldn't be seen,
- turns one recorded request into attacks (ID swaps, owner-field rebinding, mass assignment, chained IDs),
- handles GraphQL, where apps say no with status 200 and an `errors` list,
- writes a matrix (request × user) in Markdown and JSON, with a curl line to reproduce each lead; tokens never appear in reports.

```bash
pip install -e ".[test]"
pytest -q                                   # 70 tests, incl. a demo API with known bugs

# try it on the bundled demo API
uvicorn authzhunt.testbed:app --port 8765 &
python -m authzhunt run --config authzhunt/examples/notes-api.config.yaml \
                        --requests authzhunt/examples/notes-api.requests.yaml --out out/
# log test users in and create marked data through the app's own API
python -m authzhunt seed --config authzhunt/examples/notes-api.base.yaml \
                         --recipe authzhunt/examples/notes-api.recipe.yaml   # writes out/seeded.config.yaml
# merge authzhunt, Autorize and hand-testing results into one coverage table
python -m authzhunt coverage --app notes-demo --authzhunt out/results.json \
                             --autorize AutorizeReport.csv --manual my-results.csv
# turn a Burp/browser HAR export into a requests file to edit
python -m authzhunt import-har capture.har --owner alice --host localhost:3000 > requests.yaml
```

Exit code 2 means candidate findings exist. Candidates are leads, not findings, until confirmed by hand.

### Related tools
Burp Autorize, AuthMatrix, Praetorian Hadrian, EvoMaster's access-policy oracles and OWASP OFFAT all test authorization too. authzhunt is small on purpose: it's the harness for this study, and the results compare it with Autorize and Hadrian on the same apps.

## Scope and ethics
- Only open-source apps, only running locally. Never anyone's live site.
- Findings go privately to maintainers first (GitHub private vulnerability reporting or the project's SECURITY.md). Details are published only after a fix or the maintainer's agreement.
- Nothing from any employer is used here.

## Layout
```
authzhunt/     the harness (config, requests, attack generation, replay engine, oracle, seeding, reports, coverage, CLI)
testbed/       demo API with known bugs, used by the tests
authzhunt/examples/      config and requests for the demo API
templates/     threat model, finding report, disclosure log and coverage templates
docs/          beginner walkthrough and a filled-in threat model example
tests/         unit and end-to-end tests
```
