# [App name] [version]: [one line, e.g. any user can read another user's invoices]

Status: draft / sent to maintainer on [date] / fixed in [version] / public
Reporter: <your name>
Tested on: [app version, commit], run locally with docker compose on [date]. No hosted instance was touched.

## Summary
Two or three plain sentences: who can do what to whose data, and why it matters.

## Type
- OWASP API Security Top 10: API1:2023 BOLA / API5:2023 BFLA
- BOLA family: direct / action / tenant / workflow / chained / rebinding
- CWE: CWE-639 (BOLA) / CWE-285 (improper authorization) / CWE-862 (missing authorization)
- CVSS 3.1: [vector] = [score], with one line on each choice you made

## Affected
- Endpoint: `METHOD /path`
- Versions: [tested version]; [earlier versions if you checked]

## Steps to reproduce
1. Start the app: `docker compose up -d` (commit / tag).
2. Create user A (victim) and user B (attacker) in [different orgs / same org].
3. As A, create [object]. Note its id.
4. As B, send:
   ```
   curl -i -X GET 'http://localhost:PORT/path/ID' -H 'Authorization: Bearer <B token>'
   ```
5. Expected: 403 or 404. Actual: 200 with A's [object] (screenshot / response excerpt with A's data).

## Impact
What an attacker gains in practice, in one paragraph. No exaggeration.

## Root cause
The file and function where the ownership check is missing, if you found it in the source.

## Suggested fix
One short suggestion, e.g. scope the query by the caller's org: `WHERE id = ? AND org_id = ?`.

## Timeline
- [date] found
- [date] reported privately through [GitHub private vulnerability reporting / security email]
