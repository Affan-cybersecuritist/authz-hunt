# Gating pull requests on authorization drift

Most authorization bugs are regressions: a check that used to be there and got lost in a refactor, or a new endpoint copied from one that never needed a check. authzhunt's gate is built for that.

## The idea

1. A run produces an **access map** (`authz-map.yaml`): for every request, what each identity got.
2. You commit the map from a build you trust. It becomes part of the code review, like a snapshot test.
3. Every pull request re-runs the same requests against the changed app and compares.

| Before | After | Meaning | Fails the build |
|---|---|---|---|
| `deny` | `leak` / `write` | Someone can now read or change another user's data, with proof | yes (high) |
| `deny` | `read` / `write?` / `allowed` | Someone is now accepted where they were refused | yes (medium) |
| `read` | `leak` | An accepted request now returns another user's data | yes (high) |
| `leak` | `deny` | Access was taken away (often a fix, sometimes a broken feature) | no |
| `error` / `untested` | anything | Couldn't compare; look by hand | no |
| missing | granted | A new endpoint that grants access to non-owners | high if proven, otherwise a review note |

Access words: `owner` (the identity whose object it is), `leak` (response held another user's canary), `write` (a verify check showed the change happened), `write?` (2xx on a change, not verified), `read` (2xx read without foreign data), `allowed` (marked allowed in the requests file), `deny` and `noop` (refused, or accepted with no effect), `error` and `untested`.

## Setting it up

1. **Run the app in CI** with a fixed set of test users (a seed script or `authzhunt seed`). The users, IDs and canaries have to be the same on every run, or every run looks like drift.
2. **Record the baseline** from your main branch:

   ```bash
   authzhunt run --config ci.config.yaml --requests requests.yaml --write-map authz-map.yaml
   ```

   Read the map before committing it. If it already records a bug (`leak` or `write` for a non-owner), fix the bug first or the baseline will treat it as normal.
3. **Add the gate** to the pull request workflow:

   ```yaml
   jobs:
     authz:
       runs-on: ubuntu-latest
       steps:
         - uses: actions/checkout@v7
         - run: docker compose up -d && ./scripts/seed-test-users.sh
         - uses: Affan-cybersecuritist/authz-hunt@main
           with:
             config: ci.config.yaml
             requests: requests.yaml
             baseline: authz-map.yaml
             fail-on: drift
         - uses: github/codeql-action/upload-sarif@v3
           if: always()
           with:
             sarif_file: authzhunt-out/results.sarif
   ```

   The drift table also lands on the run's summary page.
4. **When access changes on purpose**, re-run with `--write-map authz-map.yaml` in the same pull request. The reviewer then sees, line by line, who gained access.

## Adding a policy

A baseline says "nothing changed". A policy says "this is right". They catch different things: the baseline catches regressions even when nobody wrote down the rules; the policy catches bugs that were already there when the baseline was recorded.

```yaml
authzhunt_policy: 1
roles:
  admin: [dave]
  signed-in: [alice, bob, dave, carol]
tenants:
  org1: [alice, bob, dave]
  org2: [carol]
default: [owner]            # requests no rule matches
rules:                      # first match wins
  - match: "GET /api/admin/*"
    allow: [admin]
  - match: "GET /api/orgs/*/members"
    allow: [same-tenant]
  - match: "* /api/notes/*"
    allow: [owner, admin@same-tenant]
  - match: "POST /graphql (MyNotes)"
    allow: [signed-in]
  - id: "export-*"          # or match request ids
    allow: [admin]
```

`allow` takes `owner`, `anyone`, `same-tenant`, a role, `role@same-tenant`, or an identity name. `match` is a glob over `METHOD /path` (GraphQL requests also match `METHOD /path (Operation)`).

Results:

- **over-exposed**: the app allowed what the policy denies. Fails the build.
- **over-blocked**: the policy allows it but the app refused. Reported, not failed (it's often a test-setup problem).
- **unchecked**: an error or untested result. Reported for a look.

To start, let authzhunt draft a policy from what the app does today, then edit it down:

```bash
authzhunt map out/results.json --suggest-policy policy.yaml
```

The draft records today's behaviour, bugs included, so every rule needs a human decision.

## Limits

- The gate is only as good as the requests file. An endpoint nobody added to it is never compared.
- `read` results can't prove a leak without a canary in the response; seed canaries into every object type you care about.
- Test data must be deterministic between runs. If IDs change, put them in variables filled by `authzhunt seed` or `harvest` steps rather than hard-coding them.
