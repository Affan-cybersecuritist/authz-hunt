# Architecture

authzhunt is a small pipeline. Each stage is one module with no hidden state, so each can be tested on its own.

```mermaid
flowchart TB
    subgraph Inputs
        OA[openapi.py<br/>OpenAPI 3 / Swagger 2] --> RQ
        HAR[requests_file.py<br/>HAR import] --> RQ
        Y[requests YAML] --> RQ[requests_file.py<br/>parse and validate]
        RC[seed.py<br/>seeding recipe] --> CF[config.py<br/>identities, canaries, variables, host guard]
    end
    RQ --> MU[mutate.py<br/>id_swap, rebind, mass_assign]
    MU --> EN[engine.py<br/>Runner]
    CF --> EN
    EN --> OR[oracle.py<br/>verdicts]
    OR --> RE[report.py<br/>JSON + Markdown]
    RE --> HT[html_report.py]
    RE --> SA[sarif.py]
    RE --> CO[coverage.py<br/>merge with other tools]
```

## One request, step by step

1. **Harvest** (optional). Run steps that collect IDs the attacker shouldn't know, for chained-disclosure tests.
2. **Baseline.** For reads, send the request as its owner. If that fails, every other result would be meaningless, so the request is marked `BASELINE_FAILED` and skipped. If the owner's response holds none of the owner's canaries, the report lists it as a blind spot.
3. **Verify precheck.** For state changes, run the `verify` check before any attack. If it already holds, the check can't tell anything apart, so the request is marked `VERIFY_INVALID`.
4. **Replay** as each other identity (or only the ones in `only_as`), skipping those marked `allowed`.
5. **Judge** with the oracle:
   - a canary hidden from this identity in the response → `LEAK`;
   - for state changes, the verify check now holds → `VULNERABLE_ACTION` (even after a 4xx, since some apps refuse after acting);
   - 3xx/4xx, or GraphQL `200` with `errors` and no data → `DENIED`;
   - 5xx or network failure → `ERROR`;
   - otherwise 2xx without a foreign canary → `ALLOWED_NO_LEAK` (check by hand; flagged louder when the response is almost identical to the owner's).
6. **Reset** after each state-changing attempt so the next identity starts from the same state.

## Safety properties

| Property | Where |
|---|---|
| Requests only reach localhost, private IPs and local names; public names in `allowed_hosts` are refused | `config.is_local_name`, `config.check_host_allowed` (checked on every URL, not only at startup) |
| Identity headers are stripped from recorded requests and replaced per identity | `engine.Runner._headers_for` |
| Tokens never reach reports; reproduce commands use placeholders | `engine.Runner.curl_for` |
| The HTML report can't run code from a target's response | `html_report.e` escapes every value; CSP allows only the report's own hashed style and script |
| Seeding passwords come from environment variables, never files | `seed.py` (`{env:NAME}`) |

## Sessions

An identity with a `login` block gets its session header from a login call, not from the config file. The runner logs in before that identity's first request, again once `refresh_after` seconds have passed, and once more on a `401` before treating the answer as a refusal (a second `401` is a real refusal). httpx keeps cookies across requests on one client, so the runner clears the cookie jar after every request: otherwise a session cookie set for Alice would be sent with Bob's next request and hide a real bug. `{env:NAME}` placeholders are filled from the environment when the config loads; a missing variable is an error, never an empty string.

## Why canaries instead of response diffing

Diffing a response against the owner's is the usual approach (Autorize compares lengths and content). It fails on pages that differ per user anyway (timestamps, CSRF tokens, the caller's own name) and on endpoints that return an empty `200`. A canary is a unique string the tester planted in one user's object; finding it in another user's response is direct evidence, with no threshold to tune. The cost is setup: someone has to plant canaries, which is what `seed` automates. Similarity to the owner's response is still computed and used to rank `ALLOWED_NO_LEAK` results for manual review.

## Testing approach

`authzhunt/testbed.py` is a FastAPI app with 11 known bugs across all families, and a hardened mode where each is fixed. The end-to-end tests assert that vulnerable mode produces exactly the expected verdict for every (request, identity) pair, and hardened mode produces none. That pair is the ground truth for every change to the oracle.

## Access maps, drift and policy

`accessmap.py` turns a run's results into `authz-map.yaml` and works only on recorded results, so comparing never sends a request.

- `build_map` turns each verdict into an access word (`owner`, `leak`, `write`, `write?`, `read`, `allowed`, `noop`, `deny`, `error`, `untested`) and each word into a category: grant, deny or unknown.
- `diff_maps` compares two maps per request and identity. Deny to grant is *widened* (high when the new access is proven by a canary or verify check). Grant to deny is *narrowed*. Anything involving unknown is a review note, never a pass.
- `check_policy` resolves the first matching rule for each request and expands `owner`, roles, tenants and `role@same-tenant` against the map's owner, then reports *over-exposed*, *over-blocked* and *unchecked* results.

The map is keyed by request id and stores path templates (`/api/notes/{alice_note}`), not concrete IDs, so it stays stable between runs as long as the test data is deterministic.
