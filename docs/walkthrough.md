# Beginner walkthrough: find your first authorization bug (about 3 hours)

You don't need any experience for this. You'll run a small practice app on your own laptop, log in as different users, and catch one user reading and changing another user's data. That is the whole bug class this project hunts for. Do it once here, where every bug is known, before touching real apps.

## The idea in three lines
- Every request an app receives says *who* is asking (a token or cookie) and *what* they want (an ID like `/notes/1`).
- The app must check that this person is allowed to touch that object.
- When it forgets, you can change the ID or the token and get someone else's data. That's BOLA (also called IDOR). When it forgets to check the *role* (admin-only pages), that's BFLA.

## Part 1: set up (30 minutes, once)

On Windows (macOS and Linux commands are almost the same):
1. Install **Python 3.12** from python.org (tick "Add python.exe to PATH").
2. Install **Burp Suite Community** from portswigger.net.
3. Get the project: `git clone https://github.com/Affan-cybersecuritist/authz-hunt` (or download the ZIP from GitHub) and open the folder.
4. Open **PowerShell** in that folder and run:
   ```powershell
   py -m venv .venv
   .venv\Scripts\Activate.ps1
   pip install -e ".[test]"
   pytest -q
   ```
   Every test should pass. If PowerShell refuses to run the activate script, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once and try again.

Docker isn't needed for this walkthrough. You'll want it for real apps, most of which ship a `docker compose` file.

## Part 2: start the practice app (5 minutes)

```powershell
uvicorn authzhunt.testbed:app --port 8765
```
Leave that window open. The app now runs at `http://127.0.0.1:8765`. It has four users. Each one "logs in" by sending a header:

| User | Org | Role | Header to send |
|---|---|---|---|
| alice | org1 | user | `Authorization: Bearer tok-alice` |
| bob | org1 | user | `Authorization: Bearer tok-bob` |
| dave | org1 | admin | `Authorization: Bearer tok-dave` |
| carol | org2 | user | `Authorization: Bearer tok-carol` |

Each user's private data holds a unique marker like `CANARY-alice-note-a1f3`. If you ever see Alice's marker while logged in as someone else, you've found a leak.

## Part 3: send requests with Burp Repeater (15 minutes)

Repeater lets you write a request, send it, change one thing, and send it again. It's the main tool you'll use.

1. Open Burp, start a temporary project with default settings.
2. Go to the **Repeater** tab. Click the **+** to open a new tab.
3. Set the target (the pencil icon or "Target" field) to host `127.0.0.1`, port `8765`, HTTPS off.
4. Paste this request (keep the empty line at the end):
   ```
   GET /api/notes HTTP/1.1
   Host: 127.0.0.1:8765
   Authorization: Bearer tok-alice

   ```
5. Click **Send**. On the right you should see `200 OK` and Alice's note with `CANARY-alice-note-a1f3`. That's Alice's own list, which is fine.

Optional: open `http://127.0.0.1:8765/docs` in Burp's built-in browser (Proxy → Open browser) for a clickable page of every endpoint. Its **Authorize** button lets you enter a token. If requests from it don't show up under Proxy → HTTP history, just keep using Repeater.

## Part 4: five bugs, by hand (about 1 hour)

Do each one in Repeater. For each, write one line in a notes file: what you sent, what you expected, what happened.

### Bug 1: Bob reads Alice's note (BOLA, direct reference)
1. As Alice: `GET /api/notes/1` with `Bearer tok-alice`. You get her note. Normal.
2. Change only the token to `Bearer tok-bob` and send again.
3. You still get Alice's note with her marker. **Bob should get 404 or 403.** This is a BOLA.
4. Check: `GET /api/notes` as Bob only shows Bob's note. So the list is safe but the single-note endpoint isn't. Real apps often look exactly like this.

### Bug 2: Carol edits Alice's note (BOLA, action-level)
1. As Carol (`Bearer tok-carol`, a different org) send:
   ```
   PATCH /api/notes/1 HTTP/1.1
   Host: 127.0.0.1:8765
   Authorization: Bearer tok-carol
   Content-Type: application/json

   {"text": "changed by carol"}
   ```
2. Now `GET /api/notes/1` as Alice. Her note says "changed by carol". Changing someone else's data is usually more serious than reading it.
3. Put the data back: `POST /api/_reset` (any token, or none). That endpoint exists only in this practice app.

### Bug 3: Carol lists org1's members (BOLA, tenant isolation)
`GET /api/orgs/org1/members` as Carol. She's in org2, but she gets org1's member list. In real SaaS apps, crossing from one customer's organisation into another's is the worst kind of BOLA.

### Bug 4: Bob reads Alice's archived project (BOLA, workflow-context)
1. `GET /api/projects/1` as Bob: 404. Good, that one is checked.
2. `GET /api/projects/2` as Bob: 200 with Alice's project. Project 2 is archived, and the app skips the check for archived items. Bugs often hide in states like archived, deleted, disabled or "shared then revoked".

### Bug 5: Alice opens the admin page (BFLA)
`GET /api/admin/users` as Alice. She's a normal user but gets the admin-only list. Try every admin-looking path as a normal user.

### Now see the fixed version
Stop the app (Ctrl+C) and restart it in hardened mode:
```powershell
$env:HARDENED="1"; uvicorn authzhunt.testbed:app --port 8765
```
Repeat bugs 1 to 5. Each now returns 403 or 404. Look at the code in `authzhunt/testbed.py` for `can_see_note` and the `if hardened` lines: that's what a fix looks like. Run `Remove-Item Env:HARDENED` and restart without it when done.

## Part 5: let the tool do the boring part (20 minutes)

With the vulnerable app running, in a second PowerShell window (activate `.venv` again):
```powershell
python -m authzhunt run --config authzhunt/examples/notes-api.config.yaml --requests authzhunt/examples/notes-api.requests.yaml --out out
```
Open `out/report.html` in a browser (`report.md` has the same content). The matrix shows every request (rows) sent as every user (columns). Find your five bugs in it: `LEAK` means another user's marker came back; `ACTION` means the change really happened. Each lead has a curl line so you can redo it by hand.

Read `authzhunt/examples/notes-api.requests.yaml` next to the report. Each request is something a user legitimately did; the tool replays it as everyone else. On real apps you'll build this file from what you record in Burp (Part 7).

### Let the tool make the attacks (10 minutes)
You only need to record what one user does. `authzhunt/examples/notes-api.mutations.yaml` shows three ways the tool turns one recording into attacks:
- **id_swap:** points Alice's request at Carol's note, so one recording tests everyone's objects.
- **rebind:** Alice creates a note but adds `owner: carol`. Did it land in Carol's account?
- **mass_assign:** Alice updates her profile but adds `role: admin`. Did she become an admin?
- **harvest:** Carol first collects note IDs from a list that shouldn't show them, then uses them (a "chained" bug).

```powershell
python -m authzhunt run --config authzhunt/examples/notes-api.config.yaml --requests authzhunt/examples/notes-api.mutations.yaml --out out/m
```
Open `out/m/report.md`: 7 leads. Restart in hardened mode and run it again: none, and the chained row says the chain is closed.

### Apps that use GraphQL (10 minutes)
Some apps send everything to one address, `/graphql`, and say what they want inside the body. Two things are different:
- A GraphQL **query** only reads, even though it's sent as POST. A **mutation** changes data, so the tool checks it with `verify` like any other change.
- A GraphQL app often says no with status **200** and an `errors` list. The tool counts that as denied, so a 200 doesn't fool it.

```powershell
python -m authzhunt run --config authzhunt/examples/notes-api.config.yaml --requests authzhunt/examples/notes-api.graphql.yaml --out out/g
```
Open `out/g/report.md`: 4 leads (Bob and Carol read and delete Alice's note). In hardened mode every refusal shows as `denied 200`. When you import a HAR from a GraphQL app, the tool spots GraphQL bodies and names each request after its operation, like `alice-3-Note`.

## Part 6: Autorize, the Burp way (30 minutes)

Autorize is a Burp extension that does the same replay while you browse.
1. Extensions → Extension settings → Python environment: point it to a Jython standalone JAR (download from jython.org).
2. Extensions → BApp Store → install **Autorize**.
3. In the Autorize tab, paste Bob's header (`Authorization: Bearer tok-bob`) into the header box and switch it on.
4. Send Alice's requests through Burp (Repeater or the built-in browser). Autorize repeats each as Bob and colours the result.
5. Compare with `out/report.md`. Note anything one finds and the other misses. Part 7b shows how to record that comparison.

## Part 7: what changes on real apps
- **Logging in and markers, the easy way:** write a seeding recipe for the app (copy `authzhunt/examples/notes-api.recipe.yaml`). It logs each test user in through the app's own login API, creates private objects with fresh markers, saves their IDs, and writes a ready config. Try it on the demo first:
  ```powershell
  $env:ALICE_PASSWORD="alice-pass"; $env:BOB_PASSWORD="bob-pass"; $env:DAVE_PASSWORD="dave-pass"; $env:CAROL_PASSWORD="carol-pass"
  python -m authzhunt seed --config authzhunt/examples/notes-api.base.yaml --recipe authzhunt/examples/notes-api.recipe.yaml
  python -m authzhunt run --config out/seeded.config.yaml --requests authzhunt/examples/notes-api.seeded-requests.yaml --out out/seeded
  ```
  Passwords stay in environment variables, never in the recipe. The seeded config holds live tokens, so it lives in `out/`, which git ignores.
- **Logging in automatically:** give each identity a `login` block (see "Real logins" in the README) and keep its password in an environment variable such as `ALICE_PASSWORD`. authzhunt logs in again when the session runs out, so long runs don't turn into a wall of false "denied" results.
- **Logging in by hand (if an app's login is awkward):** log in as each test user in Burp's browser and copy their `Cookie` or `Authorization` header into the config. Give their private items titles like `CANARY-bob-invoice-8f2c`.
- **Recording:** browse as one user, then export Proxy history as a HAR file and run `python -m authzhunt import-har capture.har --owner alice --host localhost:3000 > requests.yaml`. Label each request with its family by hand.
- **Before testing:** write a one-page threat model from `templates/threat-model.md`. `docs/threat-model-example.md` shows one filled in for the practice app. Read it after Part 4 and check that it lists all the bugs you found.
- **Never** point anything at a live website. Only apps you run yourself.

## Part 7b: keep score (15 minutes per app)
For each app, keep one table of what you tested and which tool caught what. It answers the question every reviewer of a security test asks: "what did the tools miss?"
1. Copy `templates/manual-results.csv` to `notes/manual-<app>.csv`. Add one row per endpoint you tested by hand: `vulnerable`, `not vulnerable` or `not tested`. Only your rows can mark a bug confirmed.
2. In Autorize, press **Export**, choose CSV, save it as `notes/autorize-<app>.csv`.
3. Merge everything (you can run it again whenever you add more):
   ```powershell
   python -m authzhunt coverage --app myapp --version 0.0.0 --authzhunt out/results.json --autorize notes/autorize-myapp.csv --manual notes/manual-myapp.csv
   ```
   Put the release you actually ran in place of `0.0.0`.
4. Open `results/private/coverage.md`: per bug family, how many bugs you confirmed and how many each tool caught. "Found only by hand" is the most telling row: bugs no tool caught.

The table names unfixed bugs, so it stays in `results/private/`, which git ignores. Copy rows out only after the maintainers fix them.

## Part 8: write your first report (30 minutes)
Copy `templates/finding-report.md` to `notes/practice-finding.md` and write up Bug 1 as if it were real. For CVSS, Bug 1 is `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` = 6.5 (Medium): network, easy, needs a normal login, no user interaction, exposes confidential data, no integrity or availability impact. Practise saying why for each part.

For real findings, also copy `templates/disclosure-log.md` to `findings/private/disclosure-log.md` (git ignores that folder) and add a row for each bug. Nothing is sent until you decide to, and you send it yourself.

## Check yourself
Answer these in your own words:
1. What's the difference between BOLA and BFLA? Give one example of each from this walkthrough.
2. Why is a `200 OK` not proof of a bug, and why is a `404` not proof of safety?
3. Why did the list endpoint stay safe while the single-item endpoint leaked?
4. What would the fix for Bug 3 look like in code?
5. Why must you never test this on a live site, even "just to look"?

When you can answer all five without notes, you're ready to try a real open-source app running on your own machine.
