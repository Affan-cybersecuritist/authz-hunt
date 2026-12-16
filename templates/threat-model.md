# Threat model: [app name] [version]

One page, written before you test. It tells you where to look, and it's the first thing a reviewer of your test will ask for. Keep it private (`notes/` or `findings/private/`) until the app's bugs are fixed.

Tested on: [version / commit], run locally with docker compose on [date]. No hosted instance.

## 1. What the app is
Two sentences: what it does and who uses it (e.g. "a CRM where a company's staff share leads and contacts").

## 2. Who can see what
| Role | Belongs to | Can read | Can change | Can never touch |
|---|---|---|---|---|
| [owner / admin] | [org / team / workspace] | | | |
| [member] | | | | |
| [guest / shared-with] | | | | |
| anonymous | none | [public pages only] | nothing | everything else |

Where does the "org" or "team" boundary sit? Can one user be in two orgs? Can objects be shared across orgs?

## 3. Where the app decides
Read the code for 20 minutes before testing. Note how each kind of check is done:
- Login and sessions: [cookie / JWT / API token]; where it's checked: [middleware / decorator]
- Ownership of one object: [e.g. `get_object_or_404(Lead, id=id, org=request.org)` or nothing?]
- Lists and search: [filtered by org in the query, or after?]
- Admin-only actions: [role check on each view, or only hidden in the UI?]
- Background jobs, exports, webhooks, file downloads: [do they check again?]

Anything that does the check differently from the rest is where bugs hide.

## 4. Trust boundaries
- Browser ↔ API: every ID, owner field and role field in a request can be changed.
- Org ↔ org: [how tenants are kept apart]
- [App ↔ file storage / other service]: [are file URLs guessable or signed?]

## 5. STRIDE, with authorization in focus
| Threat | Question for this app | Endpoints to try |
|---|---|---|
| Spoofing | Can a session or invite link be reused by someone else? | |
| Tampering | Are IDs, `owner`, `org` or `user_id` fields in bodies trusted? | |
| Repudiation | Is there an audit log, and does it record who really acted? | |
| Information disclosure | Which reads, lists, searches, exports or file links skip the check? | |
| Denial of service | (Skip unless it's authorization: e.g. can a member delete the org?) | |
| Elevation of privilege | Can a member call admin actions, or set their own role? | |

## 6. Six BOLA families: checklist
- [ ] **direct:** read another user's object by ID
- [ ] **action:** edit, delete, share, archive another user's object
- [ ] **tenant:** reach another org's data (lists, members, settings)
- [ ] **workflow:** objects in other states: archived, draft, deleted, shared then unshared
- [ ] **chained:** IDs leaked by one endpoint (lists, search, exports, notifications) and used by another
- [ ] **rebinding:** create or move an object into someone else's account by setting an owner/org field
- [ ] **BFLA:** admin-only actions as a normal member
- [ ] **mass assignment:** extra fields like `role`, `is_admin`, `org_id` on your own profile or objects

## 7. Out of scope
Anything not running on your laptop; denial of service; social engineering; the app's hosted version; other people's data.
