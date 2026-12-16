# Threat model: notes-api demo (example)

A filled-in example of `templates/threat-model.md`, for the practice app in `authzhunt/testbed.py`. Real apps' threat models are yours to write.

Tested on: `authzhunt/testbed.py`, run with uvicorn on localhost:8765.

## 1. What the app is
A tiny notes and projects API. Users belong to one organisation and keep private notes; an org admin can see the org's notes.

## 2. Who can see what
| Role | Belongs to | Can read | Can change | Can never touch |
|---|---|---|---|---|
| admin (dave) | org1 | own notes, org1's notes, org1's member list, admin user list | own notes | org2's data |
| user (alice, bob) | org1 | own notes and projects, org1's member list | own notes, own profile (not role) | other users' notes, admin pages |
| user (carol) | org2 | own notes, org2's member list | own notes | everything in org1 |
| anonymous | none | nothing | nothing | everything |

One org per user; nothing is shared across orgs.

## 3. Where the app decides
- Login and sessions: bearer token, checked by the `user` dependency on every route.
- Ownership of one note: `can_see_note()`. In vulnerable mode it returns True for everyone, so every note route is open.
- Lists: `GET /api/notes` filters by owner in the query (correct). `GET /api/orgs/{org}/note-ids` doesn't check the org.
- Admin-only: `GET /api/admin/users` checks the role only in hardened mode.
- Projects: the check is skipped for archived projects (a workflow bug).
- GraphQL: its own dispatcher calls `can_see_note()` too, and refuses with 200 + errors.

## 4. Trust boundaries
- Client ↔ API: note IDs, the `owner` field on new notes and the `role` field on the profile all come from the client.
- org1 ↔ org2: kept apart only by checks in each route; there is no shared org filter.

## 5. STRIDE, with authorization in focus
| Threat | Question for this app | Endpoints to try |
|---|---|---|
| Spoofing | Tokens are static strings; out of scope for the demo | none |
| Tampering | Is `owner` on a new note trusted? Is `role` on the profile? | `POST /api/notes`, `PATCH /api/me` |
| Repudiation | No audit log at all | none |
| Information disclosure | Does any read skip `can_see_note()` or the org check? | `GET /api/notes/{id}`, `GET /api/orgs/{org}/members`, `GET /api/orgs/{org}/note-ids`, `GET /api/projects/{id}`, GraphQL `Note` |
| Denial of service | Can a user delete others' notes? (authorization, so yes, in scope) | `DELETE /api/notes/{id}`, GraphQL `DeleteNote` |
| Elevation of privilege | Can a user call admin routes or become admin? | `GET /api/admin/users`, `PATCH /api/me` |

## 6. Six BOLA families: checklist
- [x] **direct:** `GET /api/notes/{id}`, GraphQL `Note`
- [x] **action:** `PATCH` and `DELETE /api/notes/{id}`, GraphQL `DeleteNote`
- [x] **tenant:** `GET /api/orgs/{org}/members`
- [x] **workflow:** `GET /api/projects/2` (archived)
- [x] **chained:** `GET /api/orgs/{org}/note-ids` then `GET /api/notes/{id}`
- [x] **rebinding:** `POST /api/notes` with `owner`
- [x] **BFLA:** `GET /api/admin/users`
- [x] **mass assignment:** `PATCH /api/me` with `role`

## 7. Out of scope
The `/api/_reset` test route; anything not on localhost.
