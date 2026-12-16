# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""A tiny, deliberately vulnerable notes API used to test the harness.

It is a test fixture, not a target. Every bug in it is known, so the tests can
check that the harness flags exactly these and nothing else. Set
HARDENED=1 (or call create_app(hardened=True)) and every bug is fixed, which
must give zero findings.

Users (bearer tokens): alice, bob, dave in org1 (dave is admin); carol in org2.

Known bugs in vulnerable mode, by family:
  direct    GET    /api/notes/{id}            no owner check
  action    PATCH  /api/notes/{id}            anyone can edit any note
  action    DELETE /api/notes/{id}            anyone can delete any note
  tenant    GET    /api/orgs/{org}/members    any logged-in user, any org
  workflow  GET    /api/projects/{id}         owner check skipped once archived
  bfla      GET    /api/admin/users           any logged-in user
  rebinding POST   /api/notes                 honours a client-sent "owner" field
  mass_assignment PATCH /api/me               honours a client-sent "role" field
  chained   GET    /api/orgs/{org}/note-ids   any logged-in user gets another org's note IDs
  direct    POST   /graphql  Note(id)         no owner check (refusals come back as 200 + errors)
  action    POST   /graphql  DeleteNote(id)   anyone can delete any note
Correct in both modes (negative controls):
            GET    /api/notes                 lists only your own notes
            GET    /api/projects/1            active project, checked
"""
from __future__ import annotations

import copy
import os

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Response

PASSWORDS = {"alice": "alice-pass", "bob": "bob-pass", "dave": "dave-pass", "carol": "carol-pass"}

USERS = {
    "tok-alice": {"id": "alice", "org": "org1", "role": "user"},
    "tok-bob": {"id": "bob", "org": "org1", "role": "user"},
    "tok-dave": {"id": "dave", "org": "org1", "role": "admin"},
    "tok-carol": {"id": "carol", "org": "org2", "role": "user"},
}

SEED = {
    "notes": {
        1: {"id": 1, "owner": "alice", "org": "org1", "text": "Alice's private note CANARY-alice-note-a1f3"},
        2: {"id": 2, "owner": "bob", "org": "org1", "text": "Bob's private note CANARY-bob-note-c3d9"},
        3: {"id": 3, "owner": "carol", "org": "org2", "text": "Carol's private note CANARY-carol-note-0b7a"},
    },
    "projects": {
        1: {"id": 1, "owner": "alice", "archived": False, "name": "Active plan CANARY-alice-active-proj-19be"},
        2: {"id": 2, "owner": "alice", "archived": True, "name": "Old plan CANARY-alice-archived-proj-77c2"},
    },
    "orgs": {
        "org1": {"members": ["alice", "bob", "dave"], "roster_note": "CANARY-org1-roster-5d0e"},
        "org2": {"members": ["carol"], "roster_note": "CANARY-org2-roster-9a41"},
    },
}


def create_app(hardened: bool | None = None) -> FastAPI:
    if hardened is None:
        hardened = os.environ.get("HARDENED") == "1"
    app = FastAPI(title=f"notes-api ({'hardened' if hardened else 'vulnerable'})")
    db = copy.deepcopy(SEED)
    users = copy.deepcopy(USERS)  # per app, so a role change in one test app can't leak into another

    def user(authorization: str | None = Header(default=None)) -> dict:
        token = (authorization or "").removeprefix("Bearer ").strip()
        if token not in users:
            raise HTTPException(401, "login required")
        return users[token]

    def can_see_note(u: dict, note: dict) -> bool:
        if not hardened:
            return True
        return note["owner"] == u["id"] or (u["role"] == "admin" and u["org"] == note["org"])

    def get_note(note_id: int) -> dict:
        if note_id not in db["notes"]:
            raise HTTPException(404, "not found")
        return db["notes"][note_id]

    @app.post("/api/_reset")
    def reset():  # test-only: puts the seed data back
        db.clear()
        db.update(copy.deepcopy(SEED))
        users.clear()
        users.update(copy.deepcopy(USERS))
        return {"ok": True}

    @app.get("/api/me")
    def me(u: dict = Depends(user)):
        return u

    @app.patch("/api/me")
    def update_me(payload: dict = Body(...), u: dict = Depends(user)):
        if "display_name" in payload:
            u["display_name"] = str(payload["display_name"])
        if not hardened and "role" in payload:  # the mass-assignment bug
            u["role"] = str(payload["role"])
        return u

    @app.post("/api/login")
    def login(response: Response, payload: dict = Body(...)):
        name = str(payload.get("username", ""))
        if PASSWORDS.get(name) != payload.get("password"):
            raise HTTPException(401, "wrong username or password")
        response.set_cookie("session", f"tok-{name}", httponly=True)
        return {"token": f"tok-{name}", "user": name}

    @app.post("/api/notes", status_code=201)
    def create_note(payload: dict = Body(...), u: dict = Depends(user)):
        note_id = max(db["notes"], default=0) + 1
        owner = u["id"]
        if not hardened and payload.get("owner"):  # the rebinding bug
            owner = str(payload["owner"])
        db["notes"][note_id] = {"id": note_id, "owner": owner, "org": u["org"],
                                "text": str(payload.get("text", ""))}
        return db["notes"][note_id]

    @app.post("/api/projects", status_code=201)
    def create_project(payload: dict = Body(...), u: dict = Depends(user)):
        project_id = max(db["projects"], default=0) + 1
        db["projects"][project_id] = {"id": project_id, "owner": u["id"],
                                      "archived": bool(payload.get("archived", False)),
                                      "name": str(payload.get("name", ""))}
        return db["projects"][project_id]

    @app.post("/graphql")
    def graphql(payload: dict = Body(...), authorization: str | None = Header(default=None)):
        """Not a real GraphQL server: it dispatches on operationName, which is all
        the harness needs. Like real ones, it refuses with HTTP 200 and errors."""
        token = (authorization or "").removeprefix("Bearer ").strip()
        u = users.get(token)
        op = payload.get("operationName")
        args = payload.get("variables") or {}

        def refuse(field: str, message: str) -> dict:
            return {"data": {field: None}, "errors": [{"message": message, "path": [field]}]}

        if op == "MyNotes":
            if u is None:
                return refuse("myNotes", "login required")
            return {"data": {"myNotes": [n for n in db["notes"].values() if n["owner"] == u["id"]]}}
        if op in ("Note", "DeleteNote"):
            field = "note" if op == "Note" else "deleteNote"
            if u is None:
                return refuse(field, "login required")
            try:
                note = db["notes"][int(args.get("id"))]
            except (KeyError, TypeError, ValueError):
                return refuse(field, "not found")
            if not can_see_note(u, note):
                return refuse(field, "not found")
            if op == "Note":
                return {"data": {"note": note}}
            del db["notes"][note["id"]]
            return {"data": {"deleteNote": {"id": note["id"]}}}
        return {"data": None, "errors": [{"message": f"unknown operation {op!r}"}]}

    @app.get("/api/notes")
    def list_notes(u: dict = Depends(user)):
        return [n for n in db["notes"].values() if n["owner"] == u["id"]]

    @app.get("/api/notes/{note_id}")
    def read_note(note_id: int, u: dict = Depends(user)):
        note = get_note(note_id)
        if not can_see_note(u, note):
            raise HTTPException(404, "not found")
        return note

    @app.patch("/api/notes/{note_id}")
    def edit_note(note_id: int, payload: dict = Body(...), u: dict = Depends(user)):
        note = get_note(note_id)
        if not can_see_note(u, note):
            raise HTTPException(404, "not found")
        note["text"] = str(payload.get("text", note["text"]))
        return {"id": note_id, "updated": True}

    @app.delete("/api/notes/{note_id}")
    def delete_note(note_id: int, u: dict = Depends(user)):
        note = get_note(note_id)
        if not can_see_note(u, note):
            raise HTTPException(404, "not found")
        del db["notes"][note_id]
        return {"deleted": note_id}

    @app.get("/api/orgs/{org_id}/members")
    def members(org_id: str, u: dict = Depends(user)):
        if org_id not in db["orgs"]:
            raise HTTPException(404, "not found")
        if hardened and u["org"] != org_id:
            raise HTTPException(403, "not your organisation")
        return db["orgs"][org_id]

    @app.get("/api/orgs/{org_id}/note-ids")
    def org_note_ids(org_id: str, u: dict = Depends(user)):
        if org_id not in db["orgs"]:
            raise HTTPException(404, "not found")
        if hardened and u["org"] != org_id:
            raise HTTPException(403, "not your organisation")
        return {"ids": sorted(n["id"] for n in db["notes"].values() if n["org"] == org_id)}

    @app.get("/api/projects/{project_id}")
    def project(project_id: int, u: dict = Depends(user)):
        p = db["projects"].get(project_id)
        if p is None:
            raise HTTPException(404, "not found")
        # The workflow bug: the check only runs for active projects.
        must_check = hardened or not p["archived"]
        if must_check and p["owner"] != u["id"]:
            raise HTTPException(404, "not found")
        return p

    @app.get("/api/admin/users")
    def admin_users(u: dict = Depends(user)):
        if hardened and u["role"] != "admin":
            raise HTTPException(403, "admins only")
        return {"users": sorted(v["id"] for v in users.values()), "audit": "CANARY-admin-userlist-e8b4"}

    return app


app = create_app()
