# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""Replay each recorded request as every identity and judge the responses."""
from __future__ import annotations

import json
import re
import shlex
import time
from dataclasses import dataclass, field

import httpx

from .config import ConfigError, TargetConfig, check_host_allowed
from .oracle import Verdict, classify_action, classify_read, similarity
from .requests_file import Check, ReplayRequest, substitute
from .seed import dig


def graphql_denied(text: str) -> bool:
    """GraphQL servers often refuse with HTTP 200 and an `errors` list. Count a
    response as denied when it has errors and no non-null data."""
    try:
        data = json.loads(text)
    except ValueError:
        return False
    if not isinstance(data, dict) or not data.get("errors"):
        return False
    payload = data.get("data")
    if payload is None:
        return True
    return isinstance(payload, dict) and all(v is None for v in payload.values())


@dataclass
class Result:
    request_id: str
    family: str
    method: str
    path: str
    identity: str
    status: int | None
    verdict: Verdict
    detail: str = ""
    similarity_to_owner: float | None = None
    canaries_found: list[str] = field(default_factory=list)
    curl: str = ""
    operation: str = ""  # GraphQL operation name, if any


class Runner:
    def __init__(self, config: TargetConfig, client: httpx.Client | None = None):
        self.cfg = config
        self.client = client or httpx.Client(timeout=config.timeout_seconds, follow_redirects=False)
        self.vars = dict(config.variables)  # config variables plus this request's harvested ones
        self.session: dict[str, dict[str, str]] = {}  # identity -> headers from its last login
        self.logged_in_at: dict[str, float] = {}
        self.logins = 0

    # ------------------------------------------------------------ sessions
    def login(self, identity: str) -> None:
        """Log an identity in with its config's login block and keep the session header."""
        spec = self.cfg.identities[identity].login
        if spec is None:
            return
        headers = {"Content-Type": "application/json"} if spec.body else {}
        r = self.client.request(spec.method, self._url(spec.path), headers=headers,
                                content=spec.body.encode() if spec.body else None)
        self.client.cookies.clear()
        if not 200 <= r.status_code < 300:
            raise ConfigError(f"login for '{identity}' returned {r.status_code}; check its login block")
        if spec.cookie:
            token = r.cookies.get(spec.cookie)
        else:
            try:
                token = dig(r.json(), spec.token or "")
            except ValueError:
                token = None
        if token is None or isinstance(token, (dict, list)):
            where = f"cookie '{spec.cookie}'" if spec.cookie else f"'{spec.token}' in the JSON"
            raise ConfigError(f"login for '{identity}' worked but no token was found at {where}")
        value = spec.value.replace("{token}", str(token)).replace("{cookie}", spec.cookie or "")
        self.session[identity] = {spec.header: value}
        self.logged_in_at[identity] = time.monotonic()
        self.logins += 1

    def _ensure_session(self, identity: str) -> None:
        spec = self.cfg.identities[identity].login
        if spec is None:
            return
        age = time.monotonic() - self.logged_in_at.get(identity, float("-inf"))
        if identity not in self.session or (spec.refresh_after is not None and age >= spec.refresh_after):
            self.login(identity)

    def preflight(self) -> None:
        """Fail fast, with a plain message, when the app isn't reachable at all."""
        try:
            self.client.request("GET", self._url("/"))
        except httpx.HTTPError as e:
            raise ConfigError(f"can't reach the app at {self.cfg.base_url} ({type(e).__name__}). "
                              "Is it running, and is base_url right?") from e
        finally:
            self.client.cookies.clear()

    # ------------------------------------------------------------ sending
    def _headers_for(self, identity: str, base: dict[str, str]) -> dict[str, str]:
        headers = {k: v for k, v in base.items() if k.lower() not in self.cfg.auth_headers}
        headers.update(self.cfg.identities[identity].headers)
        headers.update(self.session.get(identity, {}))
        return headers

    def _url(self, path: str) -> str:
        url = self.cfg.base_url + substitute(path, self.vars)
        check_host_allowed(url, self.cfg.allowed_hosts)
        return url

    def send(self, method: str, path: str, identity: str, headers: dict[str, str] | None = None,
             body: str | None = None) -> httpx.Response:
        if self.cfg.delay_seconds:
            time.sleep(self.cfg.delay_seconds)
        self._ensure_session(identity)
        text = substitute(body, self.vars) if body else None
        content = text.encode() if text else None
        sent = dict(headers or {})
        if text and not any(k.lower() == "content-type" for k in sent) and text.lstrip()[:1] in ("{", "["):
            sent["Content-Type"] = "application/json"
        r = self._request(method, path, identity, sent, content)
        if r.status_code == 401 and self.cfg.identities[identity].login is not None:
            # The session may have expired mid-run. Log in once more and retry; a second
            # 401 is a real refusal.
            self.login(identity)
            r = self._request(method, path, identity, sent, content)
        return r

    def _request(self, method: str, path: str, identity: str, headers: dict[str, str],
                 content: bytes | None) -> httpx.Response:
        try:
            return self.client.request(method, self._url(path), headers=self._headers_for(identity, headers),
                                       content=content)
        finally:
            # httpx keeps cookies between requests. Clearing them stops one identity's session
            # cookie from riding along on the next identity's request.
            self.client.cookies.clear()

    def curl_for(self, req: ReplayRequest, identity: str) -> str:
        """A curl line to reproduce by hand. Identity header values are left as
        placeholders so tokens never land in a report."""
        parts = ["curl", "-i", "-X", req.method, shlex.quote(self._url(req.path))]
        for k, v in req.headers.items():
            if k.lower() not in self.cfg.auth_headers:
                parts += ["-H", shlex.quote(f"{k}: {v}")]
        ident = self.cfg.identities[identity]
        names = list(ident.headers) + ([ident.login.header] if ident.login else [])
        for k in dict.fromkeys(names):
            parts += ["-H", shlex.quote(f"{k}: <{identity} {k.lower()}>")]
        if req.body:
            body = substitute(req.body, self.vars)
            if not any(k.lower() == "content-type" for k in req.headers) and body.lstrip()[:1] in ("{", "["):
                parts += ["-H", shlex.quote("Content-Type: application/json")]
            parts += ["--data-raw", shlex.quote(body)]
        return " ".join(parts)

    def check(self, chk: Check) -> bool:
        """True when the state described by the check holds (i.e. the attack worked)."""
        r = self.send(chk.method, chk.path, chk.as_identity, body=chk.body)
        if chk.expect_status is not None and r.status_code != chk.expect_status:
            return False
        text = r.text
        if any(s not in text for s in chk.expect_contains):
            return False
        if any(re.search(pat, text, re.S) is None for pat in chk.expect_match):
            return False
        return not any(s in text for s in chk.expect_absent)

    def _harvest(self, req: ReplayRequest) -> str | None:
        """Run the request's harvest steps. Returns a problem description, or None."""
        self.vars = dict(self.cfg.variables)
        for h in req.harvest:
            try:
                r = self.send(h.method, h.path, h.as_identity)
            except httpx.HTTPError as e:
                return f"harvest {h.method} {h.path} as {h.as_identity} failed: {e}"
            if not 200 <= r.status_code < 300:
                return (f"harvest {h.method} {h.path} as {h.as_identity} returned {r.status_code}, "
                        "so the chain is closed at that step")
            try:
                data = r.json()
            except ValueError:
                return f"harvest {h.method} {h.path} as {h.as_identity} didn't return JSON"
            for var, path in h.save.items():
                val = dig(data, path)
                if val is None or isinstance(val, (dict, list)):
                    return f"harvest {h.method} {h.path}: nothing plain at '{path}'"
                self.vars[var] = str(val)
        return None

    def _reset(self, req: ReplayRequest) -> None:
        for step in req.reset:
            self.send(step.method, step.path, step.as_identity, body=step.body)

    # ------------------------------------------------------------ running
    def run_request(self, req: ReplayRequest) -> list[Result]:
        results: list[Result] = []
        if req.only_as:
            attackers = [i for i in self.cfg.identities if i in req.only_as]
        else:
            attackers = [i for i in self.cfg.identities if i != req.owner]

        def result(identity, status, verdict, detail="", sim=None, found=()):
            return Result(req.id, req.family, req.method, req.path, identity, status, verdict, detail, sim,
                          [c.value for c in found], self.curl_for(req, identity), req.operation)

        problem = self._harvest(req)
        if problem:
            self.vars = dict(self.cfg.variables)
            return [Result(req.id, req.family, req.method, req.path, h.as_identity, None, Verdict.ERROR, problem,
                           operation=req.operation)
                    for h in req.harvest[:1]]

        owner_body = ""
        if not req.state_changing:
            try:
                base = self.send(req.method, req.path, req.owner, req.headers, req.body)
            except httpx.HTTPError as e:
                return [result(req.owner, None, Verdict.BASELINE_FAILED, f"owner request failed: {e}")]
            if not 200 <= base.status_code < 300 or (req.graphql_kind and graphql_denied(base.text)):
                return [result(req.owner, base.status_code, Verdict.BASELINE_FAILED,
                               "the owner can't do this request; refresh the session or fix the path")]
            owner_body = base.text
            mine = [c for c in self.cfg.canaries if c.owner == req.owner and c.value in owner_body]
            note = "" if mine else ("no canary of the owner in this response, so leaks here can't be "
                                    "detected automatically; seed one into this object")
            results.append(result(req.owner, base.status_code, Verdict.OWNER, note))
        else:
            if req.owner not in attackers:
                results.append(result(req.owner, None, Verdict.OWNER, "not sent: it changes state"))
            try:
                already = req.verify is not None and self.check(req.verify)
            except httpx.HTTPError as e:
                return results + [result(a, None, Verdict.ERROR, f"verify check failed: {e}") for a in attackers]
            if already:
                return results + [result(a, None, Verdict.VERIFY_INVALID,
                                         "the verify check already holds before any attack; fix it")
                                  for a in attackers]

        for identity in attackers:
            if identity in req.allowed:
                results.append(result(identity, None, Verdict.EXPECTED_ALLOWED, "marked allowed; not tested"))
                continue
            hidden = self.cfg.canaries_hidden_from(identity)
            try:
                r = self.send(req.method, req.path, identity, req.headers, req.body)
            except httpx.HTTPError as e:
                results.append(result(identity, None, Verdict.ERROR, f"request failed: {e}"))
                continue
            status = r.status_code
            gql_refused = bool(req.graphql_kind) and 200 <= status < 300 and graphql_denied(r.text)
            if gql_refused:
                status = 403  # judged as a refusal; the real status still shows in the report
            if req.state_changing:
                try:
                    verified = self.check(req.verify) if req.verify is not None else None
                except httpx.HTTPError as e:
                    results.append(result(identity, r.status_code, Verdict.ERROR, f"verify check failed: {e}"))
                    continue
                verdict, found = classify_action(status, r.text, hidden, verified)
                try:
                    self._reset(req)
                except httpx.HTTPError as e:
                    verdict, found = Verdict.ERROR, []
                    results.append(result(identity, r.status_code, verdict,
                                          f"reset failed, so later results for this request can't be trusted: {e}"))
                    continue
                detail = {True: "verify check shows the change happened",
                          False: "verify check shows no change",
                          None: "2xx but no verify check; confirm by hand"}[verified] \
                    if verdict not in (Verdict.DENIED, Verdict.ERROR) else ""
                results.append(result(identity, r.status_code, verdict, detail, None, found))
            else:
                verdict, found = classify_read(status, r.text, hidden)
                sim = similarity(owner_body, r.text)
                detail = "GraphQL errors and no data" if gql_refused and verdict is Verdict.DENIED else ""
                if verdict is Verdict.LEAK:
                    detail = "response contains data seeded for " + ", ".join(sorted({c.owner for c in found}))
                elif verdict is Verdict.ALLOWED_NO_LEAK and sim >= 0.9:
                    detail = "2xx and almost the same as the owner's response; look by hand"
                results.append(result(identity, r.status_code, verdict, detail, sim, found))
        return results

    def run(self, requests: list[ReplayRequest]) -> list[Result]:
        out: list[Result] = []
        for req in requests:
            try:
                out.extend(self.run_request(req))
            finally:
                self.vars = dict(self.cfg.variables)
        return out
