"""Replay each recorded request as every identity and judge the responses."""
from __future__ import annotations

import json
import shlex
import time
from dataclasses import dataclass, field

import httpx

from .config import TargetConfig, check_host_allowed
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

    # ------------------------------------------------------------ sending
    def _headers_for(self, identity: str, base: dict[str, str]) -> dict[str, str]:
        headers = {k: v for k, v in base.items() if k.lower() not in self.cfg.auth_headers}
        headers.update(self.cfg.identities[identity].headers)
        return headers

    def _url(self, path: str) -> str:
        url = self.cfg.base_url + substitute(path, self.vars)
        check_host_allowed(url, self.cfg.allowed_hosts)
        return url

    def send(self, method: str, path: str, identity: str, headers: dict[str, str] | None = None,
             body: str | None = None) -> httpx.Response:
        if self.cfg.delay_seconds:
            time.sleep(self.cfg.delay_seconds)
        content = substitute(body, self.vars).encode() if body else None
        return self.client.request(method, self._url(path), headers=self._headers_for(identity, headers or {}),
                                   content=content)

    def curl_for(self, req: ReplayRequest, identity: str) -> str:
        """A curl line to reproduce by hand. Identity header values are left as
        placeholders so tokens never land in a report."""
        parts = ["curl", "-i", "-X", req.method, shlex.quote(self._url(req.path))]
        for k, v in req.headers.items():
            if k.lower() not in self.cfg.auth_headers:
                parts += ["-H", shlex.quote(f"{k}: {v}")]
        for k in self.cfg.identities[identity].headers:
            parts += ["-H", shlex.quote(f"{k}: <{identity} {k.lower()}>")]
        if req.body:
            parts += ["--data-raw", shlex.quote(substitute(req.body, self.vars))]
        return " ".join(parts)

    def check(self, chk: Check) -> bool:
        """True when the state described by the check holds (i.e. the attack worked)."""
        r = self.send(chk.method, chk.path, chk.as_identity)
        if chk.expect_status is not None and r.status_code != chk.expect_status:
            return False
        text = r.text
        if any(s not in text for s in chk.expect_contains):
            return False
        if any(s in text for s in chk.expect_absent):
            return False
        return True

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
            self.send(step.method, step.path, step.as_identity)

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
            if req.verify is not None and self.check(req.verify):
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
                verified = self.check(req.verify) if req.verify is not None else None
                verdict, found = classify_action(status, r.text, hidden, verified)
                self._reset(req)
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
