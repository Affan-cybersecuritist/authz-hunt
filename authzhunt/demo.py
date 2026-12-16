# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""`authzhunt demo`: start the bundled vulnerable API on localhost and scan it.

One command shows the whole tool working: it needs no app, no Burp and no
setup, which is also what CI uses to check that the reports still come out
right. Needs the demo extra: pip install "authzhunt[demo]".
"""
from __future__ import annotations

import socket
import threading
import time
from importlib.resources import files
from pathlib import Path

import yaml

from .config import parse_config
from .engine import Result, Runner
from .requests_file import load_requests

EXAMPLES = files("authzhunt") / "examples"
DEMO_REQUESTS = ("notes-api.requests.yaml", "notes-api.mutations.yaml", "notes-api.graphql.yaml")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def serve(hardened: bool = False, port: int | None = None):
    """Run the demo API in a background thread. Returns (server, thread, base_url)."""
    try:
        import uvicorn

        from .testbed import create_app
    except ImportError as e:  # pragma: no cover - depends on the environment
        raise SystemExit('The demo needs FastAPI and uvicorn: pip install "authzhunt[demo]"') from e
    port = port or free_port()
    server = uvicorn.Server(uvicorn.Config(create_app(hardened=hardened), host="127.0.0.1", port=port,
                                           log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(200):
        if server.started:
            break
        time.sleep(0.05)
    else:
        raise SystemExit("the demo API didn't start")
    return server, thread, f"http://127.0.0.1:{port}"


def run_demo(hardened: bool = False) -> tuple[list[Result], str, list[Path]]:
    """Scan the demo API. Returns (results, target name, request files used)."""
    server, thread, url = serve(hardened)
    try:
        data = yaml.safe_load((EXAMPLES / "notes-api.config.yaml").read_text())
        data["base_url"] = url
        data["name"] = "notes-api demo (" + ("hardened" if hardened else "vulnerable") + ")"
        cfg = parse_config(data)
        paths = [Path(str(EXAMPLES / name)) for name in DEMO_REQUESTS]
        reqs = [r for p in paths for r in load_requests(p, set(cfg.identities))]
        return Runner(cfg).run(reqs), cfg.name, paths
    finally:
        server.should_exit = True
        thread.join(5)
