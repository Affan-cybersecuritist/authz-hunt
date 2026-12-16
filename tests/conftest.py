import socket
import sys
import threading
import time
from pathlib import Path

import pytest
import uvicorn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from testbed.notes_api import create_app  # noqa: E402


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _serve(hardened: bool):
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(create_app(hardened=hardened), host="127.0.0.1", port=port,
                                           log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    return server, t, f"http://127.0.0.1:{port}"


@pytest.fixture(scope="session")
def vulnerable_url():
    server, t, url = _serve(False)
    yield url
    server.should_exit = True
    t.join(5)


@pytest.fixture(scope="session")
def hardened_url():
    server, t, url = _serve(True)
    yield url
    server.should_exit = True
    t.join(5)
