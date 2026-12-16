# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
import pytest

from authzhunt.demo import serve


@pytest.fixture(scope="session")
def vulnerable_url():
    server, t, url = serve(hardened=False)
    yield url
    server.should_exit = True
    t.join(5)


@pytest.fixture(scope="session")
def hardened_url():
    server, t, url = serve(hardened=True)
    yield url
    server.should_exit = True
    t.join(5)
