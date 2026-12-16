# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""Decide what one replayed response means.

The rule of thumb: a status code alone is weak evidence (many apps return 200
with an empty body, or 404 for "not yours"). A canary from someone else's
object in the response is strong evidence. So canaries decide "LEAK"; status
codes only decide "DENIED" or "check by hand".
"""
from __future__ import annotations

import difflib
import json
from enum import Enum

from .config import Canary


class Verdict(str, Enum):
    LEAK = "LEAK"                          # response holds data the caller must not see
    VULNERABLE_ACTION = "VULNERABLE_ACTION"  # state change confirmed by the verify check
    ACCEPTED_NO_EFFECT = "ACCEPTED_NO_EFFECT"  # 2xx, but verify shows nothing changed
    ACCEPTED_UNVERIFIED = "ACCEPTED_UNVERIFIED"  # 2xx on a state change with no verify check
    ALLOWED_NO_LEAK = "ALLOWED_NO_LEAK"    # 2xx read without a foreign canary: look by hand
    DENIED = "DENIED"
    EXPECTED_ALLOWED = "EXPECTED_ALLOWED"  # this identity is meant to have access
    ERROR = "ERROR"                        # 5xx or network failure
    BASELINE_FAILED = "BASELINE_FAILED"    # the owner's own request didn't work: fix the session first
    VERIFY_INVALID = "VERIFY_INVALID"      # the verify check already "passed" before the attack
    OWNER = "OWNER"


# Verdicts that go to the findings list for a human to confirm.
CANDIDATES = {Verdict.LEAK, Verdict.VULNERABLE_ACTION}
# Verdicts worth a manual look but not claimed as findings.
REVIEW = {Verdict.ACCEPTED_UNVERIFIED, Verdict.ALLOWED_NO_LEAK, Verdict.ACCEPTED_NO_EFFECT,
          Verdict.ERROR, Verdict.VERIFY_INVALID, Verdict.BASELINE_FAILED}



def find_canaries(body: str, hidden: list[Canary]) -> list[Canary]:
    return [c for c in hidden if c.value in body]


def normalise(body: str) -> str:
    """Make two responses comparable: sorted JSON keys, else raw text."""
    try:
        return json.dumps(json.loads(body), sort_keys=True)
    except (ValueError, TypeError):
        return body


def similarity(a: str, b: str, limit: int = 20000) -> float:
    a, b = normalise(a)[:limit], normalise(b)[:limit]
    if not a and not b:
        return 1.0
    return round(difflib.SequenceMatcher(None, a, b, autojunk=False).ratio(), 3)


def classify_read(status: int, body: str, hidden: list[Canary]) -> tuple[Verdict, list[Canary]]:
    found = find_canaries(body, hidden)
    if found:
        return Verdict.LEAK, found
    if status >= 500:
        return Verdict.ERROR, []
    if status >= 300:  # redirects (usually to a login page) and 4xx refusals
        return Verdict.DENIED, []
    return Verdict.ALLOWED_NO_LEAK, []


def classify_action(status: int, body: str, hidden: list[Canary],
                    verify_result: bool | None) -> tuple[Verdict, list[Canary]]:
    found = find_canaries(body, hidden)
    if found:
        return Verdict.LEAK, found
    if status >= 500:
        return Verdict.ERROR, []
    if status >= 300:
        # Even a refused request can change state in a buggy app; trust verify if it ran.
        if verify_result:
            return Verdict.VULNERABLE_ACTION, []
        return Verdict.DENIED, []
    if verify_result is None:
        return Verdict.ACCEPTED_UNVERIFIED, []
    return (Verdict.VULNERABLE_ACTION if verify_result else Verdict.ACCEPTED_NO_EFFECT), []
