# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mohamed Affan
"""authzhunt: replay-and-diff harness for authorization testing of locally run apps."""
__version__ = "0.4.1"
__author__ = "Mohamed Affan"
__url__ = "https://github.com/Affan-cybersecuritist/authz-hunt"


def signature() -> str:
    """The line every report ends with, so a report says where it came from."""
    return f"authzhunt {__version__} by {__author__} · {__url__}"


def signed(markdown: str) -> str:
    """Add the signature line to the end of a Markdown report."""
    return markdown.rstrip("\n") + f"\n\n---\n{signature()}\n"
