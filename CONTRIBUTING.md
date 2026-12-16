# Contributing

Bug reports, ideas and pull requests are welcome.

## Setup

```bash
git clone https://github.com/Affan-cybersecuritist/authz-hunt
cd authz-hunt
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Before you open a pull request

```bash
ruff check .
mypy authzhunt
pytest --cov
```

CI runs the same checks on Python 3.10 to 3.15.

## Changing how results are judged

The oracle decides what counts as a finding, so changes to `oracle.py` or `engine.py` need a test against the demo API:

- if you add a new kind of bug, plant it in `authzhunt/testbed.py` (vulnerable mode only), fix it in hardened mode, and add it to the expected results in `tests/test_demo_api.py`;
- hardened mode must still give zero candidate findings.

## Ground rules

- Keep the host guard. Pull requests that let authzhunt reach public hosts won't be merged.
- Never commit real tokens, HAR captures or details of unfixed bugs in other projects.
