# Security policy

## Reporting a vulnerability in authzhunt

Please use GitHub's private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. Don't open a public issue for security problems.

Include what you found, how to reproduce it, and the version (`authzhunt --version`). You can expect a first reply within 7 days. Fixes go into the latest release only.

Examples of what counts:

- a way to make authzhunt send requests to a non-local host despite the host guard;
- tokens or other identity headers ending up in `report.html`, `report.md`, `results.json` or `results.sarif`;
- script execution or HTML injection in `report.html` from content in a target's responses;
- unsafe YAML loading or path handling in config, requests, recipe or spec files.

The demo API in `authzhunt/testbed.py` is deliberately vulnerable. Its planted bugs are not security issues.

## Using authzhunt responsibly

Only test apps you run yourself or have written permission to test. If you find a vulnerability in someone else's software, report it privately to its maintainers and give them time to fix it before publishing details.
