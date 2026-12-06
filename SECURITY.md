# Security policy

UNPLUG processes exports that contain attacker-controlled text (device names, user agents) and writes a PowerShell script that changes your tenant when you run it, so we treat its own security seriously.

## Reporting a vulnerability

Please **don't open a public issue**. Use GitHub's private reporting: **Security tab > Report a vulnerability**. Include steps to reproduce and `unplug --version`. We aim to acknowledge within 3 business days.

## What counts

- Text from an export executing as code or markup in a report, the web app or a spreadsheet
- Text from an export breaking out of a string in the generated PowerShell script
- The remediation script changing anything without `-Execute`, or without a YES (unless `-Force`)
- The web app being reachable from another host, or usable without the access key
- Share-safe copies leaking account names, tenant names, your device names or your IP addresses
- Uploads or extracted zip contents written outside UNPLUG's temp folder, or left behind
- Crashes or resource exhaustion from crafted files that get past the caps

## Design commitments

- UNPLUG never signs in to a tenant, makes no network calls and has no telemetry or update checks
- The export script is read-only (GET requests only)
- The remediation script is a dry run by default, asks before each change, saves evidence first and asks for write scopes only with `-Execute`
- Loopback-only web app with a one-time access key, CSRF and Host checks, and a hash-pinned CSP with no `unsafe-inline`
- Exports render export-derived text as text; spreadsheet cells that look like formulas are stored as text
- Small, well-known dependencies watched by Dependabot; CI runs tests, `pip-audit`, and parses the PowerShell scripts with PSScriptAnalyzer
