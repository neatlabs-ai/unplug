# Contributing

Thanks for helping. The most useful contributions are:

- **New indicators** as the campaign changes (new name patterns, builds, user agents), each with a public source
- **Export formats** UNPLUG doesn't read yet: share a *synthetic* sample of the column layout, never real data
- **False positives**: tell us which indicators fired (IDs and points from the "Why this score" panel), not who it was

## Development

```sh
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q
unplug demo
```

## Rules

- No real tenant data anywhere in the repo. Tests use `unplug.demo`, `.example` domains and RFC 5737 addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- UNPLUG stays read-only: it doesn't sign in to tenants or call Microsoft APIs itself.
- Export-derived text is rendered with `textContent` in the HTML and escaped in every other format; PowerShell values go through `_ps()`.
- A new indicator needs a test, a plain-language title and detail, an entry in `docs/FINDINGS.md` and in `report.METHOD`, and a public source in the PR.
