## What this changes

## Checklist
- [ ] `pytest` passes
- [ ] No real tenant data in tests: use `unplug.demo`, `example` domains and RFC 5737 addresses
- [ ] UNPLUG still never signs in to a tenant or changes anything itself
- [ ] Export-derived text is rendered with `textContent` / escaped in every export; PowerShell strings use `_ps()`
- [ ] New indicators: test, plain-language title and detail, entry in docs/FINDINGS.md and the Method table, public source
