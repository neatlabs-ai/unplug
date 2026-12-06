# Changelog

## 0.1.0 (December 2026)

First release.

- Reads Entra admin center, Microsoft Graph and Sentinel exports (CSV, JSON, JSONL, UTF-8/UTF-16, zips); works out what each file is from its columns
- Scores every device against the November 2026 device-code phishing campaign (15 indicators, including a corporate-device reducer), with plain-language reasons and evidence
- Detects the device-code to Device Registration Service hand-off from a new IP, including when no device is on record
- Shows what flagged devices accessed afterwards
- Generates an ordered, dry-run-by-default PowerShell clean-up script, a KQL hunt pack and prevention guidance
- Reports in HTML, PDF, Word, Excel, Markdown, CSV and JSON, each with a share-safe TLP:GREEN copy that keeps attacker indicators
- Local web app (loopback only, one-time key) and command line with MSP mode (`--per-tenant`), allowlists and `--fail-on`
- Read-only `Export-UnplugData.ps1`
