# UNPLUG

**Find the rogue devices a device-code phish left in your Microsoft Entra ID, see exactly why each one was flagged, and get the clean-up in the right order.**

Free, open source (MIT), runs on your own computer. UNPLUG reads exports you already have. It never signs in to your tenant and never changes anything.

![UNPLUG overview](docs/img/overview.png)

## Why this exists

In November 2026, [Huntress reported](https://www.huntress.com/blog/device-code-phishing-m365-registrations) a device-code phishing campaign that planted **468 rogue devices across 305 organisations**. The steps:

1. Someone gets a message asking them to enter a code at `microsoft.com/devicelogin`. The page is real and MFA works as normal, but the sign-in goes to the attacker's session.
2. A script ([ROADtools](https://github.com/dirkjanm/ROADtools)) uses that session to **register a device** in the victim's Entra ID.
3. The device gets its own long-lived token. **A password reset doesn't remove it.** The attacker keeps reading mail, OneDrive and SharePoint until someone deletes the device.

The rogue devices have tells: names like `MH-51FB898341CEA47A`, the old Windows build `10.0.19041.928` hard-coded in ROADtools, no hardware ID, and a registration that comes from a different IP minutes after the device-code sign-in. Finding them by hand means cross-referencing three different logs. UNPLUG does that for you, and also checks the near-misses: tools change, so a device with only some of the tells still gets scored.

## What you get

- **A verdict for every device**: *likely rogue*, *suspicious*, *worth a look* or *looks normal*, with the points behind each score in plain language. Real corporate machines (hardware ID, managed, compliant) earn points back, so an old-but-legitimate laptop doesn't get flagged as an attack.
- **The hand-off, spotted.** A device-code sign-in followed by a Device Registration Service token from a *different* IP within 45 minutes is the core of the attack. UNPLUG catches it even when no matching device shows up in your export ("token, no device on record").
- **What they touched**: Exchange, SharePoint, Graph and anything else the rogue device signed in to afterwards.
- **A clean-up script, in the right order**: save evidence, delete the device, revoke sessions, then reset credentials and check MFA methods and inbox rules. It's a **dry run until you add `-Execute`**, it asks you to type YES before each change, and it checks you're connected to the right tenant first.
- **Prevention steps**: block device code flow with Conditional Access (and see who uses it today, so you know what to exclude), limit device join, require MFA to register devices.
- **A hunt pack**: KQL for Sentinel / Log Analytics to run the same checks across your full log history.
- **Reports**: interactive HTML, PDF incident brief, Word, Excel, Markdown, CSV and JSON. Every format also comes as a **share-safe copy** (TLP:GREEN) for ISACs, peers or your insurer: users, tenants, your device names and your IP addresses become aliases, while the attacker's device names, builds, user agents and IPs are kept, because those are the indicators other people need.

| Why each device was flagged | Ordered clean-up | Prevention |
|---|---|---|
| ![Device detail](docs/img/device.png) | ![Fix tab](docs/img/fix.png) | ![Prevent tab](docs/img/prevent.png) |

## Install (one command)

You need Python 3.10 or newer. Unzip UNPLUG, open a terminal in the folder, then run:

**Windows (PowerShell)**
```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

**macOS / Linux**
```sh
./install.sh
```

The installer creates a private environment inside the folder (no admin, nothing system-wide). On Windows it also adds an **UNPLUG** shortcut to your desktop. Running it again upgrades in place.

Or with pip: `pip install .` from the folder, then `unplug`.

## Use it

**1. Try the demo** (a fake tenant with three planted rogue devices, a hidden token hand-off and some look-alikes that should *not* be flagged):

```
unplug demo
```

**2. Get your exports** (5 minutes). The easiest way is the bundled read-only script:

```powershell
unplug export-script
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
.\Export-UnplugData.ps1 -Days 30
```

It only uses GET requests (read it first, it's short) and needs a Global Reader or Security Reader sign-in. You can also click through the Entra admin center instead: [QUICKSTART](docs/QUICKSTART.md) has both routes. **Sign-in logs are kept 7 days on free tenants and 30 days on P1/P2, so export soon.**

**3. Hunt.** Double-click UNPLUG (or run `unplug`) and drop the files or a zip of them onto the page. Or use the command line:

```
unplug hunt .\unplug-export --share-safe --open
```

![The UNPLUG app](docs/img/app.png)

### For MSPs

Put each customer's exports in its own folder (or zip) and run:

```
unplug hunt .\customers\* --per-tenant --share-safe -o reports
```

You get one report per customer. If you'd rather have one combined report, leave out `--per-tenant`: UNPLUG then also flags device names that show up in more than one of your tenants (the campaign reused names across organisations), and writes a separate clean-up script for each tenant.

### Command line reference

| Command | What it does |
|---|---|
| `unplug` | Open the local web app (this computer only) |
| `unplug hunt <folders/files/zips>` | Analyse exports and write reports (default: HTML, PDF, Excel, clean-up script, JSON) |
| `  --formats all` | Every format: `html,pdf,docx,xlsx,ps1,kql,md,csv,json` |
| `  --share-safe` / `--share-safe-only` | Also (or only) write the TLP:GREEN copy |
| `  --allow allow.txt` | Devices you've already checked (see below) |
| `  --tenant NAME` / `--per-tenant` | Label one tenant / one report per folder |
| `  --fail-on likely` | Exit with code 3 if anything at that level or worse is found (for scheduled runs) |
| `unplug demo` | Run on the synthetic tenant |
| `unplug export-script` | Write the read-only `Export-UnplugData.ps1` |
| `unplug kql` | Print the Sentinel hunt pack |

### Allowlist

If a device turns out to be fine (an old lab machine, say), add it to a text file and pass it with `--allow` (or upload it in the app):

```
3f2a9c1e-5b7d-4e8f-9a0b-1c2d3e4f5a6b   # Erin's lab laptop, checked 5 Dec
```

Use device IDs. A device's name is chosen by whoever registers it, so an allowlisted **name** on its own never hides a device that otherwise looks rogue.

## Safety, privacy and security

- **Read-only by design.** UNPLUG reads files. It has no Microsoft credentials, makes no network calls and has no telemetry.
- **Local web app.** Listens on 127.0.0.1 only and unlocks with a one-time key in the link printed in your terminal. It checks the Host header (no DNS rebinding) and uses CSRF tokens and a strict content security policy. Uploads go to a private temp folder that's deleted as soon as they've been read, and results stay in memory until you close the app.
- **Hostile input is expected.** Device names and user agents come from the attacker, so every report renders them as text, never markup. The clean-up script puts every name inside escaped single-quoted strings, and spreadsheet cells that look like formulas are stored as text. Zips are extracted safely (no path traversal, no zip bombs).
- **The clean-up script is yours to run.** It's a dry run by default, asks before each change, saves evidence before deleting, only asks for write permissions with `-Execute`, and shows which tenant you're connected to before doing anything.
- **Full reports name people.** They're marked TLP:AMBER, and when the command line writes them on macOS/Linux, only you can read them. Share the share-safe copy instead.

## Limits

- UNPLUG only sees what's in your exports. If sign-in logs have aged out, the hand-off check can't run, and the report tells you which checks ran and what each missing one needs.
- The indicators come from public reporting on this campaign and will drift as attackers change tools. Scores give weight to behaviour (the hand-off, scripted clients), not just names, but a high score is still a lead for a person to confirm, not proof.
- The portal's device download has no hardware IDs. Use the script for the full picture.
- The PowerShell scripts are checked by CI (they're parsed and run through PSScriptAnalyzer on Windows), but run the clean-up as a dry run first and read what it plans to do.

## Learn more

- [QUICKSTART](docs/QUICKSTART.md): getting the exports, step by step
- [HOW-IT-WORKS](docs/HOW-IT-WORKS.md): scoring, the hand-off check, share-safe redaction
- [FINDINGS](docs/FINDINGS.md): every indicator, its points, and what to do about it
- Sources: [Huntress: M365 device code phishing campaign leads to hundreds of rogue Entra ID registrations](https://www.huntress.com/blog/device-code-phishing-m365-registrations) · [BleepingComputer coverage](https://bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants) · [Microsoft: block authentication flows with Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows)

---

Built by [NEATLABS](https://neatlabs.ai) (Security 360, LLC). MIT licensed. Found a bug or a new indicator? [Open an issue](https://github.com/neatlabs-ai/unplug/issues). Found a security problem in UNPLUG itself? Please [report it privately](https://github.com/neatlabs-ai/unplug/security/advisories/new).
