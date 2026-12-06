# How UNPLUG works

## 1. Read

Every file is sniffed for encoding and format, then each record is flattened (`deviceDetail.deviceId`, `status.errorCode`, and so on). JSON stored as text inside CSV cells, which Sentinel exports, is unpacked too. The column names decide whether a file holds devices, audit events or sign-ins. Caps keep hostile or broken files from exhausting memory: 1 GB per file, 2 million records and 256 KB per cell; zips are capped by size, file count and compression ratio.

## 2. Join

- **Devices** come from the device list. Audit events ("Register device", "Add device", "Add registered owner/users to device") add owners and the registration IP. A device that appears **only** in the audit log is kept and marked *audit log only*: it may already have been deleted, or the list is older than the log.
- **Sign-ins** are indexed by account and by device ID.

## 3. Score

Every device gets points for each trait it shares with devices registered in this campaign, and loses points for traits of a real corporate machine. The full table is in [FINDINGS](FINDINGS.md).

| Score | Verdict |
|---|---|
| 70+ | Likely rogue |
| 40 to 69 | Suspicious |
| 20 to 39 | Worth a look |
| under 20 | Looks normal |

The strongest signal is the **hand-off**: the account completes a device-code sign-in, then within 45 minutes a token for the Device Registration Service (`01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9`) is redeemed from a **different IP**. The victim approved a code at home or the office, and a script somewhere else used it. When that happens and no matching device is in the export, UNPLUG still reports it as *token, no device on record*.

Fingerprints of the attacker's tooling add weight: the ROADtools default build `10.0.19041.928`, `MH-` plus 16 hex names, `GraphSpy-Device`, `python-requests`/`node` user agents and Authentication Broker `AADSTS50199` interrupts. Because a name or build alone can be changed tomorrow, behaviour (the hand-off, scripted clients, a registration IP the account never otherwise used) carries as much weight as names.

**False-positive controls:** a device with a hardware ID that is managed and compliant gets −25. Accounts that use device code for legitimate reasons (Teams Rooms, the Azure CLI) aren't flagged unless a registration follows. An allowlisted device ID marks a device *allowlisted*; an allowlisted **name** never hides a likely-rogue device, because the attacker chooses the name.

## 4. Coverage

Each check records whether it could run and what it needs. The report never shows "nothing found" without saying what wasn't checked.

## 5. Remediation

The PowerShell script is generated for *likely* and *suspicious* devices plus any *token, no device* accounts, in the order the guidance gives:

1. Save the device record as evidence (GET).
2. Delete the device (`DELETE /devices/{id}`).
3. Revoke the account's sessions (`POST /users/{upn}/revokeSignInSessions`).
4. List MFA methods and registered devices, and remind you to reset the password and check inbox rules.

It's a dry run without `-Execute`, asks for YES before each change (skip with `-Force`), requests write scopes only with `-Execute`, and confirms the connected tenant first. Every value from your data is written as an escaped single-quoted PowerShell literal (curly quotes included, because PowerShell treats those as quotes too); IDs must be GUIDs and accounts must look like UPNs, or they're left out with a note.

## 6. Share-safe copies

Accounts become `user-NN@tenant.example`, tenants become `tenant-NN`, device names that aren't flagged become `device-NNN`, object and device IDs are removed, and IP addresses become `ip-NN`, **except** attacker-side addresses: ones that redeemed registration tokens, ran scripted sign-ins, registered a flagged device or used it. Attacker device names, builds and user agents are kept. The clean-up script isn't included. The copy is marked TLP:GREEN.
