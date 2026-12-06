# Indicators

| ID | Points | What it means | What to do |
|---|---|---|---|
| `BUILD-ROADTOOLS` | +45 | Reports Windows build `10.0.19041.928`, hard-coded in ROADtools. Every device in the November 2026 campaign reported it; real devices rarely do (Microsoft stopped supporting it in 2021). | Treat as rogue unless it's a managed, compliant machine you recognise. |
| `BUILD-REPORTED` | +15 | Reports another build seen on rogue devices (`10.0.19045.2006`, `10.0.19045.0`, `10.0.26100`). On its own this means little: those builds are common. | Look at the other indicators. |
| `NAME-PATTERN` | +45 / +10 | Name is `MH-` plus 16 hex characters or `GraphSpy-Device` (+45), or a bare `Device-...` name (+10). | Check who registered it and when. |
| `NAME-IOC` | +15 | Exact name published as an indicator (`MH-51FB898341CEA47A` was seen in 24 organisations). | Delete it. |
| `NAME-MULTI-TENANT` | +15 | Same device name in more than one tenant you loaded (MSP mode). | Check each tenant. |
| `DC-THEN-REGISTER-NEW-IP` | +40 | Device-code sign-in, then a Device Registration Service token from a different IP within 45 minutes. This is the core of the attack. | Delete the device, revoke sessions, reset credentials. |
| `DC-NEAR-REGISTER` | +25 | Device-code sign-in shortly before the registration, without a visible IP hand-off. | Ask the person whether they entered a code. |
| `SCRIPTED-UA` | +25 | `python-requests`, `node` or a similar client used the account around the registration. | People don't sign in with Python. Investigate. |
| `BROKER-50199` | +20 | Microsoft Authentication Broker interrupt `AADSTS50199` before the registration, a step in ROADtools' flow. | Look at the hand-off evidence. |
| `NO-HWID` | +20 / +10 | No `[HWID]` in `physicalIds` on an Entra-joined device (+20) or a registered one (+10). Real Windows devices joined through normal enrolment have one. | Combine with the build and name. |
| `NO-MAKE-MODEL` | +10 | Manufacturer and model are empty. | Supporting evidence only. |
| `REG-IP-UNSEEN` | +10 | Registered from an address the account never otherwise signed in from. | Check the address against your VPN and office ranges. |
| `BURST` | +10 | Several Windows devices registered for the same account within a day. | Ask the person; check for a new laptop. |
| `UNMANAGED` | +5 | Joined but not managed by Intune or another MDM. | Supporting evidence only. |
| `CORPORATE` | −25 | Has a hardware ID and is managed and compliant: looks like a real corporate machine. | Confirm with the owner, then allowlist the device ID. |

## Not on a device

- **Token, no device on record:** the hand-off happened but no matching device was in your exports. Pull a fresh device list (it may have been registered after your export, or already deleted) and revoke the account's sessions either way.
- **Who uses device code:** the Prevent tab lists the apps that used device-code sign-in in your data, so you know which accounts to exclude when you block the flow.
