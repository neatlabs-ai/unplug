# Quickstart: getting your exports

UNPLUG reads three kinds of export. The more you give it, the more checks can run.

| Export | Which checks need it |
|---|---|
| **Device list** | names, builds, hardware IDs, managed/compliant |
| **Audit log** (device events) | who registered each device, from which IP, and devices already deleted |
| **Sign-in logs**, interactive *and* non-interactive | the device-code to registration hand-off, scripted clients, what rogue devices accessed |

A read-only role is enough: **Global Reader** or **Security Reader**.

> **Export soon.** Sign-in logs are kept for **7 days** on free tenants and **30 days** with Entra ID P1/P2.

## Option A: the script (recommended)

The script is read-only (GET requests only) and pulls exactly what UNPLUG needs, including the hardware IDs that the portal's device download leaves out.

```powershell
unplug export-script                                         # writes Export-UnplugData.ps1 (read it first)
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
.\Export-UnplugData.ps1 -Days 30                             # sign in when the browser opens
unplug hunt .\unplug-export --open
```

- If Windows blocks the script, run `Unblock-File .\Export-UnplugData.ps1` first.
- **MSPs:** `.\Export-UnplugData.ps1 -TenantId contoso.onmicrosoft.com -Out .\customers\contoso`, once per customer.
- Graph only serves sign-in logs to tenants with Entra ID P1/P2. If a step can't run on your tenant, the script says so, carries on with the rest, and tells you which file to download from the portal instead (Option B).
- The web app has a download link for the script too (**Get your data** tab).

## Option B: the Entra admin center

1. **Devices > All devices > Download devices** (CSV).
2. **Monitoring & health > Audit logs**: set Date to the last 30 days and Category to *Device*, then **Download** (CSV or JSON).
3. **Monitoring & health > Sign-in logs > User sign-ins (interactive)**: last 30 days, **Download > JSON**.
4. Same page, **User sign-ins (non-interactive)** tab: **Download > JSON**. Don't skip this one. The attacker's script shows up here.
5. Drop all four files on the UNPLUG page, or put them in one folder and run `unplug hunt <folder>`.

The portal caps how many rows one download holds. For a large tenant, download in date chunks or use the script.

## Option C: Sentinel / Log Analytics

Export the results of queries over `SigninLogs`, `AADNonInteractiveUserSignInLogs` and `AuditLogs` as CSV. UNPLUG understands Sentinel's column names, including nested columns like `DeviceDetail` and `Status` exported as JSON text. Add the device list from Graph or the portal. Each report also includes a KQL hunt pack (`unplug kql`) so you can run the same checks across your whole history.

## What UNPLUG accepts

- CSV (any delimiter, UTF-8 or UTF-16, with or without a BOM), JSON (`{"value": [...]}` from Graph, or a plain array), JSON Lines, and `.zip` files of any of these.
- It works out what each file is from its columns, so file names don't matter.
- Files it can't use are listed on the report's **Data** tab with the reason.
