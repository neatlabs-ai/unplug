"""Turn findings into steps an admin can review and run: a dry-run-by-default PowerShell script in
the right order (evidence -> delete device -> revoke sessions -> reset credentials -> check MFA and
mailbox), a Sentinel / Defender hunt pack, and prevention guidance. UNPLUG never runs any of it."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from importlib import resources

from . import __version__
from .detect import DRS_RESOURCE_ID, ROADTOOLS_BUILD

GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
UPN = re.compile(r"^[A-Za-z0-9._%+'\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


def _ps(s: str) -> str:
    """Single-quoted PowerShell literal (doubling quotes is the only escape needed)."""
    t = re.sub(r"[\x00-\x1f\x7f]", " ", str(s))
    t = re.sub("[\u2018\u2019\u201a\u201b]", "'", t)  # PowerShell treats these as quotes too
    return "'" + t.replace("'", "''") + "'"


def _ps_comment(s: str) -> str:
    return re.sub(r"[\r\n#<>`]", " ", str(s))[:160]


def powershell(findings: dict, include: tuple = ("likely", "suspicious"), tenant: str = "") -> str:
    devs = [d for d in findings["devices"] if d["verdict"] in include and (not tenant or d["tenant"] == tenant)]
    orphans = [o for o in findings.get("orphans", []) if not tenant or o["tenant"] == tenant]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "<#",
        f"  UNPLUG {__version__} remediation script - generated {now}" + (f" for tenant {_ps_comment(tenant)}" if tenant else ""),
        "",
        "  REVIEW EVERY ITEM BEFORE RUNNING. It only reads and prints until you run it with -Execute.",
        "  For each device, the order follows the published guidance:",
        "    1. save the device record as evidence      (read-only)",
        "    2. delete the rogue device from Entra ID",
        "    3. revoke the user's sign-in sessions      (a password reset alone does NOT remove a joined device)",
        "    4. reset the user's credentials            (manual - see the reminder printed for each user)",
        "    5. review the user's MFA methods and mailbox rules",
        "",
        "  Needs: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser",
        "  Run:   .\\unplug-remediate.ps1            (dry run: read-only, prints what it would do)",
        "         .\\unplug-remediate.ps1 -Execute   (does it, asking before each change)",
        "#>",
        "[CmdletBinding()]",
        "param([switch]$Execute, [switch]$Force, [string]$Evidence = \".\\unplug-evidence\", [string]$TenantId)",
        "$ErrorActionPreference = 'Stop'",
        "$scopes = @('Device.Read.All','User.Read.All','UserAuthenticationMethod.Read.All')",
        "if ($Execute) { $scopes += @('Device.ReadWrite.All','User.RevokeSessions.All') }",
        "if ($TenantId) { Connect-MgGraph -Scopes $scopes -TenantId $TenantId -NoWelcome } else { Connect-MgGraph -Scopes $scopes -NoWelcome }",
        "$ctx = Get-MgContext",
        "Write-Host (\"Connected to tenant {0} as {1}\" -f $ctx.TenantId, $ctx.Account) -ForegroundColor Cyan",
        "if ($Execute -and -not $Force) {",
        "    if ((Read-Host '  Is that the tenant these findings came from? Type YES to continue') -cne 'YES') { Write-Host 'Stopped. Nothing changed.'; return }",
        "}",
        "New-Item -ItemType Directory -Force -Path $Evidence | Out-Null",
        "$mode = if ($Execute) { 'EXECUTE' } else { 'DRY RUN' }",
        "Write-Host \"UNPLUG remediation - $mode\" -ForegroundColor Cyan",
        "",
        "function Confirm-Step([string]$What) {",
        "    if (-not $Execute) { Write-Host \"  [dry run] would: $What\" -ForegroundColor Yellow; return $false }",
        "    if ($Force) { return $true }",
        "    $a = Read-Host \"  $What - type YES to do it\"",
        "    return ($a -ceq 'YES')",
        "}",
        "",
        "function Save-Device([string]$Uri, [string]$Name) {",
        "    try {",
        "        $d = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject",
        "        $safe = ($Name -replace '[^A-Za-z0-9._-]', '_')",
        "        $d | ConvertTo-Json -Depth 6 | Out-File (Join-Path $Evidence \"device-$safe.json\") -Encoding utf8",
        "        Write-Host \"  saved evidence for $Name\" -ForegroundColor Green",
        "        return $d",
        "    } catch { Write-Host \"  could not read $Name (already deleted?): $($_.Exception.Message)\" -ForegroundColor DarkYellow; return $null }",
        "}",
        "",
        "function Unplug-Device([string]$Uri, [string]$Name) {",
        "    $d = Save-Device $Uri $Name",
        "    if ($null -eq $d) { return }",
        "    if (Confirm-Step \"delete device $Name\") {",
        "        Invoke-MgGraphRequest -Method DELETE -Uri $Uri | Out-Null",
        "        Write-Host \"  deleted $Name\" -ForegroundColor Green",
        "    }",
        "}",
        "",
        "function Reset-User([string]$Upn) {",
        "    $u = [uri]::EscapeDataString($Upn)",
        "    if (Confirm-Step \"revoke all sign-in sessions for $Upn\") {",
        "        Invoke-MgGraphRequest -Method POST -Uri \"https://graph.microsoft.com/v1.0/users/$u/revokeSignInSessions\" | Out-Null",
        "        Write-Host \"  sessions revoked for $Upn\" -ForegroundColor Green",
        "    }",
        "    try {",
        "        $m = Invoke-MgGraphRequest -Method GET -Uri \"https://graph.microsoft.com/v1.0/users/$u/authentication/methods\" -OutputType PSObject",
        "        Write-Host \"  MFA methods for ${Upn}:\"",
        "        foreach ($x in $m.value) { Write-Host (\"    - {0}  {1}\" -f ($x.'@odata.type' -replace '#microsoft.graph.', ''), $x.displayName) }",
        "        $r = Invoke-MgGraphRequest -Method GET -Uri \"https://graph.microsoft.com/v1.0/users/$u/registeredDevices?`$select=displayName,operatingSystemVersion,registrationDateTime\" -OutputType PSObject",
        "        Write-Host \"  Devices registered by ${Upn}:\"",
        "        foreach ($x in $r.value) { Write-Host (\"    - {0}  {1}  {2}\" -f $x.displayName, $x.operatingSystemVersion, $x.registrationDateTime) }",
        "    } catch { Write-Host \"  (couldn't list methods/devices: $($_.Exception.Message))\" -ForegroundColor DarkYellow }",
        "    Write-Host \"  NEXT for ${Upn}: reset the password and remove any MFA method or device above they don't recognise.\" -ForegroundColor Magenta",
        "    Write-Host \"        Check mailbox rules:  Get-InboxRule -Mailbox $Upn   (ExchangeOnlineManagement module)\" -ForegroundColor Magenta",
        "}",
        "",
    ]
    users_done: list[str] = []
    if not devs and not orphans:
        lines.append("Write-Host 'Nothing flagged at this level. No changes to make.' -ForegroundColor Green")
    for d in devs:
        if d["object_id"] and GUID.match(d["object_id"]):
            uri = f"https://graph.microsoft.com/v1.0/devices/{d['object_id']}"
        elif d["device_id"] and GUID.match(d["device_id"]):
            uri = f"https://graph.microsoft.com/v1.0/devices(deviceId='{d['device_id']}')"
        else:
            uri = ""
        lines.append(f"# ---- {_ps_comment(d['name'])}  |  {d['verdict'].upper()} (score {d['score']})  |  "
                     f"{_ps_comment(', '.join(d['people']) or 'no user recorded')}")
        for i in d["indicators"][:5]:
            if i["weight"] > 0:
                lines.append(f"#      {_ps_comment(i['title'])}")
        lines.append("Write-Host ''")
        lines.append(f"Write-Host {_ps(d['name'] + '  (' + d['verdict'] + ', score ' + str(d['score']) + ')')} -ForegroundColor White")
        if uri:
            lines.append(f"Unplug-Device {_ps(uri)} {_ps(d['name'])}")
        else:
            lines.append(f"Write-Host {_ps('  No usable device ID in the exports - find ' + d['name'] + ' in Entra admin center > Devices and delete it there.')} -ForegroundColor Yellow")
        for u in d["people"]:
            if UPN.match(u) and u not in users_done:
                lines.append(f"Reset-User {_ps(u)}")
                users_done.append(u)
        lines.append("")
    for o in orphans:
        if UPN.match(o["user"]) and o["user"] not in users_done:
            lines.append(f"# ---- {_ps_comment(o['user'])}  |  device-code sign-in then a registration token from a new IP; "
                         "no matching device in your exports")
            lines.append("Write-Host ''")
            lines.append(f"Write-Host {_ps(o['user'] + ' (registration token from a new IP - check the device list printed below)')} -ForegroundColor White")
            lines.append(f"Reset-User {_ps(o['user'])}")
            users_done.append(o["user"])
            lines.append("")
    lines += ["Write-Host \"`nDone ($mode). Evidence saved in $Evidence.\" -ForegroundColor Cyan",
              "Write-Host 'Then block device code flow with Conditional Access so this cannot happen again (see the UNPLUG report, Prevent tab).'"]
    return "\r\n".join(lines) + "\r\n"


def kql() -> str:
    return f"""// UNPLUG hunt pack - Microsoft Sentinel / Log Analytics (KQL). Adjust ago(30d) to your retention.
// Built from indicators published for the November 2026 Entra device-code phishing campaign.

// 1) Device registrations that look scripted: campaign names, GraphSpy default, ROADtools build
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in ("Register device", "Add device")
| mv-expand Target = TargetResources
| where tostring(Target.type) == "Device"
| extend DeviceName = tostring(Target.displayName), Props = tostring(Target.modifiedProperties)
| where DeviceName matches regex @"^MH-[0-9A-F]{{16}}$" or DeviceName =~ "GraphSpy-Device" or Props has "{ROADTOOLS_BUILD}"
| project TimeGenerated, OperationName, DeviceName, Actor = tostring(InitiatedBy.user.userPrincipalName),
          IP = tostring(InitiatedBy.user.ipAddress), Props, CorrelationId

// 2) Device-code sign-in, then a Device Registration Service token from a different IP within 45 minutes
let dc = union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(30d)
| where AuthenticationProtocol =~ "deviceCode" or OriginalTransferMethod =~ "deviceCodeFlow"
| project DcTime = TimeGenerated, UserPrincipalName, DcIP = IPAddress, DcApp = AppDisplayName;
let drs = union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(30d)
| where ResourceIdentity == "{DRS_RESOURCE_ID}" or ResourceDisplayName =~ "Device Registration Service"
| project DrsTime = TimeGenerated, UserPrincipalName, DrsIP = IPAddress, UserAgent;
dc
| join kind=inner drs on UserPrincipalName
| where DrsTime between (DcTime .. (DcTime + 45m)) and DrsIP != DcIP
| project UserPrincipalName, DcTime, DcIP, DcApp, DrsTime, DrsIP, UserAgent

// 3) Scripted clients signing in as your users
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(30d)
| where UserAgent startswith "python-requests" or UserAgent startswith "node" or UserAgent has_any ("aiohttp", "Go-http-client")
| summarize Signins = count(), IPs = make_set(IPAddress, 20), Apps = make_set(AppDisplayName, 10),
            First = min(TimeGenerated), Last = max(TimeGenerated) by UserPrincipalName, UserAgent
| order by Signins desc

// 4) Who uses device-code sign-in at all (decide what a Conditional Access block would affect)
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(30d)
| where AuthenticationProtocol =~ "deviceCode" or OriginalTransferMethod =~ "deviceCodeFlow"
| summarize Signins = count(), Apps = make_set(AppDisplayName, 10), IPs = make_set(IPAddress, 10) by UserPrincipalName
| order by Signins desc
"""


def graph_quick_check() -> str:
    return f"""# Quick check with Microsoft Graph PowerShell (read-only). Needs Microsoft.Graph.Identity.DirectoryManagement.
Connect-MgGraph -Scopes 'Device.Read.All' -NoWelcome
Get-MgDevice -All -Property id,displayName,operatingSystemVersion,registrationDateTime,physicalIds,trustType |
  Where-Object {{ $_.OperatingSystemVersion -eq '{ROADTOOLS_BUILD}' -or $_.DisplayName -cmatch '^MH-[0-9A-F]{{16}}$' -or $_.DisplayName -eq 'GraphSpy-Device' }} |
  Select-Object DisplayName, OperatingSystemVersion, TrustType, RegistrationDateTime, Id
"""


def export_script() -> str:
    return resources.files("unplug.data").joinpath("Export-UnplugData.ps1").read_text(encoding="utf-8")


PREVENT = [
    {"title": "Block device code flow with Conditional Access",
     "steps": ["Entra admin center > Protection > Conditional Access > New policy.",
               "Users: all users. Exclude your break-glass accounts.",
               "Target resources: all resources.",
               "Conditions > Authentication flows: select Device code flow.",
               "Grant: Block access. Start in Report-only, check the 'who uses device code' hunt, then switch it On."],
     "note": "Needs Entra ID P1 or higher. If some devices genuinely need device code (Teams Rooms, some CLIs), "
             "exclude only those accounts or locations."},
    {"title": "Limit who can join or register devices",
     "steps": ["Entra admin center > Devices > Device settings.",
               "'Users may join devices to Microsoft Entra': set to Selected (your IT/enrolment group), not All.",
               "'Maximum number of devices per user': lower it (for example 5).",
               "Use Windows Autopilot or Intune enrolment for corporate machines."],
     "note": ""},
    {"title": "Require MFA to register or join devices",
     "steps": ["Create a Conditional Access policy with the user action 'Register or join devices' and grant 'Require multifactor authentication'.",
               "Turn off the older 'Require MFA to register or join devices' device setting if you use the CA policy (Microsoft recommends one or the other)."],
     "note": ""},
    {"title": "No P1? Turn on Security Defaults",
     "steps": ["Entra admin center > Overview > Properties > Manage security defaults > Enabled."],
     "note": "Not a device-code block, but it forces MFA and blocks legacy authentication."},
    {"title": "Tell people what this phish looks like",
     "steps": ["A message (often an 'NDA' or 'secure document') asks them to go to microsoft.com/devicelogin and type a code.",
               "Rule of thumb: only enter a device code if you started the sign-in yourself, on a device you're holding."],
     "note": ""},
]
