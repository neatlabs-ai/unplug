<#
.SYNOPSIS
  Export what UNPLUG needs from Microsoft Entra ID, read-only, to a local folder.

.DESCRIPTION
  Pulls the device list (with hardware IDs and owners), device-registration audit events, and the
  sign-ins that matter for device-code phishing (device-code sign-ins, Device Registration Service,
  Microsoft Authentication Broker, and the recent sign-ins of people who registered Windows devices).
  Nothing is changed in your tenant. Nothing is sent anywhere except Microsoft Graph.

  Needs: PowerShell 7+ (or Windows PowerShell 5.1) and the Microsoft.Graph.Authentication module:
      Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
  Sign in as someone with Global Reader or Security Reader. Graph access to sign-in logs needs
  Entra ID P1 or P2; on free tenants, download the sign-in logs from the admin center instead.

.EXAMPLE
  .\Export-UnplugData.ps1 -Days 30
  .\Export-UnplugData.ps1 -Days 30 -TenantId contoso.onmicrosoft.com -Out .\contoso
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 30)][int]$Days = 30,
    [string]$Out = ".\unplug-export",
    [string]$TenantId = "",
    [ValidateRange(1, 2000)][int]$MaxUsers = 300
)
$ErrorActionPreference = "Stop"
$scopes = @("Device.Read.All", "AuditLog.Read.All", "Directory.Read.All")
if ($TenantId) { Connect-MgGraph -Scopes $scopes -TenantId $TenantId -NoWelcome }
else { Connect-MgGraph -Scopes $scopes -NoWelcome }

New-Item -ItemType Directory -Force -Path $Out | Out-Null
$since = (Get-Date).ToUniversalTime().AddDays(-$Days).ToString("yyyy-MM-ddTHH:mm:ssZ")
$broker = "29d9ed98-a469-4536-ade2-f981bc1d605e"
$drs = "01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9"

function Get-All([string]$Uri, [int]$Max = 200000) {
    $items = New-Object System.Collections.Generic.List[object]
    $next = $Uri
    while ($next -and $items.Count -lt $Max) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType PSObject
        foreach ($v in $page.value) { $items.Add($v) }
        $next = $page.'@odata.nextLink'
    }
    return ,$items
}

function Save([object]$Data, [string]$Name) {
    $path = Join-Path $Out $Name
    @{ value = @($Data) } | ConvertTo-Json -Depth 8 -Compress | Out-File -FilePath $path -Encoding utf8
    Write-Host ("  saved {0} ({1} records)" -f $path, @($Data).Count) -ForegroundColor Green
}

function Try-Step([string]$What, [scriptblock]$Do) {
    Write-Host "-> $What"
    try { & $Do }
    catch {
        Write-Host ("   skipped: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
        Write-Host "   (You can download this log from the Entra admin center instead and give UNPLUG the CSV.)" -ForegroundColor Yellow
    }
}

$devices = @()
Try-Step "Devices (with hardware IDs)" {
    $sel = "id,deviceId,displayName,operatingSystem,operatingSystemVersion,trustType,registrationDateTime," +
           "approximateLastSignInDateTime,isManaged,isCompliant,manufacturer,model,physicalIds,accountEnabled,profileType,mdmAppId"
    $script:devices = Get-All "https://graph.microsoft.com/v1.0/devices?`$select=$sel&`$top=999"
    $cut = (Get-Date).ToUniversalTime().AddDays(-$Days)
    $recent = @($script:devices | Where-Object { $_.registrationDateTime -and ([datetime]$_.registrationDateTime).ToUniversalTime() -ge $cut })
    Write-Host ("   {0} devices; {1} registered in the last {2} days - fetching their owners" -f $script:devices.Count, $recent.Count, $Days)
    foreach ($d in $recent) {
        try {
            $o = Get-All "https://graph.microsoft.com/v1.0/devices/$($d.id)/registeredOwners?`$select=userPrincipalName" 50
            $u = Get-All "https://graph.microsoft.com/v1.0/devices/$($d.id)/registeredUsers?`$select=userPrincipalName" 50
            $d | Add-Member -NotePropertyName registeredOwners -NotePropertyValue @($o) -Force
            $d | Add-Member -NotePropertyName registeredUsers -NotePropertyValue @($u) -Force
        } catch { }
    }
    Save $script:devices "devices.json"
}

$regAudits = @()
Try-Step "Device registration audit events" {
    $all = New-Object System.Collections.Generic.List[object]
    foreach ($act in @("Register device", "Add device", "Add registered owner to device", "Add registered users to device")) {
        $f = [uri]::EscapeDataString("activityDateTime ge $since and activityDisplayName eq '$act'")
        foreach ($x in (Get-All "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?`$filter=$f")) { $all.Add($x) }
    }
    $script:regAudits = $all
    Save $all "audit-device-registrations.json"
}

$evt = "(signInEventTypes/any(t: t eq 'interactiveUser' or t eq 'nonInteractiveUser'))"
Try-Step "Device-code sign-ins" {
    $f = [uri]::EscapeDataString("createdDateTime ge $since and authenticationProtocol eq 'deviceCode' and $evt")
    Save (Get-All "https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=$f") "signins-device-code.json"
}
Try-Step "Device Registration Service sign-ins" {
    $f = [uri]::EscapeDataString("createdDateTime ge $since and resourceId eq '$drs' and $evt")
    Save (Get-All "https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=$f") "signins-device-registration.json"
}
Try-Step "Microsoft Authentication Broker sign-ins" {
    $f = [uri]::EscapeDataString("createdDateTime ge $since and appId eq '$broker' and $evt")
    Save (Get-All "https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=$f" 100000) "signins-auth-broker.json"
}
Try-Step "Recent sign-ins of people who registered Windows devices" {
    $people = New-Object System.Collections.Generic.HashSet[string]
    foreach ($d in $devices) {
        if (("$($d.operatingSystem)" -like "Windows*") -and $d.registeredOwners) {
            foreach ($o in $d.registeredOwners) { if ($o.userPrincipalName) { [void]$people.Add($o.userPrincipalName) } }
        }
    }
    foreach ($a in $regAudits) {
        $u = $a.initiatedBy.user.userPrincipalName
        if ($u) { [void]$people.Add($u) }
    }
    $list = @($people) | Select-Object -First $MaxUsers
    Write-Host ("   {0} people" -f $list.Count)
    $all = New-Object System.Collections.Generic.List[object]
    foreach ($p in $list) {
        $f = [uri]::EscapeDataString("createdDateTime ge $since and userPrincipalName eq '$p' and $evt")
        foreach ($x in (Get-All "https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=$f" 5000)) { $all.Add($x) }
    }
    Save $all "signins-registering-users.json"
}

Write-Host ""
Write-Host "Done. Give UNPLUG the folder:  unplug hunt `"$Out`"   (or drop the files into the web app)" -ForegroundColor Cyan
Write-Host "These files contain sign-in data about your users. Keep them somewhere private and delete them when you're finished."
