# UNPLUG installer for Windows. Run from the unpacked UNPLUG folder:
#   powershell -ExecutionPolicy Bypass -File .\install.ps1
# Creates a private Python environment inside this folder, installs UNPLUG, and
# adds a desktop shortcut. Nothing is installed system-wide and no admin is needed.
$ErrorActionPreference = "Stop"
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Here

# Find Python 3.10+ without going through cmd.exe (no quoting surprises).
# The Windows Store "python" stub fails this check harmlessly and is skipped.
function Find-Python {
    $candidates = @(@{exe = "py"; pre = @("-3")}, @{exe = "python"; pre = @()}, @{exe = "python3"; pre = @()})
    foreach ($c in $candidates) {
        if (-not (Get-Command $c.exe -ErrorAction SilentlyContinue)) { continue }
        try {
            $ok = & $c.exe @($c.pre + @("-c", "import sys; print(sys.version_info >= (3, 10))")) 2>$null
            if ($LASTEXITCODE -eq 0 -and "$ok".Trim() -eq "True") { return $c }
        } catch {}
    }
    return $null
}

$py = Find-Python
if (-not $py) {
    Write-Host "Python 3.10 or newer is needed. Install it from https://www.python.org/downloads/ (tick 'Add python.exe to PATH'), then run this again." -ForegroundColor Yellow
    exit 1
}
Write-Host ("Using " + $py.exe + " " + ($py.pre -join " ")) -ForegroundColor DarkGray
& $py.exe @($py.pre + @("-m", "venv", "$Here\.venv"))
if ($LASTEXITCODE -ne 0) { Write-Host "Could not create the Python environment." -ForegroundColor Red; exit 1 }
& "$Here\.venv\Scripts\python.exe" -m pip install --upgrade pip --quiet
& "$Here\.venv\Scripts\python.exe" -m pip install "${Here}" --quiet
# make re-running this script a clean upgrade: always lay down this folder's UNPLUG code
& "$Here\.venv\Scripts\python.exe" -m pip install --force-reinstall --no-deps "${Here}" --quiet
if ($LASTEXITCODE -ne 0) { Write-Host "Install failed." -ForegroundColor Red; exit 1 }

# launcher: starts the local web UI (this computer only) and opens the browser
@"
@echo off
title UNPLUG - close this window to stop and wipe session results
"%~dp0.venv\Scripts\unplug.exe" serve
"@ | Set-Content -Encoding ASCII "$Here\UNPLUG.bat"
@"
@echo off
"%~dp0.venv\Scripts\unplug.exe" %*
"@ | Set-Content -Encoding ASCII "$Here\unplug-cli.bat"

try {
    $ws = New-Object -ComObject WScript.Shell
    $lnk = $ws.CreateShortcut("$([Environment]::GetFolderPath('Desktop'))\UNPLUG.lnk")
    $lnk.TargetPath = "$Here\UNPLUG.bat"
    $lnk.WorkingDirectory = $Here
    $lnk.Description = "UNPLUG - rogue Entra ID device hunt"
    $lnk.Save()
} catch { Write-Host "Could not create a desktop shortcut; use UNPLUG.bat in $Here" -ForegroundColor Yellow }

& "$Here\.venv\Scripts\unplug.exe" --version
Write-Host ""
Write-Host "UNPLUG is installed in $Here" -ForegroundColor Green
Write-Host "  Web UI:   double-click UNPLUG on your desktop (or UNPLUG.bat)"
Write-Host "  Demo:     .\unplug-cli.bat demo"
Write-Host "  Hunt:     .\unplug-cli.bat hunt C:\path\to\unplug-export --open"
Write-Host "  Help:     .\unplug-cli.bat --help"
