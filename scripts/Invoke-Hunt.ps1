<#
.SYNOPSIS
  Stage 2 (Detection): exports the Sysmon log and runs our Sigma rules over it with Chainsaw.

.PARAMETER Since
  Only hunt events after this time (local time). Default: last 24 hours.

.PARAMETER EvtxPath
  Hunt an existing .evtx file instead of exporting the live Sysmon log.

.PARAMETER Json
  Emit raw Chainsaw JSON (used by Test-Detections.ps1).

.EXAMPLE
  .\scripts\Invoke-Hunt.ps1                       # table of alerts from the last 24h
  .\scripts\Invoke-Hunt.ps1 -Since (Get-Date).AddMinutes(-30)
  .\scripts\Invoke-Hunt.ps1 -EvtxPath .\evidence\sysmon.evtx
#>
[CmdletBinding()]
param(
    [datetime]$Since = (Get-Date).AddHours(-24),
    [string]$EvtxPath,
    [switch]$Json,
    [string]$OutputDir  # default set below: $PSScriptRoot is empty in param defaults under 'powershell -File' (PS 5.1)
)
$ErrorActionPreference = 'Stop'
if (-not $OutputDir) { $OutputDir = Join-Path $PSScriptRoot '..\output' }
$root      = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$rulesDir  = Join-Path $root 'sigma\rules'
$toolsDir  = Join-Path $root 'tools\chainsaw'

$exe = Get-ChildItem $toolsDir -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like 'chainsaw*windows*.exe' -or $_.Name -eq 'chainsaw.exe' } |
    Select-Object -First 1
$mapping = Get-ChildItem $toolsDir -Recurse -Filter 'sigma-event-logs-all.yml' -ErrorAction SilentlyContinue |
    Select-Object -First 1
if (-not $exe -or -not $mapping) { throw 'Chainsaw not installed. Run .\scripts\Install-Chainsaw.ps1 first.' }

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

if (-not $EvtxPath) {
    # The live .evtx is locked by the event log service, so export a copy.
    $utc = $Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.000Z')
    $EvtxPath = Join-Path $OutputDir ("sysmon_{0:yyyyMMdd_HHmmss}.evtx" -f (Get-Date))
    $query = "*[System[TimeCreated[@SystemTime>='$utc']]]"
    wevtutil epl 'Microsoft-Windows-Sysmon/Operational' $EvtxPath "/q:$query" /ow:true
    if ($LASTEXITCODE -ne 0) { throw 'Failed to export the Sysmon log. Is Sysmon installed and are you elevated?' }
    if (-not $Json) { Write-Host "[*] Exported Sysmon events since $Since -> $EvtxPath" }
}

$huntArgs = @('hunt', $EvtxPath, '-s', $rulesDir, '--mapping', $mapping.FullName)

if ($Json) {
    & $exe.FullName @huntArgs --json -q
} else {
    Write-Host "[*] Hunting with rules in $rulesDir"
    & $exe.FullName @huntArgs
    $csvDir = Join-Path $OutputDir ("hunt_{0:yyyyMMdd_HHmmss}" -f (Get-Date))
    & $exe.FullName @huntArgs --csv --output $csvDir -q | Out-Null
    Write-Host "[+] CSV results written to $csvDir" -ForegroundColor Green
}
