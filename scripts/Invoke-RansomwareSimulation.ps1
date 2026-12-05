<#
.SYNOPSIS
  Safely reproduces the pre-encryption behaviour of ransomware so the Sigma rules can be tested.
  NO files are encrypted. Run it ONLY inside the lab VM, after taking a snapshot.

.DESCRIPTION
  Each test case launches the same tool, with the same command-line shape, that real
  ransomware uses (vssadmin, wmic, bcdedit, wbadmin, net, sc). By default the commands
  target things that do not exist (a fake shadow copy ID, a Z: drive) so they fail
  harmlessly but are still logged by Sysmon Event ID 1. Settings that are changed
  (bcdedit, VSS start type) are restored immediately afterwards.

  Benign "control" commands are run too (e.g. "vssadmin list shadows") to prove the
  rules do NOT fire on normal admin activity (false-positive check).

  -Destructive really deletes all shadow copies. Only use it on a VM with a snapshot.

.EXAMPLE
  .\scripts\Invoke-RansomwareSimulation.ps1
  .\scripts\Invoke-RansomwareSimulation.ps1 -Destructive
#>
[CmdletBinding()]
param(
    [switch]$Destructive,
    [switch]$Force,   # skip the "is this a VM?" check
    [string]$ManifestPath  # default set below: $PSScriptRoot is empty in param defaults under 'powershell -File' (PS 5.1)
)
$ErrorActionPreference = 'Stop'
if (-not $ManifestPath) { $ManifestPath = Join-Path $PSScriptRoot '..\output\simulation_manifest.json' }

# --- Safety checks -----------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this script from an elevated (Administrator) PowerShell.' }

$model = (Get-CimInstance Win32_ComputerSystem).Model
if (-not $Force -and $model -notmatch 'VirtualBox|Virtual Machine|VMware|KVM|HVM') {
    throw "This does not look like a VM (model: '$model'). Run it in the lab VM, or pass -Force if you are sure."
}

$fakeId = '{00000000-0000-0000-0000-000000000000}'
$shadowArgs  = if ($Destructive) { 'delete shadows /all /quiet' } else { "delete shadows /shadow=$fakeId /quiet" }
$shadowMatch = if ($Destructive) { 'delete shadows /all' }        else { 'delete shadows /shadow={00000000' }

# --- Test cases --------------------------------------------------------------
# Expected = the Sigma rule title that must fire, or $null for benign controls.
# Match    = a unique fragment of the command line, used to tie alerts to a test case.
$cases = @(
    @{ Id='T01'; Technique='T1490'; Exe='vssadmin.exe'; Args=$shadowArgs; Match=$shadowMatch
       Expected='Shadow Copy Deletion via Vssadmin' }
    @{ Id='T02'; Technique='T1490'; Exe='vssadmin.exe'; Args='resize shadowstorage /for=Z: /on=Z: /maxsize=401MB'; Match='resize shadowstorage /for=Z:'
       Expected='Shadow Storage Resize via Vssadmin' }
    @{ Id='T03'; Technique='T1490'; Exe='wmic.exe'; Args="shadowcopy where `"ID='$fakeId'`" delete"; Match='shadowcopy where'
       Expected='Shadow Copy Deletion via WMIC or PowerShell' }
    @{ Id='T04'; Technique='T1490'; Exe='powershell.exe'
       Args="-NoProfile -Command `"Get-CimInstance Win32_ShadowCopy | Where-Object { `$_.ID -eq '$fakeId' } | Remove-CimInstance`""
       Match='Win32_ShadowCopy'; Expected='Shadow Copy Deletion via WMIC or PowerShell' }
    @{ Id='T05'; Technique='T1490'; Exe='bcdedit.exe'; Args='/set {current} recoveryenabled no'; Match='recoveryenabled no'
       Expected='Windows Recovery Disabled via Bcdedit' }
    @{ Id='B01'; Technique='-'; Exe='bcdedit.exe'; Args='/set {current} recoveryenabled yes'; Match='recoveryenabled yes'
       Expected=$null; Note='restores T05' }
    @{ Id='T06'; Technique='T1490'; Exe='bcdedit.exe'; Args='/set {current} bootstatuspolicy ignoreallfailures'; Match='bootstatuspolicy ignoreallfailures'
       Expected='Windows Recovery Disabled via Bcdedit' }
    @{ Id='B02'; Technique='-'; Exe='bcdedit.exe'; Args='/set {current} bootstatuspolicy displayallfailures'; Match='displayallfailures'
       Expected=$null; Note='restores T06' }
    @{ Id='T07'; Technique='T1490'; Exe='wbadmin.exe'; Args='delete catalog -quiet'; Match='delete catalog'
       Expected='Backup Catalog Deletion via Wbadmin' }
    @{ Id='T08'; Technique='T1489'; Exe='net.exe'; Args='stop VSS'; Match='stop VSS'
       Expected='Backup or Shadow Copy Service Stopped or Disabled' }
    @{ Id='T09'; Technique='T1489'; Exe='sc.exe'; Args='stop swprv'; Match='stop swprv'
       Expected='Backup or Shadow Copy Service Stopped or Disabled' }
    @{ Id='T10'; Technique='T1489'; Exe='sc.exe'; Args='config VSS start= disabled'; Match='start= disabled'
       Expected='Backup or Shadow Copy Service Stopped or Disabled' }
    @{ Id='B03'; Technique='-'; Exe='sc.exe'; Args='config VSS start= demand'; Match='start= demand'
       Expected=$null; Note='restores T10' }
    # Benign admin activity that must NOT alert
    @{ Id='B04'; Technique='-'; Exe='vssadmin.exe'; Args='list shadows'; Match='list shadows'; Expected=$null }
    @{ Id='B05'; Technique='-'; Exe='sc.exe'; Args='query VSS'; Match='query VSS'; Expected=$null }
    @{ Id='B06'; Technique='-'; Exe='net.exe'; Args='stop Spooler'; Match='stop Spooler'; Expected=$null }
    @{ Id='B07'; Technique='-'; Exe='net.exe'; Args='start Spooler'; Match='start Spooler'; Expected=$null; Note='restores B06' }
    @{ Id='B08'; Technique='-'; Exe='bcdedit.exe'; Args='/enum {current}'; Match='/enum {current}'; Expected=$null }
)

# --- Run ---------------------------------------------------------------------
$started = Get-Date
Write-Host "[*] Simulation started $started  (destructive: $Destructive)" -ForegroundColor Cyan
$sink = Join-Path $env:TEMP 'rw_sim_output.txt'

foreach ($c in $cases) {
    $c.Skipped = $false
    if (-not (Get-Command $c.Exe -ErrorAction SilentlyContinue)) {
        $c.Skipped = $true
        Write-Host ("  [{0}] SKIPPED - {1} is not installed on this system" -f $c.Id, $c.Exe) -ForegroundColor Yellow
        continue
    }
    $label = if ($c.Expected) { 'ATTACK ' } else { 'BENIGN ' }
    Write-Host ("  [{0}] {1} {2} {3}" -f $c.Id, $label, $c.Exe, $c.Args)
    $p = Start-Process -FilePath $c.Exe -ArgumentList $c.Args -Wait -PassThru -NoNewWindow `
         -RedirectStandardOutput $sink -RedirectStandardError "$sink.err"
    $c.ExitCode = $p.ExitCode
    Start-Sleep -Milliseconds 300
}
Remove-Item $sink, "$sink.err" -ErrorAction SilentlyContinue

# Make sure VSS can be started again for recovery.
sc.exe config VSS start= demand | Out-Null

New-Item -ItemType Directory -Force -Path (Split-Path $ManifestPath) | Out-Null
[pscustomobject]@{
    Started     = $started.ToString('o')
    Finished    = (Get-Date).ToString('o')
    Destructive = [bool]$Destructive
    Host        = $env:COMPUTERNAME
    Cases       = $cases | ForEach-Object { [pscustomobject]$_ }
} | ConvertTo-Json -Depth 5 | Set-Content -Path $ManifestPath -Encoding UTF8

Write-Host "[+] Done. Manifest written to $ManifestPath" -ForegroundColor Green
