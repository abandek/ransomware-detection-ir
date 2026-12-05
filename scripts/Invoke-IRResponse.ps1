<#
.SYNOPSIS
  Stage 3 (Response) helper for the IR runbook. Run elevated on the affected host.

.PARAMETER Action
  Collect  - snapshot volatile evidence (processes, connections, persistence, logs) BEFORE changing anything
  Isolate  - block all inbound/outbound traffic with Windows Firewall (backs up the current policy first)
  Kill     - kill a suspicious process and its children (-ProcessId required)
  Release  - restore the firewall policy saved by Isolate
  Recover  - re-enable VSS and Windows Recovery settings the ransomware tampered with

.EXAMPLE
  .\scripts\Invoke-IRResponse.ps1 -Action Collect
  .\scripts\Invoke-IRResponse.ps1 -Action Isolate
  .\scripts\Invoke-IRResponse.ps1 -Action Kill -ProcessId 4321
  .\scripts\Invoke-IRResponse.ps1 -Action Recover
  .\scripts\Invoke-IRResponse.ps1 -Action Release
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Collect','Isolate','Kill','Release','Recover')][string]$Action,
    [int]$ProcessId,
    [string]$EvidenceRoot  # default set below: $PSScriptRoot is empty in param defaults under 'powershell -File' (PS 5.1)
)
$ErrorActionPreference = 'Stop'
if (-not $EvidenceRoot) { $EvidenceRoot = Join-Path $PSScriptRoot '..\evidence' }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run from an elevated (Administrator) PowerShell.' }

$EvidenceRoot = [IO.Path]::GetFullPath($EvidenceRoot)
New-Item -ItemType Directory -Force -Path $EvidenceRoot | Out-Null
$fwBackup = Join-Path $EvidenceRoot 'firewall_before_isolation.wfw'
$actionLog = Join-Path $EvidenceRoot 'response_actions.log'

function Write-ActionLog([string]$msg) {
    $line = '{0:o}  {1}  {2}  {3}' -f (Get-Date), $env:COMPUTERNAME, $env:USERNAME, $msg
    Add-Content -Path $actionLog -Value $line
    Write-Host "[+] $msg" -ForegroundColor Green
}

switch ($Action) {

    'Collect' {
        $dir = Join-Path $EvidenceRoot ("{0}_{1:yyyyMMdd_HHmmss}" -f $env:COMPUTERNAME, (Get-Date))
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Write-Host "[*] Collecting evidence into $dir"

        Get-CimInstance Win32_Process |
            Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate |
            Export-Csv (Join-Path $dir 'processes.csv') -NoTypeInformation
        Get-NetTCPConnection -ErrorAction SilentlyContinue |
            Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess |
            Export-Csv (Join-Path $dir 'tcp_connections.csv') -NoTypeInformation
        Get-Service | Select-Object Name, DisplayName, Status, StartType |
            Export-Csv (Join-Path $dir 'services.csv') -NoTypeInformation
        Get-ScheduledTask | Select-Object TaskPath, TaskName, State, @{n='Actions';e={($_.Actions.Execute) -join ';'}} |
            Export-Csv (Join-Path $dir 'scheduled_tasks.csv') -NoTypeInformation
        foreach ($k in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
                       'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                       'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
                       'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce') {
            if (Test-Path $k) {
                Get-ItemProperty $k | Out-String | Add-Content (Join-Path $dir 'run_keys.txt')
            }
        }
        vssadmin list shadows    2>&1 | Out-File (Join-Path $dir 'shadow_copies.txt')
        bcdedit /enum '{current}' 2>&1 | Out-File (Join-Path $dir 'bcdedit.txt')

        foreach ($log in 'Microsoft-Windows-Sysmon/Operational', 'Security', 'System') {
            $file = Join-Path $dir (($log -replace '[/ ]', '_') + '.evtx')
            wevtutil epl $log $file /ow:true
        }

        # Hash everything so evidence integrity can be proven later.
        Get-ChildItem $dir -File | Get-FileHash -Algorithm SHA256 |
            Select-Object @{n='File';e={Split-Path $_.Path -Leaf}}, Hash |
            Export-Csv (Join-Path $dir 'SHA256SUMS.csv') -NoTypeInformation
        Write-ActionLog "Evidence collected to $dir"
    }

    'Isolate' {
        if (-not (Test-Path $fwBackup)) { netsh advfirewall export $fwBackup | Out-Null }
        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True `
            -DefaultInboundAction Block -DefaultOutboundAction Block
        # Remove any allow rules' effect by disabling them; Release restores the exported policy.
        Get-NetFirewallRule -Enabled True -Action Allow | Disable-NetFirewallRule
        Write-ActionLog "Host isolated (all traffic blocked). Policy backup: $fwBackup"
    }

    'Kill' {
        if (-not $ProcessId) { throw 'Specify -ProcessId.' }
        $p = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId"
        if (-not $p) { throw "No process with PID $ProcessId." }
        $info = "$($p.Name) PID=$ProcessId Path=$($p.ExecutablePath) Cmd=$($p.CommandLine)"
        if ($p.ExecutablePath -and (Test-Path $p.ExecutablePath)) {
            $hash = (Get-FileHash $p.ExecutablePath -Algorithm SHA256).Hash
            $info += " SHA256=$hash"
        }
        taskkill /PID $ProcessId /T /F | Out-Null
        Write-ActionLog "Killed process tree: $info"
    }

    'Release' {
        if (-not (Test-Path $fwBackup)) { throw "No firewall backup at $fwBackup - nothing to restore." }
        netsh advfirewall import $fwBackup | Out-Null
        Remove-Item $fwBackup
        Write-ActionLog 'Firewall policy restored; host released from isolation.'
    }

    'Recover' {
        sc.exe config VSS start= demand | Out-Null
        sc.exe config swprv start= demand | Out-Null
        Start-Service VSS -ErrorAction SilentlyContinue
        bcdedit /set '{current}' recoveryenabled yes | Out-Null
        bcdedit /set '{current}' bootstatuspolicy displayallfailures | Out-Null
        Write-ActionLog 'VSS/swprv re-enabled; Windows Recovery and boot status policy restored.'
        Write-Host '    Next: restore data from the clean snapshot / offline backup (see runbook section 6).'
    }
}
