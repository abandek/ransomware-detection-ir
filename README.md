# Ransomware Detection & Response on a Windows VM
Sigma rules + Sysmon + Chainsaw + an IR runbook based on NIST SP 800-61.

**Team:** Mara Anderson, Alyssa Hoffman, Huy Vo, Ayush Bandekar, Shaan Kagadagar

```
 Stage 1: Telemetry          Stage 2: Detection             Stage 3: Response
┌──────────────────┐      ┌────────────────────────┐      ┌──────────────────────┐
│ Windows VM       │      │ Chainsaw + Sigma rules │      │ IR Runbook           │
│ Sysmon Event ID 1├─────►│ T1490 / T1489 matches  ├─────►│ Collect → Isolate →  │
│ (full cmd line)  │ evtx │ → alert                │alert │ Kill → Recover       │
└──────────────────┘      └────────────────────────┘      └──────────────────────┘
```

## Project layout
| Path | What it is |
|---|---|
| `sysmon/sysmonconfig.xml` | Sysmon config: every process creation with its full command line, plus ransom-note file drops |
| `sigma/rules/*.yml` | 6 Sigma detection rules (see table below) |
| `scripts/Install-Chainsaw.ps1` | Downloads Chainsaw and its Sigma field mappings into `tools/` |
| `scripts/Invoke-Hunt.ps1` | **Stage 2.** Exports the Sysmon log and runs the rules with Chainsaw |
| `scripts/Invoke-RansomwareSimulation.ps1` | Safely reproduces ransomware's pre-encryption commands (no encryption) |
| `scripts/Test-Detections.ps1` | Simulate → hunt → score every case (detection rate and false positives) |
| `scripts/Invoke-IRResponse.ps1` | **Stage 3.** Collect evidence, isolate, kill, recover, release |
| `runbook/IR-Runbook-Ransomware.md` | The incident response runbook |
| `runbook/Incident-Report-Template.md` | Report to fill in for each incident |

## Detection rules
| Rule | ATT&CK | Level | Catches |
|---|---|---|---|
| Shadow Copy Deletion via Vssadmin | T1490 | critical | `vssadmin delete shadows /all /quiet` |
| Shadow Storage Resize via Vssadmin | T1490 | high | `vssadmin resize shadowstorage ... /maxsize=401MB` |
| Shadow Copy Deletion via WMIC or PowerShell | T1490 | critical | `wmic shadowcopy delete`, `Get-CimInstance Win32_ShadowCopy \| Remove-CimInstance` |
| Windows Recovery Disabled via Bcdedit | T1490 | high | `bcdedit /set {default} recoveryenabled no`, `bootstatuspolicy ignoreallfailures` |
| Backup Catalog Deletion via Wbadmin | T1490 | critical | `wbadmin delete catalog -quiet` |
| Backup or Shadow Copy Service Stopped or Disabled | T1489 | high | `net stop VSS`, `sc stop swprv`, `sc config VSS start= disabled`, SQL and backup agents |

## Setup (inside the Windows VM, elevated PowerShell)
```powershell
# 0. Allow local scripts for this session
Set-ExecutionPolicy -Scope Process Bypass

# 1. Apply the Sysmon config (Sysmon is already installed)
Sysmon64.exe -c .\sysmon\sysmonconfig.xml

# 2. Install Chainsaw
.\scripts\Install-Chainsaw.ps1
```
**Take a VirtualBox snapshot now** (e.g. "Clean Baseline + tools") so you can return to this point after each test run.

## Run it
```powershell
# Full end-to-end test: simulate attack → detect → score
.\scripts\Test-Detections.ps1

# Hunt manually (e.g. during a live demo)
.\scripts\Invoke-Hunt.ps1 -Since (Get-Date).AddMinutes(-15)

# Respond (follow runbook/IR-Runbook-Ransomware.md)
.\scripts\Invoke-IRResponse.ps1 -Action Collect
.\scripts\Invoke-IRResponse.ps1 -Action Isolate
.\scripts\Invoke-IRResponse.ps1 -Action Kill -ProcessId <PID>
.\scripts\Invoke-IRResponse.ps1 -Action Recover
.\scripts\Invoke-IRResponse.ps1 -Action Release
```

## Test plan
`Invoke-RansomwareSimulation.ps1` runs **10 attack cases** and **8 benign controls**:

- **Attack cases (T01–T10)** use the same tools and command-line shapes as real ransomware. They target a fake shadow-copy ID or a non-existent `Z:` drive, so they fail harmlessly, but Sysmon still logs them. Every attack case must produce its expected alert (**true positive**).
- **Benign controls (B01–B08)** are normal admin commands such as `vssadmin list shadows`, `sc query VSS` and `net stop Spooler`, plus the commands that undo the attack cases. None of them may alert (**true negative**).
- `-Destructive` really runs `vssadmin delete shadows /all /quiet`. Only use it on a snapshot.

`Test-Detections.ps1` prints a per-case verdict table and the overall detection rate and false-positive count. It also saves a CSV to `output/` that you can use for the results slide.

The script refuses to run unless it detects a VM. **Never run the simulation on a personal or production machine.**

## Validation against public attack logs
The rules were also run against the **278 `.evtx` files in EVTX-ATTACK-SAMPLES**, which ships with Chainsaw in `tools/chainsaw/chainsaw/EVTX-ATTACK-SAMPLES`:

```powershell
$cs = '.\tools\chainsaw\chainsaw'
& "$cs\chainsaw_x86_64-pc-windows-msvc.exe" hunt "$cs\EVTX-ATTACK-SAMPLES" -s .\sigma\rules --mapping "$cs\mappings\sigma-event-logs-all.yml"
```

| Result | Detail |
|---|---|
| 4 alerts, all correct | `PanacheSysmon_vs_AtomicRedTeam01.evtx` (Atomic Red Team T1490): `vssadmin delete shadows /all /quiet`, `wbadmin delete catalog -quiet`, `bcdedit ... recoveryenabled no`, `bcdedit ... bootstatuspolicy ignoreallfailures` |
| 0 false positives | No alerts on the other 277 files, which cover credential theft, lateral movement, persistence and more |

## Suggested demo flow (presentation)
1. Show the clean VM and Sysmon running.
2. Run `Invoke-RansomwareSimulation.ps1`.
3. Run `Invoke-Hunt.ps1` and show the alerts with their T1490/T1489 tags.
4. Walk through the runbook: run `Collect`, then `Isolate`, then `Recover`.
5. Show the `Test-Detections.ps1` scorecard (detection rate and false positives).

## References
- NIST SP 800-61r2, *Computer Security Incident Handling Guide*
- MITRE ATT&CK [T1490 Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/) and [T1489 Service Stop](https://attack.mitre.org/techniques/T1489/)
- [SigmaHQ](https://github.com/SigmaHQ/sigma), [Chainsaw](https://github.com/WithSecureLabs/chainsaw), [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon)
