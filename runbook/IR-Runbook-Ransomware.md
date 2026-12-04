# Incident Response Runbook: Ransomware Recovery Inhibition (T1490 / T1489)

| | |
|---|---|
| **Scope** | Windows endpoint showing pre-encryption ransomware behaviour |
| **Triggers** | Any alert from the Sigma rules in `sigma/rules/` |
| **Framework** | NIST SP 800-61 (Prepare, Detect & Analyze, Contain, Eradicate, Recover, Post-Incident) |
| **Authors** | Mara Anderson, Alyssa Hoffman, Huy Vo, Ayush Bandekar, Shaan Kagadagar |

> **Speed matters.** Deleting shadow copies and stopping backup services are the last steps before
> encryption starts. If one of these alerts fires, treat it as an active attack until you have proven otherwise.
> The goal is to contain the host within **15 minutes** of the alert.

---

## 0. Alert → severity quick reference

| Sigma rule | ATT&CK | Level | First action |
|---|---|---|---|
| Shadow Copy Deletion via Vssadmin | T1490 | Critical | Isolate immediately, then triage |
| Shadow Copy Deletion via WMIC or PowerShell | T1490 | Critical | Isolate immediately, then triage |
| Backup Catalog Deletion via Wbadmin | T1490 | Critical | Isolate immediately, then triage |
| Shadow Storage Resize via Vssadmin | T1490 | High | Triage (≤ 5 min), then isolate if unexplained |
| Windows Recovery Disabled via Bcdedit | T1490 | High | Triage (≤ 5 min), then isolate if unexplained |
| Backup or Shadow Copy Service Stopped or Disabled | T1489 | High | Triage (≤ 5 min), then isolate if unexplained |

**Escalate to Critical** if two or more different rules fire on the same host within 10 minutes.
That combination is almost never legitimate.

---

## 1. Preparation (before any incident)

- [ ] Sysmon is installed with `sysmon/sysmonconfig.xml`, and Event ID 1 records full command lines.
- [ ] Chainsaw is installed (`scripts/Install-Chainsaw.ps1`) and the rules pass `scripts/Test-Detections.ps1`.
- [ ] A **clean baseline snapshot** of the VM exists (VirtualBox → Snapshots → "Clean Baseline").
- [ ] Backups are stored **offline** or on a separate system the endpoint cannot write to.
- [ ] The analyst has local admin on the endpoint and access to the VirtualBox host.
- [ ] Contacts are listed: team lead, IT owner of the host, and whoever approves a restore.

---

## 2. Detection & Analysis

### 2.1 Confirm the alert
```powershell
.\scripts\Invoke-Hunt.ps1 -Since (Get-Date).AddHours(-1)
```
Record the following for every hit: **timestamp, rule, Image, CommandLine, ParentImage, User, ProcessId**.

### 2.2 Triage questions (answer within 5 minutes)

| Question | Where to look | Suspicious if... |
|---|---|---|
| Who ran it? | `User` field | Normal user account, SYSTEM launched from an odd parent, or a service account |
| What launched it? | `ParentImage` | `cmd.exe`/`powershell.exe` started by Office, a browser, `rundll32`, or an EXE in `%TEMP%`, `%APPDATA%` or `Downloads` |
| Is there a change ticket? | Ask the IT owner | No planned maintenance |
| Did several techniques fire? | Hunt output | Shadow deletion **and** a service stop or bcdedit change |
| Are files being renamed? | Sysmon Event ID 11, file share | New extensions (`.locked`, `.encrypted`) or ransom notes appear |

### 2.3 Decide
- **Benign** (documented admin activity): close the alert, record the justification, and consider tuning the rule's `falsepositives`.
- **Malicious or unexplained**: declare an incident, start the incident report (`runbook/Incident-Report-Template.md`) and go to **section 3**.

---

## 3. Containment

Do these steps **in order**. Write every step down with a timestamp; `Invoke-IRResponse.ps1` logs to `evidence/response_actions.log` automatically.

1. **Preserve volatile evidence first** (≈1 min). Process and network state disappear once you kill or isolate.
   ```powershell
   .\scripts\Invoke-IRResponse.ps1 -Action Collect
   ```
2. **Isolate the host from the network.** Use either option:
   - On the endpoint:
     ```powershell
     .\scripts\Invoke-IRResponse.ps1 -Action Isolate
     ```
   - On the VirtualBox host (works even if the guest is compromised):
     ```powershell
     VBoxManage controlvm "<VM name>" setlinkstate1 off
     ```
3. **Stop the malicious process tree.** Use the `ProcessId`/`ParentProcessId` from the alert or from `processes.csv`. Kill the **parent** (the dropper or ransomware binary), not just `vssadmin.exe`.
   ```powershell
   .\scripts\Invoke-IRResponse.ps1 -Action Kill -ProcessId <PID>
   ```
4. **If encryption has already started:** pause or suspend the VM (VirtualBox → Machine → Pause), or power it off. This saves the remaining files. Take a VirtualBox snapshot of the infected state as evidence before you change anything else.
5. Disable the user account that ran the commands if credentials may be compromised.

---

## 4. Eradication

1. Identify the binary: get `Image` / `ParentImage` from the alert and its SHA256 from `response_actions.log`.
2. Look for persistence in the collected `run_keys.txt`, `scheduled_tasks.csv` and `services.csv`, and in Sysmon Event ID 13.
3. Delete the binary and any persistence entries, or, preferably, **rebuild from the clean snapshot** (section 5). Rebuilding is the safer choice for ransomware.
4. Reset the credentials of any account used in the attack.
5. Re-run the hunt to confirm there are no new alerts:
   ```powershell
   .\scripts\Invoke-Hunt.ps1 -Since (Get-Date).AddMinutes(-30)
   ```

---

## 5. Recovery

| Situation | Recovery path |
|---|---|
| Attack stopped **before** encryption | `Invoke-IRResponse.ps1 -Action Recover` re-enables VSS and Windows Recovery. Verify with `vssadmin list shadows` and `bcdedit /enum {current}` |
| Files encrypted, shadow copies survived | Restore files from the shadow copy (Previous Versions tab, or `vssadmin list shadows` → copy from `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\`) |
| Files encrypted, shadow copies gone | Restore the VM from the clean snapshot, then restore user data from the offline backup |

Restore the VM from the snapshot (run on the VirtualBox host):
```powershell
VBoxManage controlvm "<VM name>" poweroff
VBoxManage snapshot  "<VM name>" restore "Clean Baseline"
VBoxManage startvm   "<VM name>"
```
After you restore:
- [ ] Sysmon is running: `Get-Service Sysmon64`
- [ ] The detections work: `.\scripts\Test-Detections.ps1` returns **PASS**
- [ ] The host is reconnected: `Invoke-IRResponse.ps1 -Action Release` or `VBoxManage controlvm "<VM name>" setlinkstate1 on`
- [ ] Monitor the host closely for 48 hours by re-running the hunt periodically

---

## 6. Post-Incident Activity (within 5 days)

- Complete `runbook/Incident-Report-Template.md`: timeline, root cause, impact, actions taken.
- Measure **time to detect** (first malicious event → alert) and **time to contain** (alert → isolation).
- Rule tuning: add any missed command variants to the Sigma rules and add a test case for each to `Invoke-RansomwareSimulation.ps1`.
- Lessons learned: work out how the binary got onto the host and how to block that initial access.
