# SOC Incident Report: AD Lateral Movement & LSA Secrets Dumping via SMB (`T1021.002`)

- Incident ID: INC-2026-003  
- Date (UTC): 2026-12-13  
- Analyst: Mohammed Talha  
- Severity: High (Simulated Lab)  
- Verdict: True Positive (Atomic Red Team & Impacket Simulation)  

---

## 1. Executive Summary
- Verdict: True Positive
- Summary: On December 13, 2026 (`13:08:09` – `13:11:51`), an adversary operating under `ATTACKRANGE\Administrator` downloaded `PSTools.zip` via PowerShell, extracted `PsExec.exe`, dumped LSA Secrets from the registry (`HKLM\security\policy\secrets`), and executed remote commands over SMB (`ADMIN$` / `C$`) using `PsExec` and Impacket's `smbexec` service (`BTOBTO`).
- Impact: Compromise of privileged credentials (`Administrator` and LSA Secrets) with active SMB lateral movement capability across domain endpoints, posing a severe risk of full Domain Admin takeover.

---

## 2. Scope & Timeline (UTC)
- Compromised Account: `ATTACKRANGE\Administrator`
- Source / Target Hosts: `10.0.1.14` / `localhost` (`127.0.0.1`)
- Time Window: `2026-12-13 13:08:09` – `13:11:51`
- Timeline of Attack Chain:
  - `13:08:09`: `powershell.exe` downloaded `PSTools.zip` from `sysinternals.com` and extracted `PsExec.exe` to `C:\PSTools\` and `C:\AtomicRedTeam\atomics\T1003.004\bin\`.
  - `13:08:09`: `cmd.exe` spawned `PsExec.exe -accepteula -s reg save HKLM\security\policy\secrets C:\Users\ADMINI~1\AppData\Local\Temp\secrets` to dump LSA Secrets as `SYSTEM`.
  - `13:08:09`: `cmd.exe` executed `C:\PSTools\PsExec.exe \\localhost -accepteula -c C:\Windows\System32\cmd.exe` to initiate SMB lateral movement.
  - `13:10:34`: `services.exe` created registry key `HKLM\System\CurrentControlSet\Services\BTOBTO\ImagePath` (Impacket `smbexec`), executing `%SYSTEMROOT%\rIIFPrqF.bat`, redirecting output to `\\127.0.0.1\C$\__output`, and spawning `cmd.exe` -> `calc.exe`.
  - `13:11:51`: `services.exe` modified/re-invoked `HKLM\System\CurrentControlSet\Services\BTOBTO\ImagePath` for a second remote execution cycle.

---

## 3. Investigation & Detection Logic (Splunk SPL)
- Baseline & Triage: Filtered 226 raw events across Security (`EventCode=5145`) and Sysmon (`EventCode=1`, `13`), separating routine `SYSVOL`/`IPC$` (`lsarpc`) noise from malicious SMB admin share activity.

- SPL Query 1 (Tool Staging & LSA Secrets Dump - EventCode 1):
```spl
index="lateral_ex4" EventCode=1 | stats count by _time, Image, CommandLine, ParentImage, ParentCommandLine, User, Hashes
```
![Sysmon Event 1 CommandLine](01-sysmon-event1-commandline.png)

- SPL Query 2 (Impacket `smbexec` Service Creation - EventCode 13):
```spl
index="lateral_ex4" EventCode=13 | stats count by _time, Image, TargetObject, Details
```
![Sysmon Event 13 smbexec](02-sysmon-event13-smbexec.png)

- SPL Query 3 (Account Scoping):
```spl
index="lateral_ex4" *PSTools.zip* | stats count by User
```
![Account Scoping](03-account-scoping.png)

---

## 4. MITRE ATT&CK Mapping
- T1021.002 (Lateral Movement): Remote Services — SMB/Windows Admin Shares (`PsExec` & `smbexec`)
- T1003.004 (Credential Access): OS Credential Dumping — LSA Secrets (`reg save HKLM\security\policy\secrets`)
- T1569.002 (Execution): System Services — Service Execution (`BTOBTO` service via `services.exe`)
- T1059.001 / T1059.003 (Execution): PowerShell & Windows Command Shell
- T1105 (Command and Control): Ingress Tool Transfer (`PSTools.zip` download)

---

## 5. Indicators of Compromise (IOCs)

| Category | Indicator | Context |
| :--- | :--- | :--- |
| **File Path** | `C:\Users\ADMINI~1\AppData\Local\Temp\PSTools.zip` | Downloaded Sysinternals archive |
| **File Path** | `C:\PSTools\PsExec.exe` | Staged lateral movement binary |
| **File Path** | `C:\Users\ADMINI~1\AppData\Local\Temp\secrets` | Exported LSA Secrets registry hive |
| **Script / Share** | `%SYSTEMROOT%\rIIFPrqF.bat` / `\\127.0.0.1\C$\__output` | Ephemeral `smbexec` payload & output share |
| **Registry Key** | `HKLM\System\CurrentControlSet\Services\BTOBTO\ImagePath` | Impacket `smbexec` service creation |
| **MD5 Hash** | `C550A44B827C21F18F35AE160F15C9DF` | `PsExec.exe` binary hash |

---

## 6. Detection Engineering & Remediation
- Splunk Detection Rule (`smbexec` / Remote Service Execution):
```spl
index=* EventCode=13 TargetObject="*\\System\\CurrentControlSet\\Services\\*\\ImagePath"
| where like(Details, "%COMSPEC%") AND (like(Details, "%\\C\$\\%") OR like(Details, "%\\ADMIN\$\\%") OR like(Details, "%.bat%"))
| stats count by _time, host, Image, TargetObject, Details
```
- Containment & Remediation: Isolate compromised hosts via EDR (preserving volatile memory before cleanup), reset `ATTACKRANGE\Administrator` and LSA Secrets service passwords, remove `C:\PSTools\`, `%TEMP%\secrets`, and the `BTOBTO` registry key, enforce SMB signing, and restrict `ADMIN$`/`C$` share access.
