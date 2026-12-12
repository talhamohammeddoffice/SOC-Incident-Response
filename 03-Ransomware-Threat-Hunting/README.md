# SOC Threat Hunting Report: Ransomware Kill Chain & C2 Execution

- Incident ID: INC-2026-002  
- Date (UTC): 2026-12-12  
- Analyst: Mohammed Talha  
- Severity: Critical (Simulated Lab)  
- Verdict: True Positive (Ransomware TTP Simulation)  

---

## 1. Executive Summary
- Verdict: True Positive
- Summary: Proactive threat hunting across 36,632 Sysmon events uncovered an end-to-end ransomware kill chain involving remote WinRM execution, encoded PowerShell commands, MITRE Caldera C2 agents (`sandcat.exe` and masqueraded `splunkd.exe`), Startup folder persistence, and free-space wiping via `cipher.exe`.
- Business Impact: Full host compromise with active persistence and anti-forensics disk wiping (`C:\temp\test_del`), posing a high risk of critical operational downtime, irreversible data destruction, and potential extortion.

---

## 2. Scope & Timeline (UTC)
- Time Window: `2021-06-10 10:05:28` – `10:24:50 UTC`
- Timeline of Attack Chain:
  - `10:05:28` – `10:18:01`: `winrshost.exe` spawned `cmd.exe` executing obfuscated `PowerShell.exe -EncodedCommand` payloads (WinRM Remote Execution).
  - `10:08:58` & `10:09:01`: PowerShell launched C2 agents `C:\Users\Public\splunkd.exe` (masqueraded binary) and `C:\Users\Public\sandcat.exe` connecting to C2 server `10.0.1.12` on ports `8888` (HTTP) and `7010` (TCP).
  - `10:19:58` – `10:20:03`: `explorer.exe` / `cmd.exe` deployed persistence script `RunWallpaperSetupInit.cmd` inside `C:\Users\Administrator\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\`.
  - `10:21:13`: `notepad++.exe` opened `C:\Temp\test.bat`.
  - `10:24:50`: `cmd.exe` executed `cipher /W:C:\temp\test_del` to wipe unallocated disk space and prevent recovery of deleted files.

---

## 3. Hunting Hypotheses & Detection Logic (Splunk SPL)
- Hypotheses Tested:
  1. Execution of unverified binaries outside standard Windows/Program Files paths.
  2. Remote execution via WinRM (`winrshost.exe`) and Base64-encoded PowerShell.
  3. Persistence via Startup folder and impact/anti-forensics via `cipher.exe` / `vssadmin.exe`.

- SPL Query 1 (C2 & Unusual Execution):
```spl
index="ransomware" EventCode=1 NOT Image="*\\SplunkUniversalForwarder\\*" NOT Image="C:\\Windows\\*"
| stats count by UtcTime, Image, ParentImage, CommandLine
| sort count
```
![C2 Execution and Masquerading](01-c2-execution.png?v=2)

- SPL Query 2 (Persistence & Anti-Forensics Wipe):
```spl
index="ransomware" EventCode=1 (CommandLine="*Startup*" OR CommandLine="*cipher*" OR CommandLine="*test.bat*")
| stats count by UtcTime, Image, ParentImage, CommandLine
| sort UtcTime
```
![Startup Persistence and Cipher Wipe](02-persistence-wipe.png?v=2)

---

## 4. MITRE ATT&CK Mapping
- T1021.006 (Lateral Movement): Remote Services — Windows Remote Management (`winrshost.exe`)
- T1059.001 / T1027 (Execution & Defense Evasion): PowerShell `-EncodedCommand` (Obfuscated Files or Information)
- T1036 / T1071.001 (Defense Evasion & C2): Masquerading (`C:\Users\Public\splunkd.exe`) & Web Protocols (`sandcat.exe` -> `10.0.1.12:8888`)
- T1547.001 (Persistence): Boot or Logon Autostart Execution — Startup Folder (`RunWallpaperSetupInit.cmd`)
- T1485 / T1070 (Impact & Defense Evasion): Data Destruction & Indicator Removal (`cipher /W:C:\temp\test_del`)

---

## 5. Indicators of Compromise (IOCs)

| Type | Value | Context |
| :--- | :--- | :--- |
| **IP Address** | `10.0.1.12` | MITRE Caldera C2 Server (Ports `8888`, `7010`) |
| **Malicious File** | `C:\Users\Public\sandcat.exe` | Caldera C2 Agent |
| **Masqueraded File** | `C:\Users\Public\splunkd.exe` | Malicious binary disguised as Splunk daemon |
| **Persistence Script** | `RunWallpaperSetupInit.cmd` | Deployed in Windows Startup folder |
| **Wipe Target** | `C:\temp\test_del` | Target directory for `cipher.exe /W` |

---

## 6. Detection Engineering & Remediation
- Detection & Tuning: Alert on binaries executing from `C:\Users\Public\`, Startup folder modifications (`EventCode=11`), and `cipher.exe /W` execution. Exclude legitimate administrative WinRM scripts (FPs) and monitor for encoded PowerShell payloads.
- Containment & Remediation: Isolate the compromised host immediately, block C2 IP `10.0.1.12` at the firewall/proxy, remove `sandcat.exe`, `splunkd.exe`, and `RunWallpaperSetupInit.cmd`, and restore encrypted/deleted files from offline backups.
