# SOC Incident Report: LSASS Credential Dumping (T1003.001)

- Incident ID: INC-2026-001  
- Date (UTC): 2026-12-12  
- Analyst: Mohammed Talha  
- Severity: Critical (Simulated Lab)  
- Verdict: True Positive (Ransomware TTP Simulation)  

---

## 1. Executive Summary
- Verdict: True Positive 
- Summary: Proactive threat Hunting across 36,632 Sysmon events uncovered an end-to-and ransomware kill chain involving remote wWinRM execution,encoded PowerShell commands, MITER Caldera C2 agent [ "sandcat.exe" and masqueraded "splunkd.exe" ] Startup Folder Presistentce, and free-space wiping via "cipher.exe" .
- Impact: Full Host compromise with active persistence and inti-forensics disk wiping ('C:\temp\test_del') designed to prevent file recovery .

---

## 2. Scope & Timeline (UTC)
- Time Window : 2021-06-10 10:05:28  -   10:24:50 UTC
-Timeline of Attack Chain:
 - `10:05:28` – `10:18:01`: 'winrshost.exe' spawned 'cmd.exe' executing obfuscated 'Powershell.exe -EncodedCommand' payload (WinRM Remote Exection) .
 - `10:08:58` & `10:09:01`: Powershell lunched C2 agent 'C:\Users\Public\splunkd.exe' ( masqueraded binary ) and 'C:\Users\Administrator\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\' .
 - `10:21:13`: 'notepad++ opened 'C:\Temp\Test.bat' .
 - `10:24:50`: 'cmd.exe' executed 'cipher /W:C:\temp\test_del' to wipe unallocated disk space and prevent recovery of deleted file 
---

## 3. Hunting Hypotheses & Detection Logic (Splunk SPL)
 - Hypotheses Tested : 
  1. Execution of unverified binaries standard Windows/Program File paths .
  2. Remote execution via WinRM ('winrshost.exe') and Base64-encoded Poweshell .
  3. Persistence via Startup folder and impact/anti-forensics via 'cipher.exe' |  'vssadmin,exe' .

- SPL Query 1 (C2 & Unusual Execution):
```spl

index="ransomware" EventCode=1 NOT Image="*\\SplunkUniversalForwarder\\*" NOT Image="C:\\Windows\\*"
| stats count by UtcTime, Image, ParentImage, CommandLine
| sort count
```
![C2 Execution and Masquerading](01-c2-execution.png)

- SPL Query 2 (Persistence & Anti-Forensics Wipe):
```spl

index="ransomware" EventCode=1 (CommandLine="*Startup*" OR CommandLine="*cipher*" OR CommandLine="*test.bat*")
| stats count by UtcTime, Image, ParentImage, CommandLine
| sort UtcTime
```
![Startup Persistence and Cipher Wipe](02-persistence-wipe.png)
---

## 4. MITRE ATT&CK Mapping
- T1021.006 (Lateral Movement): Remote Services — Windows Remote Management (`winrshost.exe`)
- T1059.001 / T1027 (Execution & Defense Evasion): PowerShell `-EncodedCommand` (Obfuscated Files or Information)
- T1036 / T1071.001 (Defense Evasion & C2): Masquerading (`C:\Users\Public\splunkd.exe`) & Web Protocols (`sandcat.exe` -> `10.0.1.12:8888`)
- T1547.001 (Persistence): Boot or Logon Autostart Execution — Startup Folder (`RunWallpaperSetupInit.cmd`)
- T1485 / T1070 (Impact & Defense Evasion): Data Destruction & Indicator Removal (`cipher /W:C:\temp\test_del`)

---

## 5. Detection Engineering & Remediation
-Detection & Tunig : Alert on binaries executing from 'C:\Users\Public\' , Startup folder modification , and 'cipher.exe /w' execution. Exclude legitimate administrative WinRM scripts and monitor for encoded Poweshell payload . 
- Containment & Remediation : Isolate the Compromised host immediately, bloke C2 IP '10.0.1.12' at firewall/proxy, remove 'sandcat.exe' , 'splunkd.exe' , and 'RunWallpaperSetupInit.cmd' , and restore encrypted/deleted file from offline backups.
