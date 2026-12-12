# SOC Incident Report: LSASS Credential Dumping (T1003.001)

- Incident ID: INC-2026-001  
- Date (UTC): 2026-12-11  
- Analyst: Mohammed Talha  
- Severity: High (Simulated Lab)  
- Verdict: True Positive (Atomic Red Team Simulation)  

---

## 1. Executive Summary
- Verdict: True Positive 
- Summary: Multiple unauthorized processes accessed `lsass.exe` memory with high-privilege masks (`0x1fffff`, `0x1410`) and generated dump files (`lsass_dump.dmp`) across two hosts (`win-dc-262` and `win-dc-807`).
- Impact: Potential credential exposure on affected endpoints, posing a high risk of lateral movement and full Active Directory Domain Admin takeover if privileged hashes are extracted.

---

## 2. Scope & Timeline (UTC)
- `win-dc-807.attackrange.local` (2020-11-03 15:51:06 – 15:53:06):
  - `15:51:06`: `powershell.exe` accessed `lsass.exe` (`0x1410`).
  - `15:52:58`: Unverified binary `...\Temp\444c305e-38f4-478b-b616-d924c3206d1d.exe` accessed `lsass.exe` (`0x1fffff`, 38 events).
  - `15:52:59`: `procdump64.exe` (`ProcessGuid: {D28789B6-7CDB-5FA1-1D01-000000008801}`) created `C:\Windows\Temp\lsass_dump.dmp`.
  - `15:53:03`: `rundll32.exe` (`0x1410`/`0x1fffff`) and `Outflank-Dumpert.exe` (`0x1fffff`) accessed `lsass.exe`.

- `win-dc-262.attackrange.local` (2021-02-03 16:49:54 – 16:51:14):
  - `16:49:54` & `16:51:08`: `cmd.exe /c del C:\Windows\Temp\lsass_dump.dmp` executed (pre-test/inter-run cleanup).
  - `16:51:01`: `procdump64.exe` created `C:\Windows\Temp\lsass_dump.dmp`.
  - `16:51:14`: Renamed binary `notprocdump64.exe` (`ProcessGuid: {29E67E80-D482-601A-4E30-00000000A301}`) created `C:\Windows\Temp\lsass_dump.dmp`.

- Note: Domain Controller role is inferred from hostnames as a hypothesis pending AD verification.

---

## 3. Detection Logic & Evidence (Splunk SPL)
```spl
index=attack_data EventCode=10 TargetImage="*\\lsass.exe"
| where GrantedAccess IN ("0x1fffff", "0x1410", "0x1010", "0x1438", "0x143a")

| where NOT match(SourceImage, "(?i)^C:\\\\(Windows\\\\System32|Program Files|Program Files x86)\\\\(MsMpEng\.exe|csrss\.exe|wininit\.exe|services\.exe|svchost\.exe|taskmgr\.exe)\$")
| stats count min(UtcTime) as first_seen max(UtcTime) as last_seen by Computer, SourceImage, GrantedAccess
```
- Correlated Artifacts: Sysmon `EventCode=10` (LSASS access), `EventCode=1` (Parent chain: `powershell.exe` / `cmd.exe` -> `procdump.exe`), and `EventCode=11` (`lsass_dump.dmp` creation).

![Splunk Detection Output](splunk.png?v=2)

---

## 4. MITRE ATT&CK Mapping
- T1003.001 (Credential Access): OS Credential Dumping — LSASS Memory
- T1059.001 / T1059.003 (Execution): PowerShell & Windows Command Shell
- T1036 / T1070.004 (Defense Evasion): Masquerading (`notprocdump.exe`) & Indicator Removal (File Deletion)

---

## 5. Detection Engineering & Remediation
- Exclude verified signed EDR/AV and backup agents (FPs). Monitor for process injection into allowlisted binaries or Sysmon tampering.
- Isolate hosts if unauthorized, reset exposed credentials (double-reset `krbtgt` if DC compromise is confirmed), and enforce Credential Guard.

---

## 6. Indicators of Compromise (IOCs)

| Type | Indicator / Value | Context |
| :--- | :--- | :--- |
| **File / Path** | `C:\Windows\Temp\lsass_dump.dmp` | Extracted LSASS memory dump |
| **Binary** | `Outflank-Dumpert.exe` / `notprocdump64.exe` | Unauthorized and masqueraded dumping tools |
| **Binary** | `...\Temp\444c305e-38f4-478b-b616-d924c3206d1d.exe` | Unverified process accessing `lsass.exe` |
