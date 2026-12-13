# SOC Incident Response & Threat Hunting Portfolio

Welcome to my Security Operations Center (SOC) portfolio. Here I document end-to-end incident investigations, proactive threat hunting, network traffic analysis, and detection engineering using **Splunk (SPL)**, **Sysmon**, **Wireshark**, and the **MITRE ATT&CK** framework.

- **Analyst:** Mohammed Talha
- **Focus Areas:** Incident Response, Threat Hunting, SIEM Detection (Splunk SPL), Active Directory Security, Network Traffic Analysis, Detection Engineering (YARA/Sigma)

## Investigation Index

| ID | Investigation Title | Domain | MITRE ATT&CK | Severity | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **INC-2026-001** | [LSASS Credential Dumping](./02-LSASS-Credential-Dumping) | Endpoint & SIEM | `T1003.001`, `T1059.001`, `T1036` | High | True Positive |
| **INC-2026-002** | [Ransomware Kill Chain & C2 Hunting](./03-Ransomware-Threat-Hunting) | Threat Hunting | `T1021.006`, `T1071.001`, `T1547.001`, `T1485` | Critical | True Positive |

| **INC-2026-003** | [AD Lateral Movement & LSA Secrets Dumping](./04-AD-Lateral-Movement) | Active Directory & SMB | `T1021.002`, `T1003.004`, `T1569.002` | High | True Positive |
