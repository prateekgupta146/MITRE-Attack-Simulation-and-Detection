# MITRE ATT&CK Technique Mapping

## 1. Introduction

This document provides a consolidated mapping of the 30 selected MITRE ATT&CK techniques included in the MITRE ATT&CK Simulation & Detection Lab.

The mapping connects adversary behaviors with their corresponding ATT&CK tactics, potential endpoint telemetry, and detection objectives.

The MITRE ATT&CK framework is used to classify adversary behavior and provide a consistent structure for security monitoring and investigation.

**Framework:** MITRE ATT&CK Enterprise

Reference: https://attack.mitre.org/

## 2. Technique Coverage Summary

| No. | ATT&CK Tactic | Number of Techniques |
|---|---|---:|
| 1 | Discovery | 14 |
| 2 | Execution | 2 |
| 3 | Persistence | 3 |
| 4 | Defense Evasion | 4 |
| 5 | Command and Control | 1 |
| 6 | Collection | 3 |
| 7 | Exfiltration | 1 |
| 8 | Impact | 2 |
| | **Total** | **30** |

## 3. Discovery Techniques

Discovery techniques describe adversary activities used to understand system information, accounts, processes, network configuration, and available resources.

| No. | Technique ID | Technique Name | Relevant Telemetry | Detection Objective |
|---|---|---|---|---|
| 01 | T1033 | System Owner/User Discovery | Sysmon Event ID 1; process command line | Identify user and account discovery commands |
| 02 | T1082 | System Information Discovery | Sysmon Event ID 1; command-line activity | Identify system information gathering |
| 03 | T1057 | Process Discovery | Sysmon Event ID 1; process execution | Identify process enumeration commands |
| 04 | T1016 | System Network Configuration Discovery | Sysmon Event ID 1; process activity | Identify network configuration discovery |
| 05 | T1049 | System Network Connections Discovery | Sysmon Event ID 1; Event ID 3 where applicable | Identify network connection enumeration |
| 06 | T1087.001 | Account Discovery: Local Account | Sysmon Event ID 1; Windows Security logs where available | Identify local account enumeration |
| 07 | T1069.001 | Permission Groups Discovery: Local Groups | Sysmon Event ID 1; Windows Security logs where available | Identify local group enumeration |
| 08 | T1135 | Network Share Discovery | Sysmon Event ID 1; network activity where available | Identify network share enumeration |
| 09 | T1083 | File and Directory Discovery | Sysmon Event ID 1; Event ID 11 where relevant | Identify file and directory enumeration |
| 10 | T1012 | Query Registry | Sysmon Event ID 1; registry-related telemetry | Identify registry information discovery |
| 20 | T1124 | System Time Discovery | Sysmon Event ID 1; process command line | Identify system time discovery commands |
| 26 | T1201 | Password Policy Discovery | Sysmon Event ID 1; Windows security and policy logs where available | Identify password policy enumeration |
| 27 | T1518.001 | Security Software Discovery | Sysmon Event ID 1; process execution | Identify security product enumeration |
| 28 | T1120 | Peripheral Device Discovery | Sysmon Event ID 1; relevant device and system telemetry | Identify peripheral device discovery |

## 4. Execution Techniques

Execution techniques describe adversary activities used to execute commands, scripts, or programs.

| No. | Technique ID | Technique Name | Relevant Telemetry | Detection Objective |
|---|---|---|---|---|
| 11 | T1059.001 | Command and Scripting Interpreter: PowerShell | Sysmon Event ID 1; PowerShell logging | Identify suspicious PowerShell execution |
| 12 | T1059.003 | Command and Scripting Interpreter: Windows Command Shell | Sysmon Event ID 1; process command line | Identify suspicious Windows command shell activity |

## 5. Persistence Techniques

Persistence techniques describe methods used to maintain access to a system.

| No. | Technique ID | Technique Name | Relevant Telemetry | Detection Objective |
|---|---|---|---|---|
| 13 | T1053.005 | Scheduled Task/Job: Scheduled Task | Sysmon Event ID 1; Windows Task Scheduler logs | Identify unusual scheduled task creation or execution |
| 14 | T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Sysmon Event IDs 12, 13 and 14; Event ID 11 where relevant | Identify suspicious startup persistence modifications |
| 29 | T1197 | BITS Jobs | Sysmon Event ID 1; BITS Client operational logs | Identify unusual Background Intelligent Transfer Service activity |

## 6. Defense Evasion Techniques

Defense evasion techniques describe activities intended to avoid detection or reduce available evidence.

| No. | Technique ID | Technique Name | Relevant Telemetry | Detection Objective |
|---|---|---|---|---|
| 16 | T1218.011 | System Binary Proxy Execution: Rundll32 | Sysmon Event ID 1; process command line | Identify unusual rundll32 execution |
| 17 | T1070.004 | Indicator Removal: File Deletion | Sysmon Event ID 23 or 26 when configured; related process telemetry | Identify suspicious file deletion activity |
| 18 | T1070.003 | Indicator Removal: Clear Command History | PowerShell logging; process telemetry; relevant file activity | Identify suspicious command history removal |
| 19 | T1112 | Modify Registry | Sysmon Event IDs 12, 13 and 14 | Identify potentially suspicious registry modifications |

## 7. Command and Control Technique

Command and Control techniques describe communication between an adversary-controlled system and compromised environments.

| No. | Technique ID | Technique Name | Relevant Telemetry | Detection Objective |
|---|---|---|---|---|
| 15 | T1105 | Ingress Tool Transfer | Sysmon Event IDs 1, 3 and 11 where applicable | Identify suspicious tool or file transfer activity |

## 8. Collection Techniques

Collection techniques describe activities used to gather information from a target environment.

| No. | Technique ID | Technique Name | Relevant Telemetry | Detection Objective |
|---|---|---|---|---|
| 21 | T1113 | Screen Capture | Process creation and application-specific telemetry | Identify suspicious screen capture activity |
| 22 | T1115 | Clipboard Data | Process telemetry and application-specific monitoring | Identify potentially suspicious clipboard collection |
| 23 | T1560.001 | Archive Collected Data: Archive via Utility | Sysmon Event IDs 1 and 11 | Identify unusual archive creation and utility execution |

## 9. Exfiltration Technique

Exfiltration techniques describe adversary activities involving the transfer of collected information outside the target environment.

| No. | Technique ID | Technique Name | Relevant Telemetry | Detection Objective |
|---|---|---|---|---|
| 24 | T1041 | Exfiltration Over C2 Channel | Sysmon Event ID 3; network and process telemetry | Identify suspicious outbound communication patterns |

## 10. Impact Techniques

Impact techniques describe activities that affect the availability or integrity of systems and data.

| No. | Technique ID | Technique Name | Relevant Telemetry | Detection Objective |
|---|---|---|---|---|
| 25 | T1486 | Data Encrypted for Impact | Sysmon Event IDs 1, 11 and file activity telemetry | Identify suspicious mass file modification or encryption-like behavior |
| 30 | T1529 | System Shutdown/Reboot | Sysmon Event ID 1; Windows System event logs | Identify unexpected shutdown or reboot activity |

## 11. Technique-to-Telemetry Relationship

The following diagram illustrates how ATT&CK techniques relate to endpoint telemetry and SIEM detection.

```mermaid
flowchart TD
    A["MITRE ATT&CK Techniques"]
    B["Windows Endpoint Activity"]
    C["Sysmon Telemetry"]
    D["Additional Windows Logs"]
    E["Splunk SIEM"]
    F["SPL Detection Searches"]
    G["SOC Investigation"]
    H["Technique Mapping and Reporting"]

    A --> B
    B --> C
    B --> D
    C --> E
    D --> E
    E --> F
    F --> G
    G --> H

    style A fill:#e8eaf6,stroke:#3949ab,color:#123
    style E fill:#dceeff,stroke:#2878b5,color:#123
    style G fill:#e1f5e8,stroke:#28834a,color:#123
```

## 12. Important Telemetry Considerations

Not all MITRE ATT&CK techniques produce the same types of endpoint events.

Some activities may be visible through process creation events, while others require additional Windows logging, application-specific telemetry, or network monitoring.

Examples:

- Process discovery may be visible through Sysmon Event ID 1.
- Registry modifications may be visible through Sysmon Event ID 13.
- Network connections may be visible through Sysmon Event ID 3 when network monitoring is configured.
- PowerShell activity may require additional PowerShell logging for detailed script content.
- Screen capture and clipboard collection may require application-specific monitoring beyond standard Sysmon process events.
- Shutdown and reboot investigation may require Windows System event logs.

A Sysmon event identifier alone does not prove that a particular ATT&CK technique occurred.

## 13. Mapping Limitations

This mapping represents potential telemetry and detection opportunities, not guaranteed detection coverage.

Detection capability depends on:

1. Available event sources.
2. Sysmon configuration.
3. Windows audit settings.
4. Splunk event ingestion and field extraction.
5. Detection query quality.
6. Contextual investigation.
7. Supporting evidence.

Technique coverage should be evaluated individually rather than assuming that one query detects an entire tactic.

## 14. Conclusion

The technique mapping provides a structured relationship between selected MITRE ATT&CK behaviors, endpoint telemetry, and SIEM detection objectives.

It serves as the reference document for organizing technique-specific simulation descriptions, Splunk detection queries, and SOC investigation reports throughout this repository.

---

**Document:** MITRE ATT&CK Technique Mapping  
**Framework:** MITRE ATT&CK Enterprise  
**Selected Techniques:** 30  
**Primary Detection Platform:** Splunk Enterprise
