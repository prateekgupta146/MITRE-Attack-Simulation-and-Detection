# Project Overview — MITRE ATT&CK Simulation & Detection Lab

## 1. Introduction

The MITRE ATT&CK Simulation & Detection Lab is a cybersecurity portfolio project focused on Security Operations Center (SOC) monitoring, endpoint threat detection, and security event investigation.

The project explores how selected adversary techniques can be represented through controlled simulation scenarios and how their associated activities can be identified using endpoint telemetry and SIEM-based detection logic.

The MITRE ATT&CK framework provides the foundation for organizing the selected techniques, while Splunk Enterprise serves as the centralized platform for security event searching and analysis.

Sysmon provides endpoint activity visibility, and Atomic Red Team supplies structured references for adversary technique simulations.

The project documents 30 selected MITRE ATT&CK techniques across eight tactical categories.

## 2. Problem Statement

Modern cybersecurity environments generate large volumes of endpoint and system events. Identifying potentially malicious activity among legitimate system operations is an important responsibility of Security Operations Center teams.

Without structured monitoring and detection methods, suspicious activities such as unusual process execution, unauthorized persistence mechanisms, unexpected registry modifications, and suspicious network behavior may be difficult to investigate.

This project addresses the need for a structured endpoint detection and investigation methodology by documenting:

- Selected adversary behaviors.
- Relevant endpoint telemetry.
- SIEM-based detection queries.
- Suspicious activity investigation procedures.
- MITRE ATT&CK technique mapping.
- Security findings and recommendations.

## 3. Project Aim

The primary aim is to demonstrate a structured SOC-oriented approach to understanding, detecting, and investigating selected adversary techniques using Windows endpoint telemetry and Splunk SIEM.

## 4. Project Objectives

The key objectives are:

1. Study 30 selected MITRE ATT&CK techniques.
2. Understand the behavior associated with each selected technique.
3. Identify relevant Windows endpoint activities and Sysmon telemetry.
4. Develop Splunk SPL detection queries for selected suspicious behaviors.
5. Explain how a SOC analyst can investigate relevant security events.
6. Map detection scenarios to the corresponding MITRE ATT&CK techniques.
7. Document detection logic, limitations, and defensive recommendations.

## 5. Project Scope

The project covers the following eight MITRE ATT&CK tactical categories:

| No. | ATT&CK Tactic | Number of Selected Techniques |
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

The scope focuses on Windows endpoint monitoring, Sysmon telemetry analysis, Splunk-based detection concepts, and SOC investigation documentation.

Credential Access and Lateral Movement are not included in the current selection of 30 techniques.

## 6. Tools and Technologies

| Technology | Role in Project |
|---|---|
| Windows 11 | Endpoint environment |
| Kali Linux | Supporting security testing environment |
| Splunk Enterprise | SIEM monitoring and event analysis |
| Sysmon | Windows endpoint telemetry |
| Splunk Universal Forwarder | Log forwarding |
| Atomic Red Team | ATT&CK-aligned simulation reference |
| MITRE ATT&CK | Adversary behavior classification |
| Splunk SPL | Detection query language |
| GitHub | Project documentation and portfolio repository |

## 7. Methodology

The project follows a structured methodology consisting of the following stages:

### Phase 1: Technique Research

Study each selected MITRE ATT&CK technique and identify its associated adversary behavior and tactical objective.

### Phase 2: Simulation Scenario Design

Define a controlled simulation scenario for each selected technique, using Atomic Red Team documentation as a reference where appropriate.

### Phase 3: Endpoint Telemetry Analysis

Identify relevant Windows and Sysmon event information associated with the expected behavior.

### Phase 4: SIEM Detection Development

Develop Splunk SPL searches to identify potentially suspicious activities using relevant event fields and conditions.

### Phase 5: Investigation and Analysis

Explain how a SOC analyst can examine event details, process relationships, user context, timestamps, and other relevant indicators.

### Phase 6: ATT&CK Mapping

Associate the documented behavior and detection approach with the corresponding MITRE ATT&CK technique.

### Phase 7: Reporting

Prepare technique-specific documentation, detection explanations, investigation observations, and security recommendations.

## 8. Expected Deliverables

The repository is organized to contain:

- Project overview and architecture documentation.
- Detection methodology and workflow diagrams.
- MITRE ATT&CK technique mapping.
- Thirty technique-specific simulation descriptions.
- Splunk SPL detection query documentation.
- SOC investigation procedures.
- Detection summary and recommendations.
- Supporting diagrams and illustrative evidence references.

## 9. Project Limitations

The project is limited to the selected 30 techniques and the Windows endpoint monitoring approach described in this repository.

Not every adversary technique produces a unique or directly observable Sysmon event. Detection opportunities depend on available telemetry, operating system configuration, and the quality of detection logic.

Some behaviors involving encryption, exfiltration, or destructive operations require safe, non-destructive representations rather than actual harmful activity.

Detection queries and example scenarios are documentation materials unless their execution and results have been independently validated.

## 10. Learning Outcomes

The project is intended to demonstrate understanding of:

- SOC monitoring fundamentals.
- Windows endpoint security telemetry.
- Sysmon event analysis.
- Splunk SIEM searching.
- SPL detection query development.
- MITRE ATT&CK framework application.
- Threat detection and investigation methodology.
- Security documentation and reporting.

## 11. Conclusion

The MITRE ATT&CK Simulation & Detection Lab provides a structured exploration of endpoint threat detection and SOC investigation concepts.

By organizing 30 selected adversary techniques into a consistent documentation and detection framework, the project demonstrates how endpoint telemetry, SIEM searches, and MITRE ATT&CK mapping can support security monitoring and investigation activities.

---

**Project Title:** MITRE ATT&CK Simulation & Detection Lab  
**Project Domain:** Cybersecurity / Security Operations Center  
**Primary Focus:** Endpoint Monitoring, Threat Detection, SIEM Analysis, and Incident Investigation  
**Selected ATT&CK Techniques:** 30
