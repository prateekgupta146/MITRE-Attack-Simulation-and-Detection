# Project Overview

## MITRE ATT&CK Simulation & Detection Lab:
 1. The MITRE ATT&CK Simulation & Detection Lab is a cybersecurity learning and documentation project designed around the principles of Security Operations Center (SOC) monitoring, threat detection, and investigation.
 2. The project focuses on understanding how adversary techniques can be represented through endpoint telemetry and how suspicious activities can be identified using Security Information and Event Management (SIEM) capabilities.
3. The project uses the MITRE ATT&CK framework to organize 30 selected adversary techniques across multiple tactical categories. It documents the intended simulation scenarios, relevant Windows telemetry, example Splunk Search Processing Language (SPL) detection queries, investigation approaches, and recommended security responses.

### Project Architecture
The documented architecture consists of:

- **Kali Linux:** Represents the security testing and simulation environment.
- **Windows 11:** Represents the monitored endpoint.
- **Sysmon:** Provides detailed endpoint activity telemetry.
- **Splunk Universal Forwarder:** Represents the endpoint log-forwarding component.
- **Splunk Enterprise:** Provides centralized log analysis, searching, and detection capabilities.
- **Atomic Red Team:** Provides a reference framework for mapping controlled test scenarios to MITRE ATT&CK techniques.
- **MITRE ATT&CK:** Provides the adversary behavior classification framework.

### Primary Focus Areas
1. Endpoint activity monitoring and log analysis.
2. Understanding adversary behavior through MITRE ATT&CK.
3. Identifying suspicious process and command execution.
4. Developing illustrative Splunk SPL detection queries.
5. Investigating potentially malicious endpoint activities.
6. Documenting detection logic and false-positive considerations.
7. Preparing structured SOC investigation reports.

### Project Scope
This project documents 30 selected MITRE ATT&CK techniques across eight tactical categories:
- Discovery
- Execution
- Persistence
- Defense Evasion
- Command and Control
- Collection
- Exfiltration
- Impact

The documentation is intended to demonstrate SOC detection-engineering concepts and analytical workflows. Sample logs and detection outputs are illustrative and are not represented as results from an executed lab.

### Expected Learning Outcomes:
- Understand endpoint telemetry and SIEM workflows.
- Interpret Windows and Sysmon event information.
- Understand MITRE ATT&CK technique mapping.
- Develop and interpret SPL detection logic.
- Recognize suspicious endpoint behavior.
- Document investigation findings and detection limitations.
- Apply structured Blue Team investigation practices.
