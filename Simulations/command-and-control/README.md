# Command and Control (C2) Detection

## 1. Overview

This section focuses on identifying suspicious command-and-control-related activity within a Windows endpoint environment.

Command and Control (C2) refers to techniques adversaries use to communicate with compromised systems. This project examines defensive monitoring opportunities around unexpected file transfers, suspicious network connections, and processes associated with downloaded files.

The objective is to help SOC analysts recognize potentially suspicious activity through endpoint telemetry and Splunk-based investigation.

## 2. MITRE ATT&CK Technique

| Technique ID | Technique Name | Tactic |
|---|---|---|
| T1105 | Ingress Tool Transfer | Command and Control |

**Technique reference:**  
https://attack.mitre.org/techniques/T1105/

## 3. Lab Environment

| Component | Purpose |
|---|---|
| Windows 11 | Endpoint monitoring |
| Sysmon | Endpoint event collection |
| Splunk | Log analysis and detection |
| Splunk Universal Forwarder | Log forwarding |
| Kali Linux | Controlled security-testing environment |
| MITRE ATT&CK | Technique classification |

No Ubuntu Server is required for this project.

## 4. Technique Description — T1105

### Ingress Tool Transfer

Ingress Tool Transfer describes adversary activity involving the transfer of tools or files into a compromised environment.

From a defensive perspective, SOC analysts should investigate:

- Unexpected files appearing on endpoints.
- Unusual processes associated with newly created files.
- Suspicious outbound or inbound network connections.
- PowerShell activity associated with file-handling operations.
- Unexpected downloads or changes to executable files.
- Unusual combinations of network and endpoint events.

**Important:** A network connection or file creation event alone does not prove that a malicious file transfer occurred. Analysts must correlate available telemetry and investigate the surrounding context.

## 5. Detection Objectives

The detection process focuses on:

1. Identifying unexpected network connections.
2. Monitoring newly created files.
3. Reviewing process execution around suspicious file creation.
4. Correlating process, network, and file-system telemetry.
5. Investigating suspicious activity using Splunk.
6. Documenting findings and recommending defensive actions.

## 6. Relevant Windows and Sysmon Telemetry

| Event Source | Event ID | Monitoring Purpose |
|---|---:|---|
| Sysmon | 1 | Process creation |
| Sysmon | 3 | Network connection, if enabled |
| Sysmon | 11 | File creation |
| PowerShell Operational | 4104 | Script block logging, if enabled |
| Windows Defender | Provider-specific events | Antivirus detections and related activity |

### Telemetry limitations

- Sysmon Event ID 3 records network connections; it does not independently prove that a file was transferred.
- Sysmon Event ID 11 records file creation; it does not identify the network source of the file.
- PowerShell Event ID 4104 depends on appropriate script block logging configuration.
- Windows Defender event availability and field names depend on the endpoint configuration.
- Correlation across multiple event sources improves investigation quality.

## 7. Splunk Detection Queries

The following SPL examples are defensive detection templates. Field names, indexes, and source paths must be adjusted to match the actual Splunk environment.

### 7.1 Monitor Network Connections

```spl
index=* source="*Sysmon*"
(EventCode=3 OR EventID=3)
| stats count
        values(DestinationIp) AS destination_ips
        values(DestinationPort) AS destination_ports
        values(Image) AS processes
        by Computer
| sort - count
```

**Purpose:** Summarizes recorded Sysmon network connections by endpoint.

### 7.2 Monitor Newly Created Files

```spl
index=* source="*Sysmon*"
(EventCode=11 OR EventID=11)
| table _time Computer User Image TargetFilename
| sort - _time
```

**Purpose:** Identifies file creation events for further investigation.

### 7.3 Review Process Creation Events

```spl
index=* source="*Sysmon*"
(EventCode=1 OR EventID=1)
| table _time Computer User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Provides process execution context that may help explain suspicious file activity.

### 7.4 Review PowerShell Script Block Activity

```spl
index=* source="*PowerShell*"
(EventCode=4104 OR EventID=4104)
| table _time Computer User EventCode Message
| sort - _time
```

**Purpose:** Reviews available PowerShell script block events. Script contents should be examined in context, not treated as malicious solely because PowerShell was used.

### 7.5 Investigate Potentially Related Activity

```spl
index=*
(
    (source="*Sysmon*" AND (EventCode=1 OR EventID=1))
    OR
    (source="*Sysmon*" AND (EventCode=3 OR EventID=3))
    OR
    (source="*Sysmon*" AND (EventCode=11 OR EventID=11))
)
| eval event_type=case(
    EventCode=1 OR EventID=1, "Process Creation",
    EventCode=3 OR EventID=3, "Network Connection",
    EventCode=11 OR EventID=11, "File Creation",
    true(), "Other"
)
| table _time Computer event_type User Image
        DestinationIp DestinationPort TargetFilename
| sort Computer _time
```

**Purpose:** Brings relevant process, network, and file creation events into one investigation view.

**Detection limitation:** This query displays related telemetry but does not automatically establish that the events belong to the same transfer. Analysts should correlate timestamps, process identifiers, endpoint details, and other available fields.

## 8. SOC Investigation Workflow

1. Identify an unusual network connection or unexpected file creation event.
2. Review the endpoint and timestamp associated with the event.
3. Examine the process responsible for the activity.
4. Review the parent process and available command-line information.
5. Correlate network, process, and file creation telemetry.
6. Check available antivirus detections and file reputation information through approved security tools.
7. Determine whether the activity is expected, suspicious, or inconclusive.
8. Document the investigation and recommend appropriate defensive action.

## 9. Investigation Flowchart

```mermaid
flowchart TD
    A["Start: Review Endpoint Telemetry"] --> B["Identify Unusual Network or File Event"]
    B --> C["Review Sysmon Event Data"]
    C --> D["Investigate Related Process Activity"]
    D --> E["Correlate Network and File Events"]
    E --> F["Review Available Security Intelligence"]
    F --> G{"Suspicious Activity?"}
    G -->|Yes| H["Escalate and Document Findings"]
    G -->|No| I["Record Benign or Expected Activity"]
    G -->|Inconclusive| J["Collect Additional Evidence"]
    J --> D
    H --> K["Recommend Defensive Actions"]
    I --> L["Close Investigation"]
    K --> L
```

## 10. Common False Positives

Legitimate activity may produce events that resemble suspicious file-transfer behavior.

Examples include:

- Windows updates.
- Software installation and updates.
- Browser downloads.
- Enterprise software deployment.
- Approved administrative scripts.
- Legitimate cloud synchronization.
- Internal application updates.

SOC analysts should consider application ownership, user context, destination reputation, file characteristics, and expected business activity.

## 11. Recommended Defensive Actions

- Monitor unexpected network connections.
- Maintain appropriate Sysmon configuration.
- Enable relevant PowerShell logging according to organizational policy.
- Review endpoint antivirus detections.
- Apply application control and least-privilege principles.
- Restrict unauthorized software downloads.
- Investigate suspicious files using approved security tools.
- Preserve relevant logs during incident investigations.

## 12. Screenshot Documentation

The following are proposed screenshot concepts for the GitHub documentation. Any generated visual must be labelled **Illustrative Mockup — Not Actual Lab Evidence**.

### Screenshot 1 — Sysmon Network Connection Monitoring

**Prompt:**  
Create a professional cybersecurity SOC dashboard mockup showing Windows Sysmon Event ID 3 network connection records. Include columns for timestamp, computer name, process image, destination IP, and destination port. Use a realistic SIEM-style interface with readable text. Add the label "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 2 — File Creation Monitoring

**Prompt:**  
Create a realistic Splunk-style event investigation interface displaying Sysmon Event ID 11 file creation records. Show timestamp, hostname, process image, user, and target filename fields. Use a professional dark SOC interface. Clearly label it "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 3 — Correlated Endpoint Investigation

**Prompt:**  
Create a professional SOC investigation dashboard illustrating a conceptual correlation of process creation, network connection, and file creation events. Display the three event categories in a timeline with clear labels. Do not imply that a real attack or transfer occurred. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 4 — Splunk Detection Query

**Prompt:**  
Create a realistic Splunk SPL editor mockup showing a defensive query that reviews Sysmon Event IDs 1, 3, and 11. Include a small results panel with clearly labelled illustrative sample rows. Do not represent the rows as real collected telemetry. Add "Illustrative Mockup — Not Actual Lab Evidence".

## 13. Validation Status

| Validation Item | Status |
|---|---|
| Technique documentation | Documented |
| Detection objectives | Documented |
| SPL detection templates | Provided |
| Investigation workflow | Documented |
| Actual endpoint telemetry validation | Not performed |
| Actual file-transfer detection validation | Not performed |
| Screenshots | Illustrative concepts only |

No successful attack simulation, file transfer, or detection result is claimed in this documentation.

## 14. Conclusion

T1105 — Ingress Tool Transfer highlights the importance of monitoring unexpected file activity and its associated endpoint and network context.

By combining Sysmon telemetry, Windows logging, and Splunk searches, SOC analysts can investigate potentially suspicious activity, identify relevant evidence, and support incident-response decisions.

This technique contributes to the project's broader objective of building a structured MITRE ATT&CK-based detection and investigation reference for Blue Team operations.
