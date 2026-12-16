# T1486 — Data Encrypted for Impact

## 1. Technique Overview

| Attribute | Details |
|---|---|
| Technique ID | T1486 |
| Technique Name | Data Encrypted for Impact |
| MITRE Tactic | Impact |
| Platform | Windows |
| Monitoring Focus | Suspicious file modification and potential ransomware behavior |
| SIEM | Splunk |
| Endpoint Telemetry | Sysmon, Windows Event Logs, and EDR |

**MITRE ATT&CK Reference:**  
https://attack.mitre.org/techniques/T1486/

### Description

T1486 describes adversary activity involving encryption of data to disrupt access to files and systems.

This behavior is commonly associated with ransomware incidents. It can affect individual endpoints, shared resources, and organizational operations.

From a SOC analyst's perspective, the objective is to identify unusual file modification patterns, investigate associated processes, and correlate endpoint telemetry to assess potential ransomware activity.

**Safety and scope:** This documentation focuses on defensive detection and investigation. It does not include ransomware code, destructive encryption scripts, or instructions for damaging files.

## 2. Detection Objectives

The primary objectives are:

- Identify unusual file modification patterns.
- Investigate processes associated with suspicious file activity.
- Detect unexpected changes across multiple directories.
- Review unusual file creation and deletion activity.
- Identify suspicious executable behavior.
- Correlate endpoint events with EDR telemetry.
- Support early ransomware investigation and response.

## 3. Relevant Telemetry

| Event Source | Event ID | Monitoring Purpose |
|---|---:|---|
| Sysmon | 1 | Process creation |
| Sysmon | 11 | File creation |
| Sysmon | 23 | File deletion, if configured |
| Sysmon | 26 | File deletion detected, if configured |
| EDR | Provider-specific | Ransomware and suspicious file behavior |
| File Integrity Monitoring | Provider-specific | File modification and integrity changes |

### Important telemetry limitations

- Sysmon Event ID 11 records file creation, not encryption.
- Sysmon Event ID 23 and 26 can provide file deletion visibility when configured.
- Sysmon does not independently provide comprehensive file modification or encryption detection.
- File Integrity Monitoring and EDR can provide additional behavioral visibility.
- Process creation events alone do not prove ransomware activity.

## 4. Detection Architecture

```mermaid id="v6k2mx"
flowchart TD
    A["Windows Endpoint"] --> B["Process Execution"]
    A --> C["File Activity"]
    B --> D["Sysmon Event ID 1"]
    C --> E["Sysmon File Events"]
    C --> F["EDR / File Integrity Monitoring"]
    D --> G["Splunk Universal Forwarder"]
    E --> G
    F --> H["Security Telemetry Integration"]
    G --> I["Splunk SIEM"]
    H --> I
    I --> J["Suspicious File Activity Detection"]
    J --> K["SOC Analyst Investigation"]
    K --> L["Evidence Correlation"]
    L --> M["Incident Assessment"]
```

## 5. Splunk Detection Queries

The following searches are defensive templates. Adapt the index, sourcetype, and field names to the actual Splunk environment.

### 5.1 Review Process Creation

```spl id="r7n4cv"
index=* source="*Sysmon*"
(EventCode=1 OR EventID=1)
| table _time Computer User Image
    ParentImage CommandLine ProcessId
| sort - _time
```

**Purpose:** Identify processes that may require investigation when correlated with suspicious file activity.

### 5.2 Review File Creation Events

```spl id="p5w8kd"
index=* source="*Sysmon*"
(EventCode=11 OR EventID=11)
| table _time Computer User Image
    TargetFilename ProcessId
| sort - _time
```

**Purpose:** Review file creation patterns and associated processes.

### 5.3 Review File Deletion Events

```spl id="m3q9xb"
index=* source="*Sysmon*"
(EventCode=23 OR EventID=23 OR EventCode=26 OR EventID=26)
| table _time Computer User Image
    TargetFilename ProcessId
| sort - _time
```

**Purpose:** Investigate unusual file deletion activity.

This search requires the relevant Sysmon events to be enabled and forwarded.

### 5.4 Identify Processes Associated with Many File Events

```spl id="c8z2nf"
index=* source="*Sysmon*"
(EventCode=11 OR EventID=11)
| stats count AS file_creation_events
    dc(TargetFilename) AS unique_files
    values(TargetFilename) AS example_files
    by Computer Image ProcessId
| where file_creation_events > 50
| sort - file_creation_events
```

**Purpose:** Identify processes associated with a high volume of file creation events.

The threshold is illustrative. Tune it using normal endpoint activity and available telemetry.

### 5.5 Review Suspicious File Activity Timeline

```spl id="t4h7jw"
index=* source="*Sysmon*"
(EventCode=1 OR EventID=1 OR EventCode=11 OR EventID=11)
| eval event_type=case(
    EventCode=1 OR EventID=1, "Process Creation",
    EventCode=11 OR EventID=11, "File Creation",
    true(), "Other"
)
| table _time Computer event_type User
    Image ParentImage CommandLine
    ProcessId TargetFilename
| sort Computer _time
```

**Purpose:** Review process execution and file creation activity in chronological order.

**Detection caveat:** These searches identify investigation leads. A reliable ransomware detection strategy should also incorporate file modification behavior, EDR alerts, file integrity information, and endpoint context.

## 6. SOC Investigation Workflow

### Step 1 — Identify Suspicious Activity

Review endpoint alerts and unusual file activity patterns.

### Step 2 — Identify the Affected Endpoint

Record hostname, logged-in user, event timestamps, and affected directories.

### Step 3 — Investigate Associated Processes

Review executable names, parent processes, command lines, and process identifiers.

### Step 4 — Examine File Activity

Review file creation, modification, and deletion information available from endpoint security tools.

### Step 5 — Correlate Security Telemetry

Compare Sysmon events with EDR, file integrity monitoring, and Windows security logs.

### Step 6 — Assess Potential Impact

Determine whether the activity is legitimate, suspicious, or inconclusive.

### Step 7 — Escalate When Necessary

Follow organizational incident response procedures. Where ransomware is suspected, coordinate containment with authorized security personnel.

### Step 8 — Document Findings

Record the timeline, affected assets, supporting evidence, assessment, and recommended actions.

## 7. Investigation Flowchart

```mermaid id="b9x5qp"
flowchart TD
    A["Start: Suspicious File Activity"] --> B["Identify Affected Endpoint"]
    B --> C["Review File Activity"]
    C --> D["Identify Associated Process"]
    D --> E["Correlate Sysmon and EDR Events"]
    E --> F{"Evidence of Ransomware Behavior?"}
    F -->|Yes| G["Escalate for Incident Response"]
    F -->|No| H["Review Legitimate Activity"]
    F -->|Inconclusive| I["Collect Additional Telemetry"]
    I --> E
    G --> J["Document Evidence and Timeline"]
    H --> K["Document Investigation"]
    J --> L["Complete Assessment"]
    K --> L
```

## 8. Potential False Positives

Legitimate applications can generate large numbers of file operations.

Examples include:

- Backup software.
- File synchronization applications.
- Antivirus scanning.
- Software installation and updates.
- Database maintenance.
- File conversion applications.
- Authorized bulk file processing.
- Enterprise document management systems.

Analysts should evaluate process reputation, user context, file paths, activity patterns, and change-management records before assigning a malicious classification.

## 9. Defensive Recommendations

- Deploy endpoint detection and response solutions.
- Maintain file integrity monitoring where appropriate.
- Configure reliable Sysmon and Windows event collection.
- Maintain offline or immutable backups.
- Regularly test backup restoration.
- Apply least-privilege access controls.
- Restrict unnecessary access to shared folders.
- Monitor unusual file modification patterns.
- Maintain an established ransomware incident response procedure.

## 10. Screenshot Documentation

The following prompts create illustrative mockups only. Do not present generated visuals as real Splunk output or validated lab evidence.

### Screenshot 1 — Sysmon Process Monitoring

**Prompt:**

Create a professional Splunk-style SOC dashboard displaying conceptual Sysmon Event ID 1 process creation records. Include timestamp, computer, user, image, parent image, command line, and process ID. Add the label "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 2 — File Activity Investigation

**Prompt:**

Create a realistic cybersecurity SOC dashboard displaying conceptual endpoint file creation and deletion telemetry. Include timestamp, hostname, process image, file path, and event classification. Clearly distinguish file activity from confirmed encryption. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 3 — Potential Ransomware Indicators

**Prompt:**

Create a professional ransomware investigation dashboard showing conceptual unusual file activity indicators, process context, affected endpoint, and a chronological event timeline. Do not display fabricated real incident findings. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 4 — SOC Investigation Workflow

**Prompt:**

Create a professional Blue Team SOC flowchart showing suspicious file activity identification, process investigation, endpoint telemetry correlation, analyst assessment, incident escalation, and documentation. Add "Illustrative Mockup — Not Actual Lab Evidence".

## 11. Validation Status

| Activity | Status |
|---|---|
| MITRE ATT&CK mapping | Documented |
| Detection objectives | Documented |
| Sysmon telemetry mapping | Documented |
| Splunk SPL templates | Provided |
| Investigation workflow | Documented |
| Actual ransomware simulation | Not performed |
| Actual detection validation | Not performed |
| Real endpoint screenshots | Not available |

No ransomware execution, file encryption, or successful detection is claimed.

## 12. Conclusion

T1486 — Data Encrypted for Impact highlights the importance of identifying suspicious file activity and investigating potential ransomware behavior.

By correlating process execution, endpoint file telemetry, EDR information, and Splunk searches, SOC analysts can investigate suspicious activity and support timely incident response.

This documentation provides a defensive monitoring and investigation framework for T1486 within the MITRE ATT&CK Simulation & Detection Lab.
