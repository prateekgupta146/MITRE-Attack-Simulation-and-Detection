# T1070.004 — Indicator Removal: File Deletion

## 1. Technique Overview

| Attribute | Details |
|---|---|
| Technique ID | T1070.004 |
| Technique Name | Indicator Removal: File Deletion |
| Tactic | Defense Evasion |
| Platform | Windows |
| Primary Monitoring Tools | Sysmon, Windows Event Logs, Splunk |
| Detection Focus | Suspicious file deletion and potential removal of forensic evidence |

### Description

File deletion is a normal operating-system and application activity. However, adversaries may also delete files to remove artifacts, interfere with investigations, or reduce the availability of evidence.

From a SOC analyst's perspective, the objective is to identify unusual deletion activity and determine whether it is associated with suspicious processes or other security events.

Analysts should investigate:

- Which file was deleted.
- When the deletion occurred.
- Which process was responsible, if recorded.
- Which user account was involved.
- Whether the file was located in a sensitive directory.
- Whether other suspicious events occurred around the same time.

**Important:** A file deletion event alone does not prove malicious intent.

---

## 2. MITRE ATT&CK Mapping

| Attribute | Value |
|---|---|
| ATT&CK Technique | T1070.004 |
| Technique Name | Indicator Removal: File Deletion |
| Tactic | Defense Evasion |
| Platform | Windows |
| Detection Objective | Identify suspicious file deletion activity and investigate its context |

Reference: https://attack.mitre.org/techniques/T1070/004/

---

## 3. Detection Objectives

The primary objectives are:

1. Monitor file deletion activity on Windows endpoints.
2. Identify deleted file paths and available process information.
3. Review deletion activity involving sensitive directories.
4. Correlate deletion events with process creation events.
5. Identify unusual deletion patterns.
6. Preserve relevant logs and forensic evidence.
7. Document findings and recommend appropriate response actions.

---

## 4. Monitoring Architecture

```mermaid id="8abqv2"
flowchart TD
    A["Windows Endpoint"] --> B["File Deletion Activity"]

    B --> C["Sysmon Event ID 23"]
    B --> D["Sysmon Event ID 26"]

    C --> E["Splunk Universal Forwarder"]
    D --> E

    E --> F["Splunk SIEM"]

    F --> G["File Deletion Detection Query"]
    G --> H["Candidate Events"]

    H --> I["SOC Analyst Investigation"]

    I --> J["Process and User Correlation"]
    J --> K["Evidence Preservation"]
    K --> L["Incident Documentation"]
```

**Note:** Event IDs 23 and 26 provide file deletion visibility when the relevant Sysmon functionality and configuration are enabled.

---

## 5. Relevant Telemetry

| Data Source | Event ID / Information | Monitoring Purpose |
|---|---|---|
| Sysmon | Event ID 23 | File deletion with archival capability, when configured |
| Sysmon | Event ID 26 | File deletion detected, when configured |
| Sysmon | Event ID 1 | Process creation and command-line context |
| Sysmon | Event ID 11 | File creation activity |
| Windows Security Logs | File-system auditing events | Additional file access and deletion context, when configured |

### Important Event Distinctions

- Sysmon Event ID 11 records file creation. It is not a file deletion event.
- Sysmon Event ID 23 records file deletion and can support archival of deleted files.
- Sysmon Event ID 26 records file deletion detected without the same archival behavior.
- Sysmon Event IDs 23 and 26 are not automatically available in every configuration.
- Windows Security Event ID 4663 can provide file access information when the appropriate audit policy and object auditing are configured. Its interpretation depends on the recorded access rights.

### Important Fields

| Field | Purpose |
|---|---|
| UtcTime | Event timestamp |
| Computer | Endpoint generating the event |
| User | Associated user account |
| Image | Process image |
| ProcessGuid | Process correlation identifier |
| ProcessId | Process identifier |
| TargetFilename | File path involved in deletion |

Field names may differ after Splunk ingestion and normalization.

---

## 6. Illustrative Windows Monitoring

The following PowerShell example is read-only. It lists recent files in a selected directory and displays their metadata.

```powershell
Get-ChildItem -Path "$env:TEMP" -File -ErrorAction SilentlyContinue |
Sort-Object LastWriteTime -Descending |
Select-Object -First 20 Name, FullName, Length, LastWriteTime
```

### Purpose

This example demonstrates how an analyst can inspect file locations and timestamps during an investigation.

It does not delete files or simulate the ATT&CK technique.

---

## 7. Splunk Detection Queries

The following SPL examples are illustrative templates.

Assumptions:

- Sysmon events are stored in `index=windows`.
- `EventCode` represents the Sysmon Event ID.
- The displayed field names are available through event parsing.
- Event IDs 23 and 26 are being collected.

### Query 1: Identify File Deletion Events

```spl
index=windows (EventCode=23 OR EventCode=26)
| table _time host User Image TargetFilename ProcessGuid ProcessId EventCode
| sort - _time
```

**Objective:** Identify file deletion events and review associated process information.

### Query 2: Identify Deletions in Selected Sensitive Locations

```spl
index=windows (EventCode=23 OR EventCode=26)
| where like(TargetFilename, "%\\Windows\\System32\\%")
    OR like(TargetFilename, "%\\ProgramData\\%")
    OR like(TargetFilename, "%\\Users\\%")
| table _time host User Image TargetFilename EventCode
| sort - _time
```

**Objective:** Surface deletion events involving selected directories for additional review.

**Limitation:** These directories also contain files that are legitimately created, updated, and deleted.

### Query 3: Identify Processes Associated with File Deletion

```spl
index=windows (EventCode=23 OR EventCode=26)
| stats count
    values(TargetFilename) as DeletedFiles
    values(User) as Users
    values(EventCode) as DeletionEventTypes
    by host Image ProcessGuid
| sort - count
```

**Objective:** Summarize file deletion activity by host, process image, and process GUID.

### Query 4: Review Process Creation Around Deletion Activity

```spl
index=windows EventCode=1
| search Image="*\\powershell.exe"
    OR Image="*\\cmd.exe"
    OR Image="*\\explorer.exe"
| table _time host User ParentImage Image CommandLine ProcessGuid ProcessId
| sort - _time
```

**Objective:** Review process activity that may provide context for file deletion investigations.

**Limitation:** This query does not directly correlate deletion events. Use timestamps, ProcessGuid, ProcessId, and other available identifiers to perform the correlation.

### Query 5: Summarize File Deletion by Endpoint

```spl
index=windows (EventCode=23 OR EventCode=26)
| stats count as DeletionEvents
    dc(TargetFilename) as UniqueFilePaths
    values(Image) as AssociatedProcesses
    by host
| sort - DeletionEvents
```

**Objective:** Identify endpoints with notable file deletion activity.

**Detection caveat:** A high deletion count is not automatically malicious. Application activity and endpoint usage patterns must be considered.

---

## 8. SOC Analyst Investigation Procedure

### Step 1 — Identify the Deletion Event

Review the Sysmon Event ID 23 or 26 record.

Record:

- Timestamp.
- Hostname.
- User account.
- Deleted file path.
- Process image.
- Process identifier.
- Event ID.

### Step 2 — Examine the Deleted File

Determine:

- Whether the file belonged to an application or operating-system component.
- Whether the location is sensitive.
- Whether the file was associated with a security tool.
- Whether the deletion was expected.

### Step 3 — Investigate the Responsible Process

Review the associated process information.

Consider:

- Executable location.
- Process signature, where available.
- Parent process.
- Command-line arguments.
- Related process creation events.

### Step 4 — Correlate Other Events

Review nearby events for:

- Unusual PowerShell activity.
- Command-shell execution.
- Unexpected registry changes.
- Additional file deletions.
- Suspicious network activity.

### Step 5 — Preserve Evidence

Preserve the original event records and relevant forensic information before remediation.

### Step 6 — Document the Finding

Record the investigation outcome, supporting evidence, confidence, and recommended response.

### Investigation Flowchart

```mermaid
flowchart TD
    A["File Deletion Event"] --> B["Review Sysmon Event 23 or 26"]
    B --> C["Identify File Path"]
    C --> D["Identify User and Process"]

    D --> E["Review Parent Process and Command Line"]
    E --> F["Correlate Related Events"]

    F --> G{"Suspicious Context?"}

    G -->|No| H["Document Expected Activity"]
    G -->|Yes| I["Preserve Evidence"]

    I --> J["Assess Potential Impact"]
    J --> K["Escalate According to SOC Procedure"]

    H --> L["Complete Investigation Record"]
    K --> L
```

---

## 9. False Positive Considerations

File deletion is common in Windows environments.

Potential benign explanations include:

| Activity | Possible Benign Explanation |
|---|---|
| Temporary file deletion | Application cleanup |
| Browser cache deletion | Normal browser maintenance |
| Software file removal | Application update or uninstall |
| Log rotation | Routine system maintenance |
| User document deletion | Authorized user activity |
| Security software cleanup | Legitimate threat remediation |

Analysts should assess the file path, process, user, timing, and surrounding activity before escalating an alert.

---

## 10. Recommended Detection Improvements

- Enable suitable Sysmon file deletion monitoring.
- Configure Event ID 23 or 26 according to monitoring requirements.
- Monitor selected sensitive directories.
- Collect process creation telemetry.
- Correlate ProcessGuid values where available.
- Establish normal file deletion baselines.
- Preserve relevant logs and timestamps.
- Tune detection logic to reduce false positives.
- Document event collection gaps and investigation limitations.

---

## 11. Screenshots and Visual Documentation

The following prompts create educational mockups only. Do not present these visuals as genuine results from a running lab.

### Screenshot 1 — Sysmon File Deletion Event

**Prompt:**

Create a professional cybersecurity SOC dashboard illustration showing a fictional Sysmon Event ID 23 file deletion record. Include timestamp, hostname, user, process image, ProcessGuid, and TargetFilename. Use fictional sample values. Add a prominent watermark: "ILLUSTRATIVE MOCKUP — NOT REAL LAB EVIDENCE". Dark blue enterprise security interface.

### Screenshot 2 — Splunk File Deletion Investigation

**Prompt:**

Create an illustrative Splunk-style SIEM search screen showing a query for Sysmon Event IDs 23 and 26. Display fictional file deletion records with timestamps, hostnames, usernames, process images, and file paths. Include a small event summary panel. Clearly label the image: "ILLUSTRATIVE MOCKUP — NOT REAL LAB EVIDENCE".

### Screenshot 3 — File Deletion Investigation Timeline

**Prompt:**

Create a professional SOC investigation timeline illustrating fictional Windows process creation and file deletion events. Show a process event followed by a file deletion event, with timestamps and analyst correlation notes. Use fictional data only and include the label: "ILLUSTRATIVE MOCKUP — NOT REAL LAB EVIDENCE".

---

## 12. Validation Status

| Component | Documentation | Actual Validation |
|---|---|---|
| Sysmon Event ID 23 | Documented | Not validated |
| Sysmon Event ID 26 | Documented | Not validated |
| File path monitoring | Documented | Not validated |
| Process correlation | Documented | Not validated |
| Splunk SPL queries | Provided | Not validated |
| SOC investigation workflow | Documented | Not validated |

No file deletion simulation, live event collection, or detection validation is claimed.

---

## 13. Key Learning Outcomes

This technique demonstrates knowledge of:

- MITRE ATT&CK T1070.004.
- Windows file-system monitoring.
- Sysmon file deletion telemetry.
- Process and user investigation.
- Splunk SPL-based threat hunting.
- Event correlation.
- Evidence preservation.
- SOC incident documentation.
- False-positive identification.

---

## 14. Conclusion

File deletion is a normal Windows operation, but unusual deletion activity can also be relevant to Defense Evasion investigations.

By monitoring Sysmon Event IDs 23 and 26, correlating process information, and reviewing surrounding endpoint telemetry in Splunk, SOC analysts can investigate potentially suspicious file deletion behavior.

The focus of this technique is not simply identifying deleted files, but understanding the context, preserving evidence, and documenting findings through a structured SOC investigation process.
