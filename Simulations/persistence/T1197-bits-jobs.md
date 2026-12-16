# T1197 — BITS Jobs

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1197 |
| Technique | BITS Jobs |
| Tactic | Persistence |
| Platform | Windows |
| Primary Component | Background Intelligent Transfer Service |
| Primary Telemetry | BITS Client Operational Logs |
| Additional Telemetry | Sysmon Process Creation |
| SIEM Platform | Splunk Enterprise |
| Detection Language | SPL |

**MITRE ATT&CK Reference:** https://attack.mitre.org/techniques/T1197/

## 2. Description

Background Intelligent Transfer Service (BITS) is a Windows service designed to transfer files asynchronously in the background.

BITS is commonly used by Windows components and legitimate applications for downloading and uploading files while managing network availability and transfer conditions.

Adversaries may abuse BITS jobs to transfer files or support persistence by configuring jobs that execute notification commands when transfer events occur.

From a SOC analyst perspective, monitoring BITS activity can help identify unexpected background transfers, suspicious job configurations, and unusual command execution associated with BITS.

This use case documents how BITS-related activity can be investigated using Windows telemetry and Splunk SIEM.

## 3. Detection Objectives

The main objectives are:

1. Identify BITS job creation and modification activity.
2. Review job owners and associated users.
3. Investigate unusual transfer destinations.
4. Identify unexpected executable or notification-command references.
5. Monitor BITS-related process execution.
6. Correlate BITS activity with network and file telemetry.
7. Determine whether the activity is authorized.
8. Map suspicious behavior to MITRE ATT&CK T1197.

## 4. BITS Persistence Concept

BITS jobs can operate in the background and may continue across interruptions.

An adversary may abuse BITS functionality to establish a mechanism for background file transfers or command execution associated with job notifications.

The conceptual detection workflow is:

```mermaid
flowchart TD
    A["Windows Endpoint"] --> B["BITS Job Activity"]
    B --> C["Job Creation or Modification"]
    C --> D["BITS Transfer / Notification Context"]
    D --> E["Windows BITS Operational Logs"]
    E --> F["Splunk Universal Forwarder"]
    F --> G["Splunk Enterprise"]
    G --> H["SPL Detection Searches"]
    H --> I["SOC Analyst Investigation"]
    I --> J["MITRE ATT&CK T1197"]
```

This diagram illustrates the intended monitoring architecture. It is not evidence of an actual BITS job being created or executed.

## 5. Windows Telemetry Sources

### 5.1 BITS Client Operational Log

BITS provides an operational event channel:

`Microsoft-Windows-Bits-Client/Operational`

This log can provide information about BITS-related activity, depending on Windows version, logging configuration, and event availability.

Potentially useful information includes:

- BITS job activity.
- Job identifiers.
- Transfer status.
- Job owner information, where available.
- Transfer-related details.
- Notification-related information, where recorded.

Analysts should inspect the actual event message and XML rather than assume every field is available in every event.

### 5.2 Sysmon Event ID 1 — Process Creation

Sysmon Event ID 1 records process creation.

It can help identify process activity associated with BITS-related operations.

Useful fields include:

| Field | Investigation Purpose |
|---|---|
| Image | Executable path |
| CommandLine | Command-line arguments |
| User | Executing account |
| ParentImage | Parent executable |
| ProcessId | Process identifier |
| ParentProcessId | Parent process identifier |
| UtcTime | Event timestamp |

### 5.3 Sysmon Event ID 3 — Network Connection

Sysmon Event ID 3 can record network connections when enabled in the Sysmon configuration.

It may provide supporting context for investigating unexpected network activity associated with background transfers.

### 5.4 Sysmon Event ID 11 — File Creation

Sysmon Event ID 11 records file creation activity.

It may help identify files created during or following a transfer, depending on monitoring coverage.

**Important:** No single event source provides a complete view of BITS activity. Analysts should correlate BITS operational logs with process, network, and file telemetry.

## 6. Safe BITS Inspection Examples

The following commands are intended for read-only inspection of existing BITS jobs. They do not create, modify, or remove jobs.

### Example 1 — List BITS Jobs

```powershell
Get-BitsTransfer
```

**Purpose:** Displays BITS jobs accessible to the current user.

### Example 2 — List All Users' BITS Jobs

```powershell
Get-BitsTransfer -AllUsers
```

**Purpose:** Attempts to display BITS jobs belonging to all users.

Administrative privileges may be required.

### Example 3 — Review BITS Service Status

```powershell
Get-Service -Name BITS
```

**Purpose:** Displays the current status of the Background Intelligent Transfer Service.

### Example 4 — Review BITS Operational Log

```powershell
Get-WinEvent -LogName "Microsoft-Windows-Bits-Client/Operational" -MaxEvents 20
```

**Purpose:** Retrieves recent events from the BITS Client Operational log.

The command depends on the event channel being available and accessible.

### Example 5 — Review BITS Event Details

```powershell
Get-WinEvent -LogName "Microsoft-Windows-Bits-Client/Operational" -MaxEvents 10 |
    Select-Object TimeCreated, Id, ProviderName, Message
```

**Purpose:** Displays selected information from recent BITS events.

These are reference commands only. No actual BITS job inspection or event collection is claimed.

## 7. Splunk Detection Queries

The following searches are illustrative SPL templates.

**Assumptions:**

- The Splunk index is named `windows`.
- BITS Client Operational events are forwarded to Splunk.
- The sourcetype is represented by the example below.
- Actual event fields may differ depending on the Windows event collection configuration.

### 7.1 Review BITS Operational Events

```spl
index=windows
sourcetype="WinEventLog:Microsoft-Windows-Bits-Client/Operational"
| table _time host EventCode Message
| sort - _time
```

**Detection objective:** Review collected BITS operational activity.

### 7.2 Identify BITS-Related Event Messages

```spl
index=windows
sourcetype="WinEventLog:Microsoft-Windows-Bits-Client/Operational"
| search Message="*job*" OR Message="*transfer*"
| table _time host EventCode Message
| sort - _time
```

**Detection objective:** Surface event messages containing job- or transfer-related terms.

This is a broad event-review search, not a definitive malicious-activity detector.

### 7.3 Review BITS-Related Process Creation

```spl
index=windows EventCode=1
| search Image="*\\bitsadmin.exe"
    OR Image="*\\powershell.exe"
    OR Image="*\\pwsh.exe"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Detection objective:** Identify selected process activity that may be relevant to BITS investigation.

PowerShell and BITS administration tools have legitimate uses. A match requires contextual review.

### 7.4 Identify BITS Administration Utility Activity

```spl
index=windows EventCode=1
Image="*\\bitsadmin.exe"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Detection objective:** Review execution of the Windows BITS administration utility.

The presence of `bitsadmin.exe` alone does not establish malicious activity.

### 7.5 Review Network Connections for Additional Context

```spl
index=windows EventCode=3
| table _time host User Image DestinationIp DestinationPort Protocol
| sort - _time
```

**Detection objective:** Review collected Sysmon network connection events during a BITS investigation.

This query is a broad network-telemetry search. It does not independently attribute a connection to a specific BITS job.

### 7.6 Combined BITS Investigation View

```spl
index=windows
(
    sourcetype="WinEventLog:Microsoft-Windows-Bits-Client/Operational"
    OR (EventCode=1 Image="*\\bitsadmin.exe")
)
| eval telemetry_type=if(
    EventCode=1,
    "Process Creation",
    "BITS Operational Event"
)
| table _time host telemetry_type EventCode User Image CommandLine Message
| sort 0 _time
```

**Detection objective:** Provide a combined view of selected BITS operational events and BITS administration utility execution.

This is an investigation aid, not a guaranteed correlation between a BITS job and a process.

## 8. SOC Analyst Investigation Procedure

### Step 1 — Identify BITS Activity

Locate the BITS Client Operational events and record the endpoint and event timestamps.

### Step 2 — Review Job Information

Where available, inspect:

- Job identifier.
- Job owner.
- Job state.
- Transfer details.
- Associated notification information.

### Step 3 — Examine Transfer Context

Review the available source and destination information.

Determine whether the transfer is expected for the endpoint and associated application.

### Step 4 — Review Notification Information

If event or job details expose a notification command, examine the referenced executable or command.

Determine whether it is expected and authorized.

### Step 5 — Inspect Related Process Activity

Review Sysmon Event ID 1 for relevant process creation events.

Examine the executable, command line, user, and parent process.

### Step 6 — Correlate Network and File Events

Review available Sysmon Event IDs 3 and 11 for network connection and file creation context.

### Step 7 — Assess the Activity

Consider the endpoint role, user context, application ownership, transfer purpose, and supporting telemetry.

### Step 8 — Document Findings

Record the evidence, investigation timeline, assessment, and recommended response.

Map suspicious behavior to MITRE ATT&CK T1197.

## 9. SOC Investigation Workflow

```mermaid
flowchart TD
    A["BITS-Related Event"] --> B["Identify Host and User"]
    B --> C["Review BITS Job Details"]
    C --> D["Inspect Transfer Context"]
    D --> E["Review Notification Information"]
    E --> F["Examine Related Processes"]
    F --> G["Correlate Network and File Events"]
    G --> H{"Suspicious Context?"}
    H -->|Yes| I["Escalate Investigation"]
    H -->|No| J["Document Expected Activity"]
    H -->|Unclear| K["Collect Additional Evidence"]
    I --> L["Map to T1197"]
    K --> L
    J --> M["Close or Monitor"]
```

## 10. Potential False Positives

BITS is used by Windows and legitimate applications.

Potential false positives include:

- Windows Update activity.
- Microsoft application updates.
- Software deployment tools.
- Background synchronization.
- Enterprise endpoint management.
- Authorized file transfers.
- IT administration.
- Application maintenance operations.

Analysts should consider job ownership, transfer context, executable information, and approved software activity before classifying an event as suspicious.

## 11. Detection Limitations

- BITS event availability depends on logging and collection configuration.
- Not every job event contains all relevant job details.
- BITS operational logs alone may not establish malicious intent.
- Sysmon process creation does not necessarily reveal the complete BITS job configuration.
- Network connections may be difficult to attribute to a particular job.
- Legitimate applications frequently use BITS.
- Some relevant job metadata may require additional inspection.
- Event schemas and field extraction can differ between deployments.

## 12. Screenshot Documentation

Suggested directory:

`screenshots/persistence/`

### Screenshot 1 — BITS Operational Monitoring

**Illustrative visual prompt:**

> Create a professional Splunk-style SOC dashboard titled "BITS Operational Monitoring — MITRE ATT&CK T1197". Show an illustrative search for the Windows Microsoft-Windows-Bits-Client/Operational event channel. Include columns for timestamp, hostname, event code, and event message. Use fictional placeholder event information only. Clearly display "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Use a modern dark navy and blue cybersecurity dashboard design.

### Screenshot 2 — BITS Investigation Architecture

**Illustrative visual prompt:**

> Create a professional cybersecurity architecture infographic explaining Windows Background Intelligent Transfer Service monitoring. Show a Windows 11 endpoint, BITS job activity, BITS Client Operational logging, Sysmon process and network telemetry, Splunk Universal Forwarder, Splunk Enterprise, and SOC analyst investigation. Include MITRE ATT&CK T1197. Clearly label the image "ILLUSTRATIVE ARCHITECTURE — NOT DEPLOYMENT EVIDENCE".

### Screenshot 3 — BITS Job Investigation Workflow

**Illustrative visual prompt:**

> Create a professional SOC investigation flowchart for MITRE ATT&CK T1197 — BITS Jobs. Include event identification, job-owner review, transfer-context analysis, notification-command inspection, process investigation, network and file correlation, suspicious-context assessment, and incident documentation. Use a dark navy and blue cybersecurity portfolio theme. Clearly label the image "ILLUSTRATIVE WORKFLOW — NOT ACTUAL TEST RESULTS".

**Evidence note:** These prompts are for illustrative visuals only. Do not represent generated visuals as genuine Windows event logs, Splunk screenshots, or proof of a completed simulation.

## 13. Validation Status

| Validation Item | Status |
|---|---|
| MITRE ATT&CK mapping | Documented |
| BITS architecture | Documented |
| Safe inspection commands | Provided |
| Windows telemetry references | Documented |
| SPL detection templates | Provided |
| SOC investigation workflow | Documented |
| Actual BITS simulation | Not performed |
| Detection effectiveness testing | Not validated |
| Genuine screenshots | Not available |

## 14. Expected SOC Analyst Skills

This use case demonstrates knowledge of:

- Windows Background Intelligent Transfer Service.
- BITS job monitoring.
- Windows Operational event logs.
- Sysmon process creation analysis.
- Network connection investigation.
- File activity correlation.
- Splunk SIEM searches.
- SPL detection engineering.
- Persistence investigation.
- False-positive assessment.
- MITRE ATT&CK mapping.
- SOC investigation documentation.

## 15. Conclusion

BITS monitoring is an important part of investigating suspicious Windows background transfer and persistence activity.

By reviewing BITS operational events, job information, notification context, process creation, and related network telemetry, SOC analysts can investigate potentially unauthorized BITS usage.

This use case documents the detection approach for **MITRE ATT&CK T1197 — BITS Jobs**.
