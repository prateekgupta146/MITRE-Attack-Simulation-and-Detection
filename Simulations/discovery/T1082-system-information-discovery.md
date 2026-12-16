# T1082 — System Information Discovery

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1082 |
| Technique Name | System Information Discovery |
| Tactic | Discovery |
| Platform | Windows |
| Primary Telemetry | Sysmon Process Creation |
| SIEM | Splunk Enterprise |
| Reference | https://attack.mitre.org/techniques/T1082/ |

### Description

System Information Discovery involves collecting information about a computer's operating system, hardware, configuration, and environment.

An adversary may inspect system details to understand the capabilities and configuration of a compromised endpoint.

Information of interest can include:

- Operating system version.
- Computer name.
- System architecture.
- Installed hardware.
- Operating-system configuration.
- Available system resources.

For a SOC analyst, identifying unusual system-information enumeration can help establish whether an endpoint is undergoing reconnaissance.

---

## 2. Detection Objective

The objective is to identify processes commonly associated with Windows system-information discovery and investigate their execution context.

The detection approach focuses on:

1. Identifying system-information utilities.
2. Collecting process creation telemetry.
3. Reviewing command-line arguments.
4. Examining user and parent-process information.
5. Correlating related endpoint activity.
6. Mapping suspicious behavior to MITRE ATT&CK T1082.

---

## 3. Illustrative Windows Commands

The following are standard Windows commands that can display system information.

| Command | Purpose |
|---|---|
| `systeminfo` | Displays detailed operating-system and hardware information. |
| `hostname` | Displays the computer name. |
| `ver` | Displays the Windows version information. |
| `wmic os get Caption,Version,BuildNumber` | Queries selected operating-system properties on systems where WMIC is available. |
| `Get-ComputerInfo` | Retrieves Windows computer and operating-system information through PowerShell. |

These examples are included for detection documentation. They are not claims of executed simulations.

---

## 4. Telemetry Collection

### Sysmon Process Creation — Event ID 1

Sysmon Event ID 1 can record process execution and provide useful context for system-information discovery.

| Field | Description |
|---|---|
| Image | Executable path |
| CommandLine | Command and arguments |
| User | Executing account |
| ParentImage | Parent process |
| ProcessId | Process identifier |
| ParentProcessId | Parent process identifier |
| Computer | Reporting endpoint |
| UtcTime | Event timestamp |

### Additional telemetry

PowerShell Operational logging can provide additional visibility into PowerShell execution.

For example, PowerShell Script Block Logging may record script-block content under Event ID 4104 when appropriately configured.

**Important:** Sysmon Event ID 1 records process creation, not the complete information returned by the command. Some commands may use different execution methods or tools, so detection coverage depends on the available telemetry.

---

## 5. Splunk Detection Searches

### Query 1 — Detect System Information Utilities

```spl
index=windows EventCode=1
(
    Image="*\\systeminfo.exe"
    OR Image="*\\hostname.exe"
    OR Image="*\\wmic.exe"
)
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies process events involving selected system-information utilities.

### Query 2 — Identify PowerShell System Information Collection

```spl
index=windows EventCode=1
Image="*\\powershell.exe"
CommandLine="*Get-ComputerInfo*"
| table _time host User Image CommandLine ParentImage
| sort - _time
```

**Purpose:** Searches process creation telemetry for PowerShell commands containing `Get-ComputerInfo`.

Note that the command-line field must contain the relevant arguments for this search to match.

### Query 3 — Summarize System Information Discovery Candidates

```spl
index=windows EventCode=1
(
    Image="*\\systeminfo.exe"
    OR Image="*\\hostname.exe"
    OR Image="*\\wmic.exe"
    OR (Image="*\\powershell.exe" CommandLine="*Get-ComputerInfo*")
)
| stats count values(CommandLine) as commands values(ParentImage) as parent_processes by host User
| sort - count
```

**Purpose:** Groups matching events by host and user to help analysts identify repeated or unusual enumeration activity.

**Query assumptions:** The examples assume a Splunk index named `windows`, Sysmon Event ID 1 normalized as `EventCode=1`, and the listed field names. Actual field extraction and index configuration may differ.

These queries identify candidate behavior, not confirmed malicious activity.

---

## 6. SOC Analyst Investigation Procedure

When a system-information discovery event is identified:

1. Record the endpoint and event timestamp.
2. Identify the user executing the process.
3. Examine the executable path and command-line arguments.
4. Review the parent process and process relationship.
5. Determine whether the command was initiated by an authorized administrator or software.
6. Examine nearby process events for additional discovery activity.
7. Review available PowerShell and Windows logs.
8. Check whether other suspicious behavior occurred on the endpoint.
9. Document the findings and assign the relevant ATT&CK technique.

### Investigation workflow

```mermaid
flowchart TD
    A["T1082 Candidate Event"] --> B["Identify Executed Utility"]
    B --> C["Review Command Line"]
    C --> D["Identify User and Host"]
    D --> E["Examine Parent Process"]
    E --> F["Correlate Endpoint Events"]
    F --> G{"Unexpected Activity?"}
    G -->|Yes| H["Escalate for Investigation"]
    G -->|No| I["Document Expected Activity"]
    G -->|Unclear| J["Collect Additional Telemetry"]
    H --> K["Map to MITRE T1082"]
    I --> L["Close or Monitor"]
    J --> K
```

---

## 7. Potential False Positives

System-information commands are commonly used by legitimate users and administrative tools.

Potential false-positive scenarios include:

- IT troubleshooting.
- Hardware and software inventory collection.
- System diagnostics.
- Endpoint management platforms.
- Authorized vulnerability assessments.
- Operating-system maintenance scripts.
- Help-desk support activities.

### False-positive assessment

Before escalating an event, analysts should evaluate:

- Whether the user normally performs system administration.
- Whether the process originated from an expected application.
- Whether the command was executed as part of a scheduled task.
- Whether multiple discovery commands occurred in a short period.
- Whether the endpoint shows other suspicious activity.

---

## 8. Detection Limitations

- Process creation events do not contain all command output.
- Not every method of gathering system information creates a matching process event.
- WMIC availability varies across Windows versions and configurations.
- PowerShell visibility depends on logging configuration and ingestion.
- The presence of `systeminfo.exe` or another utility does not establish malicious intent.
- Detection coverage depends on Sysmon configuration and Splunk field extraction.

---

## 9. Screenshot and Visual Documentation

Suggested screenshot directory:

`screenshots/discovery/`

### Visual prompt — T1082 Detection Architecture

> Create a professional cybersecurity portfolio infographic illustrating MITRE ATT&CK T1082 — System Information Discovery. Show a Windows 11 endpoint, system-information enumeration utilities, Sysmon process creation telemetry, Splunk SIEM analysis, and a SOC analyst reviewing endpoint activity. Include labels for "T1082", "Sysmon Event ID 1", and "Splunk SPL Detection". Use a clean dark navy and blue SOC theme with clear typography and connected workflow arrows. Clearly display "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Do not create fabricated event records, timestamps, hostnames, or detection results.

### Genuine evidence to capture if the lab is implemented later

- Actual Windows process creation event for a relevant utility.
- Actual Splunk search showing the corresponding telemetry.
- Actual investigation view containing available process context.

Illustrative visuals must not be presented as genuine test evidence.

---

## 10. Validation Status

| Validation Item | Status |
|---|---|
| MITRE technique reference | Documented |
| Windows command examples | Documented |
| Sysmon telemetry requirements | Documented |
| Splunk detection searches | Illustrative |
| SOC investigation workflow | Documented |
| Actual simulation | Not performed |
| Detection effectiveness | Not validated |
| Genuine screenshots | Not available |

---

## 11. Expected SOC Analyst Learning Outcomes

This technique demonstrates how a SOC analyst can:

- Understand Windows system-information discovery.
- Identify processes associated with system enumeration.
- Analyze process creation telemetry.
- Investigate PowerShell execution context.
- Develop Splunk detection searches.
- Recognize legitimate administrative activity.
- Map candidate behavior to MITRE ATT&CK T1082.
- Document findings and detection limitations.

**Conclusion:** T1082 monitoring helps security teams identify potential system reconnaissance by examining Windows process activity and related endpoint telemetry. Effective detection requires contextual analysis, event correlation, and careful evaluation of legitimate administrative behavior.
