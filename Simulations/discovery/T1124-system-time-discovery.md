# T1124 — System Time Discovery

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1124 |
| Technique Name | System Time Discovery |
| Tactic | Discovery |
| Platform | Windows |
| Primary Telemetry | Sysmon Process Creation and Windows System Logs |
| SIEM | Splunk Enterprise |
| Reference | https://attack.mitre.org/techniques/T1124/ |

### Description

System Time Discovery involves obtaining the current system time and related time-zone information from an operating system.

An adversary may inspect system time to understand the target environment, correlate activity, or prepare subsequent operations.

For a SOC analyst, monitoring unusual time-discovery commands can help identify reconnaissance activity and provide additional context for event correlation.

---

## 2. Detection Objective

The objective is to identify commands and processes used to inspect system time and time-zone configuration.

The detection approach focuses on:

- Identifying common time-discovery commands.
- Monitoring process creation and command-line arguments.
- Reviewing PowerShell execution telemetry.
- Examining the executing user and parent process.
- Correlating time-discovery activity with other reconnaissance.
- Mapping candidate behavior to MITRE ATT&CK T1124.

---

## 3. Illustrative Windows Commands

The following are legitimate Windows commands used to inspect system time.

| Command | Purpose |
|---|---|
| `time /t` | Displays the current system time. |
| `date /t` | Displays the current system date. |
| `Get-Date` | Retrieves the current date and time using PowerShell. |
| `tzutil /g` | Displays the current time-zone identifier. |
| `w32tm /query /status` | Displays Windows Time service status information. |

### Example commands

```cmd
:: Display the current system time
time /t

:: Display the current system date
date /t

:: Display the configured time zone
tzutil /g

:: Display Windows Time service status
w32tm /query /status
```

PowerShell example:

```powershell
# Display current date and time
Get-Date

# Display the current date and time in UTC
(Get-Date).ToUniversalTime()
```

These are benign documentation examples. They are not claims of executed simulation activity.

---

## 4. Telemetry Collection

### Sysmon Event ID 1 — Process Creation

Sysmon Event ID 1 can record execution of time-discovery utilities.

Relevant processes include:

- `cmd.exe`
- `powershell.exe`
- `tzutil.exe`
- `w32tm.exe`

| Field | Investigation Purpose |
|---|---|
| Image | Executable path |
| CommandLine | Executed command and arguments |
| User | Executing account |
| ParentImage | Parent process |
| ProcessId | Process identifier |
| Computer | Reporting endpoint |
| UtcTime | Event timestamp |

### Windows System Logs

Windows Time Service and related system logs may provide additional context about time synchronization and configuration.

However, these events should not be treated as a comprehensive record of every command used to discover system time.

### Important telemetry distinction

- Sysmon Event ID 1 records the execution of time-related commands.
- Windows Time Service logs provide synchronization-related context.
- A time-discovery command does not necessarily generate a dedicated Windows event identifying T1124.
- Process creation telemetry is generally the most useful starting point for the command-line examples in this document.

---

## 5. Splunk Detection Searches

The following SPL searches are illustrative detection templates.

### Query 1 — Detect Time Command Execution

```spl
index=windows EventCode=1
(
    (Image="*\\time.exe" CommandLine="*/t*")
    OR (Image="*\\date.exe" CommandLine="*/t*")
)
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies selected date and time command execution.

### Query 2 — Detect PowerShell Get-Date

```spl
index=windows EventCode=1
Image="*\\powershell.exe"
CommandLine="*Get-Date*"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies PowerShell process creation containing `Get-Date`.

### Query 3 — Detect Time-Zone Discovery

```spl
index=windows EventCode=1
(
    (Image="*\\tzutil.exe" CommandLine="*/g*")
    OR (Image="*\\w32tm.exe" CommandLine="*/query*")
)
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies selected commands used to inspect time-zone and Windows Time service information.

### Query 4 — Summarize Candidate Time-Discovery Activity

```spl
index=windows EventCode=1
(
    (Image="*\\powershell.exe" CommandLine="*Get-Date*")
    OR (Image="*\\tzutil.exe" CommandLine="*/g*")
    OR (Image="*\\w32tm.exe" CommandLine="*/query*")
    OR (Image="*\\time.exe" CommandLine="*/t*")
    OR (Image="*\\date.exe" CommandLine="*/t*")
)
| stats count values(CommandLine) as commands values(ParentImage) as parent_processes by host User
| sort - count
```

**Purpose:** Summarizes candidate time-discovery activity by endpoint and user.

### Query assumptions

These examples assume:

- The Splunk index is named `windows`.
- Sysmon process creation events use `EventCode=1`.
- The fields `Image`, `CommandLine`, `User`, and `ParentImage` are available.
- Windows executable paths and command-line values are normalized consistently.

Actual index names, sourcetypes, and field extraction must be adapted to the deployment.

These searches identify candidate behavior. They do not independently establish malicious intent.

---

## 6. SOC Analyst Investigation Procedure

When time-discovery activity is identified:

1. Record the event timestamp and affected endpoint.
2. Identify the executing process.
3. Review the command-line arguments.
4. Identify the executing user.
5. Examine the parent process.
6. Determine whether the command is part of normal administrative activity.
7. Review related Windows Time Service information if available.
8. Correlate the event with other discovery or suspicious endpoint activity.
9. Document findings and map suspicious behavior to T1124.

### Investigation workflow

```mermaid
flowchart TD
    A["T1124 Candidate Event"] --> B["Identify Time-Related Command"]
    B --> C["Review Command Line"]
    C --> D["Identify User and Endpoint"]
    D --> E["Inspect Parent Process"]
    E --> F["Review Time Service Context"]
    F --> G["Correlate Other Discovery Activity"]
    G --> H{"Activity Unusual?"}
    H -->|Yes| I["Escalate for Investigation"]
    H -->|No| J["Document Expected Activity"]
    H -->|Unclear| K["Collect Additional Telemetry"]
    I --> L["Map to MITRE T1124"]
    J --> M["Close or Monitor"]
    K --> L
```

---

## 7. Potential False Positives

System time discovery is common during normal computer operations.

Potential false-positive scenarios include:

- Windows operating system components.
- Time synchronization services.
- IT support and troubleshooting.
- System administration scripts.
- Software installation and configuration.
- Monitoring and inventory applications.
- Authorized PowerShell automation.

### False-positive assessment

Analysts should consider:

- Whether the process is expected on the endpoint.
- Whether the user is authorized to perform administrative checks.
- Whether the parent process is legitimate.
- Whether the command occurs during scheduled maintenance.
- Whether the activity is accompanied by other unusual discovery behavior.

---

## 8. Detection Limitations

- Sysmon Event ID 1 records process execution, not every internal system-time API call.
- Applications may obtain system time without launching recognizable commands.
- Some commands may execute through alternate interpreters or scripting methods.
- Windows Time Service logs do not comprehensively capture every time-discovery action.
- System time queries are common legitimate operations.
- A single time-discovery command does not establish malicious behavior.

---

## 9. Screenshot and Visual Documentation

Suggested screenshot directory:

`screenshots/discovery/`

### Visual prompt — T1124 System Time Discovery

> Create a professional cybersecurity SOC documentation infographic for MITRE ATT&CK T1124 — System Time Discovery. Show a Windows 11 endpoint with a system clock, date and time display, time-zone configuration, benign Windows commands such as Get-Date, time /t, tzutil /g, and w32tm /query /status. Illustrate Sysmon Process Creation telemetry flowing into Splunk SIEM, where a SOC analyst reviews the activity. Include readable labels "T1124", "Sysmon Event ID 1", "System Time Discovery", and "Splunk Detection". Use a modern dark navy and blue cybersecurity portfolio theme. Clearly display "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Do not invent actual hostnames, usernames, timestamps, or detection results.

### Genuine evidence to capture if the lab is implemented later

- Actual process creation event for a time-related command.
- Actual command-line arguments.
- Actual Splunk search results containing collected events.
- Relevant Windows Time Service logs, if available.

Illustrative visuals must not be presented as genuine lab evidence.

---

## 10. Validation Status

| Validation Item | Status |
|---|---|
| MITRE technique reference | Documented |
| Windows command examples | Documented |
| Sysmon telemetry requirements | Documented |
| Windows Time Service context | Documented |
| Splunk detection searches | Illustrative |
| SOC investigation workflow | Documented |
| Actual simulation | Not performed |
| Detection effectiveness | Not validated |
| Genuine screenshots | Not available |

---

## 11. Expected SOC Analyst Learning Outcomes

This technique demonstrates how a SOC analyst can:

- Understand Windows system-time discovery.
- Identify common time-related utilities.
- Analyze Sysmon process creation telemetry.
- Review command-line arguments.
- Examine user and parent-process context.
- Understand Windows Time Service logging.
- Develop Splunk searches for candidate discovery activity.
- Map suspicious behavior to MITRE ATT&CK T1124.

**Conclusion:** Monitoring time-discovery commands can help SOC analysts identify potential reconnaissance activity. Process creation telemetry combined with system-time configuration context provides a useful starting point for investigating T1124.
