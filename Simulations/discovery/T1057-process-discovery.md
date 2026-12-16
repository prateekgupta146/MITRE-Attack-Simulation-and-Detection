# T1057 — Process Discovery

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1057 |
| Technique Name | Process Discovery |
| Tactic | Discovery |
| Platform | Windows |
| Primary Telemetry | Sysmon Process Creation |
| SIEM | Splunk Enterprise |
| Reference | https://attack.mitre.org/techniques/T1057/ |

### Description

Process Discovery involves identifying processes running on a compromised system.

An adversary may inspect running processes to understand which applications, services, security tools, and system components are active.

This information may help determine the software environment and identify processes that could influence subsequent activity.

From a SOC perspective, monitoring process-enumeration commands can provide visibility into possible reconnaissance behavior.

---

## 2. Detection Objective

The objective is to identify process-enumeration utilities and investigate their execution context.

The detection approach focuses on:

- Identifying commands used to enumerate running processes.
- Monitoring process creation through Sysmon.
- Examining command-line arguments.
- Identifying the user and parent process.
- Correlating repeated enumeration with surrounding endpoint activity.
- Mapping candidate behavior to MITRE ATT&CK T1057.

---

## 3. Illustrative Windows Commands

The following are legitimate Windows utilities commonly associated with process discovery.

| Command | Purpose |
|---|---|
| `tasklist` | Displays currently running processes. |
| `tasklist /svc` | Displays services associated with processes. |
| `Get-Process` | Retrieves running process information through PowerShell. |
| `wmic process list brief` | Queries process information on systems where WMIC is available. |
| `Get-CimInstance Win32_Process` | Retrieves process information through Windows CIM. |

These examples are included for detection documentation only. They are not claims of executed simulations.

---

## 4. Telemetry Collection

### Sysmon Event ID 1 — Process Creation

Sysmon Event ID 1 records newly created processes when configured appropriately.

It can provide information about the command used to initiate process enumeration.

| Field | Investigation Purpose |
|---|---|
| Image | Executable path |
| CommandLine | Executed command and arguments |
| User | Executing account |
| ParentImage | Parent process |
| ProcessId | Process identifier |
| ParentProcessId | Parent process identifier |
| Computer | Endpoint generating the event |
| UtcTime | Event timestamp |

### Additional telemetry considerations

- PowerShell Operational logs can provide additional script execution visibility.
- Security Event 4688 may provide process creation information when the appropriate Windows auditing is enabled.
- Sysmon Event ID 10 can provide process-access telemetry, but it is not a direct record of every process enumeration operation.

**Important:** Sysmon Event ID 1 records the execution of the enumeration command, not a complete snapshot of every process returned by that command.

---

## 5. Splunk Detection Searches

### Query 1 — Detect Tasklist Execution

```spl
index=windows EventCode=1 Image="*\\tasklist.exe"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies process creation events involving `tasklist.exe`.

### Query 2 — Detect PowerShell Process Enumeration

```spl
index=windows EventCode=1
Image="*\\powershell.exe"
(
    CommandLine="*Get-Process*"
    OR CommandLine="*Win32_Process*"
)
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies PowerShell process creation events containing selected process-enumeration commands.

### Query 3 — Summarize Process Discovery Candidates

```spl
index=windows EventCode=1
(
    Image="*\\tasklist.exe"
    OR Image="*\\wmic.exe"
    OR (
        Image="*\\powershell.exe"
        AND (
            CommandLine="*Get-Process*"
            OR CommandLine="*Win32_Process*"
        )
    )
)
| stats count values(CommandLine) as commands values(ParentImage) as parent_processes by host User
| sort - count
```

**Purpose:** Groups candidate process-discovery activity by endpoint and user.

### Query 4 — Examine Repeated Tasklist Execution

```spl
index=windows EventCode=1 Image="*\\tasklist.exe"
| bin _time span=10m
| stats count values(CommandLine) as commands by _time host User
| where count > 3
| sort - count
```

**Purpose:** Highlights repeated executions within a ten-minute interval for further investigation.

The threshold is an illustrative starting point, not a universal malicious-activity threshold. Legitimate administrative scripts can also generate repeated process enumeration.

**Query assumptions:** These searches assume an index named `windows`, Sysmon Event ID 1 normalized as `EventCode=1`, and the listed fields. PowerShell command-line visibility depends on process command-line logging and field extraction. These searches identify candidate behavior rather than confirmed compromise.

---

## 6. SOC Analyst Investigation Procedure

When a process-discovery event is identified:

1. Record the event timestamp and affected endpoint.
2. Identify the user account executing the command.
3. Review the executable path and command-line arguments.
4. Examine the parent process and process hierarchy.
5. Determine whether the command originated from an expected administrative tool.
6. Check whether process enumeration occurred repeatedly.
7. Correlate activity with other Discovery events.
8. Review available endpoint security and PowerShell telemetry.
9. Document the investigation and map relevant behavior to T1057.

### Investigation workflow

```mermaid
flowchart TD
    A["T1057 Candidate Event"] --> B["Identify Enumeration Utility"]
    B --> C["Review Command Line"]
    C --> D["Identify User and Host"]
    D --> E["Examine Parent Process"]
    E --> F["Check Execution Frequency"]
    F --> G["Correlate Other Endpoint Events"]
    G --> H{"Suspicious Context?"}
    H -->|Yes| I["Escalate for Investigation"]
    H -->|No| J["Document Expected Activity"]
    H -->|Unclear| K["Collect Additional Telemetry"]
    I --> L["Map to MITRE T1057"]
    J --> M["Close or Monitor"]
    K --> L
```

---

## 7. Potential False Positives

Process enumeration is a normal administrative and diagnostic activity.

Potential false-positive scenarios include:

- IT troubleshooting.
- Endpoint monitoring software.
- System inventory collection.
- Authorized vulnerability assessments.
- Security monitoring agents.
- Software installation and maintenance.
- Administrative PowerShell scripts.

### False-positive assessment

Analysts should consider:

- Whether the user normally performs administrative operations.
- Whether the parent process is associated with legitimate software.
- Whether repeated execution is expected.
- Whether the endpoint is undergoing maintenance.
- Whether other suspicious behavior occurred around the same time.

---

## 8. Detection Limitations

- Sysmon Event ID 1 records command execution, not the complete process list returned.
- Process discovery may be performed through APIs or scripts that do not match the listed command names.
- PowerShell detection depends on available command-line or script-block telemetry.
- WMIC availability varies across Windows versions.
- Repeated execution does not automatically indicate malicious behavior.
- Detection quality depends on telemetry coverage and accurate field extraction.

---

## 9. Screenshot and Visual Documentation

Suggested screenshot directory:

`screenshots/discovery/`

### Visual prompt — T1057 Process Discovery Detection

> Create a professional cybersecurity SOC portfolio infographic for MITRE ATT&CK T1057 — Process Discovery. Illustrate a Windows 11 endpoint with a process enumeration utility, Sysmon recording process creation telemetry, Splunk analyzing command-line activity, and a SOC analyst reviewing the parent process and executing user. Include labels "T1057", "Sysmon Event ID 1", "Process Enumeration", and "Splunk SPL Detection". Use a modern dark navy cybersecurity dashboard style with clear icons and readable typography. Add the visible disclaimer "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Do not invent event counts, hostnames, timestamps, or actual detection results.

### Genuine evidence to capture if the lab is implemented later

- Actual process creation event for a process-enumeration utility.
- Actual Splunk search showing the corresponding event.
- Actual investigation view showing available command-line and parent-process information.

Illustrative visuals must not be presented as genuine lab evidence.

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

- Understand process-discovery behavior.
- Identify common Windows process-enumeration utilities.
- Analyze Sysmon process-creation telemetry.
- Investigate command-line and parent-process context.
- Develop Splunk searches for process discovery.
- Identify potentially unusual enumeration patterns.
- Assess false positives.
- Map candidate behavior to MITRE ATT&CK T1057.

**Conclusion:** T1057 monitoring provides visibility into process-enumeration activity on Windows endpoints. Combining process creation telemetry with user, parent-process, and surrounding-event context helps analysts distinguish expected administration from potentially suspicious reconnaissance.
