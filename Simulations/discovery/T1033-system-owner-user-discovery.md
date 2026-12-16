# T1033 — System Owner/User Discovery

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1033 |
| Technique Name | System Owner/User Discovery |
| Tactic | Discovery |
| Platform | Windows |
| Primary Telemetry | Sysmon Process Creation |
| SIEM | Splunk Enterprise |
| Reference | https://attack.mitre.org/techniques/T1033/ |

### Description

System Owner/User Discovery refers to techniques used to identify the users associated with a system.

An adversary may attempt to determine which account is currently logged in, identify the account executing a process, or discover user-related information.

This information may help an adversary understand the system's ownership, user privileges, and operational environment.

From a SOC perspective, monitoring user-discovery commands can help identify unusual enumeration activity.

---

## 2. Objective

The objective of this detection scenario is to identify Windows commands associated with user discovery and examine their execution context.

The investigation focuses on:

- Identifying the executing user.
- Detecting relevant enumeration commands.
- Reviewing process creation events.
- Examining parent-child process relationships.
- Correlating activity with other endpoint events.

---

## 3. Example Windows Commands

The following commands are benign Windows utilities commonly associated with user discovery.

| Command | Purpose |
|---|---|
| `whoami` | Displays the current user identity. |
| `whoami /user` | Displays the current user's security identifier. |
| `whoami /groups` | Displays group membership information. |
| `query user` | Displays logged-on user sessions. |
| `echo %USERNAME%` | Displays the current username. |

These commands are included as documentation examples. They are not claims of executed simulation activity.

---

## 4. Telemetry and Event Collection

Sysmon Process Creation Event ID 1 can record process execution details when the appropriate configuration is enabled.

| Field | Investigation Purpose |
|---|---|
| Image | Executable path |
| CommandLine | Command and its arguments |
| User | Account associated with process execution |
| ParentImage | Parent process |
| ProcessId | Process identifier |
| ParentProcessId | Parent process identifier |
| Computer | Endpoint generating the event |
| UtcTime | Event timestamp |

**Important:** Sysmon records process execution, not the full output returned by a command. Additional Windows auditing or other telemetry may be needed to investigate account and session information.

---

## 5. Splunk Detection Queries

### Query 1 — Detect `whoami.exe`

```spl
index=windows EventCode=1 Image="*\\whoami.exe"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies process creation events involving `whoami.exe`.

### Query 2 — Detect Multiple User Discovery Utilities

```spl
index=windows EventCode=1
(
    Image="*\\whoami.exe"
    OR Image="*\\query.exe"
)
| table _time host User Image CommandLine ParentImage
| sort - _time
```

**Purpose:** Identifies selected commands that may be used to inspect user identity or logged-on sessions.

### Query 3 — Review User Discovery Activity by Host

```spl
index=windows EventCode=1
(
    Image="*\\whoami.exe"
    OR Image="*\\query.exe"
)
| stats count values(Image) values(CommandLine) by host User
| sort - count
```

**Purpose:** Summarizes matching process events by endpoint and user.

**Query assumptions:** These examples assume the `windows` index, `EventCode=1` for Sysmon process creation, and the listed field names. Field extraction and index configuration must be adapted to the actual Splunk environment. These searches identify candidate activity; they do not independently establish malicious behavior.

---

## 6. SOC Analyst Investigation Procedure

When a matching event is identified, the analyst should:

1. Record the event timestamp and affected endpoint.
2. Identify the account associated with the process.
3. Review the executable path and command-line arguments.
4. Examine the parent process to understand how the command was launched.
5. Determine whether the activity was initiated by an expected administrative tool or user.
6. Review nearby process creation events for additional discovery behavior.
7. Correlate the event with available Windows Security and logon telemetry.
8. Document whether the activity is expected, suspicious, or inconclusive.

### Investigation decision flow

```mermaid
flowchart TD
    A["T1033 Candidate Event"] --> B["Review whoami or query Process"]
    B --> C["Identify User and Host"]
    C --> D["Inspect Command Line"]
    D --> E["Review Parent Process"]
    E --> F["Correlate Nearby Events"]
    F --> G{"Unexpected Context?"}
    G -->|Yes| H["Escalate for Investigation"]
    G -->|No| I["Document Expected Activity"]
    G -->|Unclear| J["Collect Additional Telemetry"]
    H --> K["Record MITRE T1033"]
    I --> L["Close or Monitor"]
    J --> K
```

---

## 7. Potential False Positives

Common legitimate reasons for user discovery commands include:

- IT support troubleshooting.
- System administration.
- User session management.
- Endpoint inventory software.
- Authorized security assessments.
- Login and diagnostic scripts.

### False-positive assessment

A matching `whoami.exe` event should not automatically trigger an incident.

The analyst should evaluate:

- Whether the user normally performs administrative tasks.
- Whether the parent process is expected.
- Whether the command is part of a known script.
- Whether other suspicious processes executed nearby.
- Whether the activity occurred during an unusual operational period.

---

## 8. Detection Limitations

- Process creation telemetry identifies command execution, not necessarily the command's returned output.
- A user-discovery action may occur through methods other than the commands covered here.
- Sysmon Event ID 1 visibility depends on configuration and successful event ingestion.
- Field names and search syntax may differ across Splunk deployments.
- A single discovery command is not sufficient evidence of compromise.

---

## 9. Screenshot and Visual Documentation

Suggested folder:

`screenshots/discovery/`

### Visual prompt — T1033 Detection Workflow

> Create a professional cybersecurity SOC documentation infographic for MITRE ATT&CK technique T1033 — System Owner/User Discovery. Illustrate a Windows endpoint, a user identity discovery process, Sysmon process creation telemetry, Splunk SIEM analysis, and a SOC analyst investigation workflow. Include the labels "T1033", "Sysmon Event ID 1", and "Splunk Detection". Use a modern dark blue SOC visual theme with clean icons and readable text. Clearly display "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Do not invent real event records, hostnames, timestamps, or detection results.

### Genuine evidence to capture if the lab is implemented later

- Actual Windows process event showing a relevant command.
- Actual Splunk search with matching telemetry.
- Actual investigation view showing available process context.

Do not label an illustrative mockup as a genuine lab screenshot.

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

- Identify user-discovery behavior.
- Analyze Windows process creation events.
- Interpret command-line and parent-process information.
- Develop Splunk searches for endpoint monitoring.
- Investigate user-related activity.
- Map candidate behavior to MITRE ATT&CK T1033.
- Document investigation findings and limitations.

**Conclusion:** T1033 monitoring helps provide visibility into user identity discovery on Windows endpoints. Effective investigation depends on process context, user behavior, and correlation with surrounding endpoint activity.
