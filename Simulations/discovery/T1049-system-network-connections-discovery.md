# T1049 — System Network Connections Discovery

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1049 |
| Technique Name | System Network Connections Discovery |
| Tactic | Discovery |
| Platform | Windows |
| Primary Telemetry | Sysmon Process Creation and Network Connection |
| SIEM | Splunk Enterprise |
| Reference | https://attack.mitre.org/techniques/T1049/ |

### Description

System Network Connections Discovery involves identifying network connections associated with a system.

An adversary may examine active connections, listening ports, remote addresses, and associated processes to understand the system's network activity.

This information may help identify communication relationships, connected services, and available network resources.

From a SOC analyst perspective, monitoring network connection enumeration can help identify suspicious reconnaissance activity.

---

## 2. Detection Objective

The objective is to identify commands associated with network connection discovery and investigate the surrounding endpoint activity.

The detection approach focuses on:

- Identifying network connection enumeration utilities.
- Monitoring process creation events.
- Reviewing command-line arguments.
- Examining associated network connection telemetry.
- Investigating user and parent-process context.
- Correlating connection discovery with other suspicious activity.
- Mapping candidate behavior to MITRE ATT&CK T1049.

---

## 3. Illustrative Windows Commands

The following are legitimate Windows utilities used to inspect network connections.

| Command | Purpose |
|---|---|
| `netstat -ano` | Displays active connections, listening ports, and process identifiers. |
| `netstat -abno` | Displays connections and associated executable information when permitted. |
| `Get-NetTCPConnection` | Retrieves TCP connection information through PowerShell. |
| `Get-NetUDPEndpoint` | Retrieves UDP endpoint information through PowerShell. |
| `Get-NetRoute` | Retrieves routing information. |

These examples are included for documentation purposes. They are not claims of executed simulations.

---

## 4. Telemetry Collection

### Sysmon Event ID 1 — Process Creation

Sysmon Event ID 1 can record the execution of commands used to enumerate network connections.

| Field | Investigation Purpose |
|---|---|
| Image | Executable path |
| CommandLine | Command and arguments |
| User | Executing account |
| ParentImage | Parent process |
| ProcessId | Process identifier |
| ParentProcessId | Parent process identifier |
| Computer | Reporting endpoint |
| UtcTime | Event timestamp |

### Sysmon Event ID 3 — Network Connection

Sysmon Event ID 3 records network connection activity when enabled in the Sysmon configuration.

Useful fields may include:

| Field | Investigation Purpose |
|---|---|
| Image | Process associated with the connection |
| SourceIp | Source IP address |
| SourcePort | Source port |
| DestinationIp | Destination IP address |
| DestinationPort | Destination port |
| Protocol | Network protocol |
| User | Associated user, when available |
| Initiated | Connection initiation information, when available |

Field availability depends on event version, configuration, and Splunk field extraction.

**Important distinction:** Event ID 1 records the execution of an enumeration command. Event ID 3 records observed network connections. Event ID 3 does not record the complete output of `netstat` or PowerShell connection-enumeration commands.

---

## 5. Splunk Detection Searches

### Query 1 — Detect Netstat Execution

```spl id="2xw8p9"
index=windows EventCode=1 Image="*\\netstat.exe"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies process creation events involving `netstat.exe`.

### Query 2 — Detect PowerShell Connection Enumeration

```spl id="ps4qv7"
index=windows EventCode=1
Image="*\\powershell.exe"
(
    CommandLine="*Get-NetTCPConnection*"
    OR CommandLine="*Get-NetUDPEndpoint*"
)
| table _time host User Image CommandLine ParentImage
| sort - _time
```

**Purpose:** Identifies PowerShell process creation events containing selected connection-enumeration commands.

### Query 3 — Review Sysmon Network Connection Events

```spl id="m2k7zr"
index=windows EventCode=3
| table _time host Image User SourceIp SourcePort DestinationIp DestinationPort Protocol
| sort - _time
```

**Purpose:** Reviews available network connection telemetry.

This query is a network activity investigation example, not a direct detection of T1049. Correlate it with process creation events and other endpoint context.

### Query 4 — Summarize Network Enumeration Commands

```spl id="b5t3nj"
index=windows EventCode=1
(
    Image="*\\netstat.exe"
    OR (
        Image="*\\powershell.exe"
        AND (
            CommandLine="*Get-NetTCPConnection*"
            OR CommandLine="*Get-NetUDPEndpoint*"
        )
    )
)
| stats count values(CommandLine) as commands values(ParentImage) as parent_processes by host User
| sort - count
```

**Purpose:** Summarizes candidate connection-enumeration activity by endpoint and user.

**Query assumptions:** These examples assume the `windows` index, `EventCode=1` for Sysmon process creation, `EventCode=3` for Sysmon network connections, and the listed field names. Adapt them to the actual Splunk field extraction and event ingestion configuration.

These searches identify candidate activity and do not independently establish malicious intent.

---

## 6. SOC Analyst Investigation Procedure

When a network connection discovery event is identified:

1. Record the event timestamp and affected endpoint.
2. Identify the user executing the enumeration command.
3. Review the executable path and command-line arguments.
4. Examine the parent process.
5. Review available Sysmon Event ID 3 records around the relevant period.
6. Examine source and destination information where available.
7. Identify whether the activity is associated with an authorized administrative process.
8. Correlate with other Discovery and network-related events.
9. Document the investigation and map suspicious behavior to T1049.

### Investigation workflow

```mermaid id="n4v6cx"
flowchart TD
    A["T1049 Candidate Event"] --> B["Identify Enumeration Command"]
    B --> C["Review Command Line"]
    C --> D["Identify User and Host"]
    D --> E["Inspect Parent Process"]
    E --> F["Review Sysmon Network Events"]
    F --> G["Correlate Connection Context"]
    G --> H{"Suspicious Context?"}
    H -->|Yes| I["Escalate for Investigation"]
    H -->|No| J["Document Expected Activity"]
    H -->|Unclear| K["Collect Additional Telemetry"]
    I --> L["Map to MITRE T1049"]
    J --> M["Close or Monitor"]
    K --> L
```

---

## 7. Potential False Positives

Network connection enumeration is common in legitimate administration and troubleshooting.

Potential false-positive scenarios include:

- Network diagnostics.
- IT support activities.
- Endpoint monitoring applications.
- Firewall troubleshooting.
- Application connectivity testing.
- Authorized penetration testing.
- Routine network inventory collection.

### False-positive assessment

Analysts should consider:

- Whether the user is authorized to perform network diagnostics.
- Whether the parent process is associated with trusted administrative software.
- Whether the endpoint is undergoing troubleshooting.
- Whether unusual network connections occurred near the enumeration activity.
- Whether additional suspicious Discovery techniques were observed.

---

## 8. Detection Limitations

- Process creation telemetry records the enumeration command, not the complete connection list it returns.
- Sysmon Event ID 3 captures configured network connection activity, not all network state.
- Event ID 3 does not establish that a connection was discovered through `netstat` or another enumeration command.
- PowerShell logging and process command-line visibility depend on configuration.
- Some enumeration methods may not use the utilities listed in this document.
- Network connection activity alone does not establish malicious behavior.

---

## 9. Screenshot and Visual Documentation

Suggested screenshot directory:

`screenshots/discovery/`

### Visual prompt — T1049 Network Connections Discovery

> Create a professional cybersecurity SOC documentation infographic for MITRE ATT&CK T1049 — System Network Connections Discovery. Illustrate a Windows 11 endpoint, a network connection enumeration utility, Sysmon process creation telemetry, Sysmon network connection monitoring, Splunk SIEM analysis, and a SOC analyst reviewing endpoint network activity. Include labels "T1049", "Sysmon Event ID 1", "Sysmon Event ID 3", and "Splunk Detection". Use a modern dark navy and blue cybersecurity portfolio theme with readable labels and clean network icons. Clearly display "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Do not invent real IP addresses, hostnames, timestamps, event counts, or detection results.

### Genuine evidence to capture if the lab is implemented later

- Actual process creation event for a network enumeration utility.
- Actual Sysmon network connection records, if available.
- Actual Splunk search results and investigation context.

Illustrative visuals must not be represented as genuine lab evidence.

---

## 10. Validation Status

| Validation Item | Status |
|---|---|
| MITRE technique reference | Documented |
| Windows command examples | Documented |
| Sysmon Event ID 1 requirements | Documented |
| Sysmon Event ID 3 requirements | Documented |
| Splunk detection searches | Illustrative |
| SOC investigation workflow | Documented |
| Actual simulation | Not performed |
| Detection effectiveness | Not validated |
| Genuine screenshots | Not available |

---

## 11. Expected SOC Analyst Learning Outcomes

This technique demonstrates how a SOC analyst can:

- Understand network connection discovery.
- Identify Windows network enumeration utilities.
- Analyze process creation telemetry.
- Interpret Sysmon network connection events.
- Correlate process and network activity.
- Develop Splunk searches for endpoint monitoring.
- Evaluate legitimate administrative behavior.
- Map candidate activity to MITRE ATT&CK T1049.

**Conclusion:** T1049 monitoring helps security teams identify potential network reconnaissance by examining network enumeration commands and relevant endpoint telemetry. Combining process context with available connection records provides a stronger basis for SOC investigation.
