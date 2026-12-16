# T1135 — Network Share Discovery

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1135 |
| Technique Name | Network Share Discovery |
| Tactic | Discovery |
| Platform | Windows |
| Primary Telemetry | Sysmon Process Creation and Windows Security Logs |
| SIEM | Splunk Enterprise |
| Reference | https://attack.mitre.org/techniques/T1135/ |

### Description

Network Share Discovery involves identifying shared directories and resources available on a system or across a network.

An adversary may enumerate network shares to understand which files, folders, and resources are accessible.

These resources may contain business documents, administrative data, or other information relevant to further activity.

From a SOC analyst perspective, monitoring network-share enumeration can help identify reconnaissance involving shared resources.

---

## 2. Detection Objective

The objective is to identify commands and activity associated with network-share discovery.

The detection approach focuses on:

- Identifying network-share enumeration utilities.
- Monitoring process creation events.
- Reviewing command-line arguments.
- Examining the executing user and parent process.
- Reviewing available Windows share-access telemetry.
- Correlating share discovery with subsequent file access.
- Mapping candidate behavior to MITRE ATT&CK T1135.

---

## 3. Illustrative Windows Commands

The following are legitimate Windows administrative commands associated with network-share discovery.

| Command | Purpose |
|---|---|
| `net share` | Displays shared resources on the local computer. |
| `net view` | Displays computers and shared resources available on a network. |
| `Get-SmbShare` | Retrieves SMB shares configured on the local system. |
| `Get-SmbConnection` | Displays SMB connections associated with the local computer. |
| `Get-SmbMapping` | Displays mapped SMB network drives. |

These commands are included as documentation examples. They are not claims of executed simulation activity.

---

## 4. Telemetry Collection

### Sysmon Event ID 1 — Process Creation

Sysmon Event ID 1 can record execution of commands associated with network-share discovery.

| Field | Investigation Purpose |
|---|---|
| Image | Executable path |
| CommandLine | Executed command and arguments |
| User | Executing account |
| ParentImage | Parent process |
| ProcessId | Process identifier |
| ParentProcessId | Parent process identifier |
| Computer | Reporting endpoint |
| UtcTime | Event timestamp |

### Windows Security Logs

Windows Security auditing can provide additional context about network-share access.

| Event ID | Description | Investigation Relevance |
|---|---|---|
| 5140 | A network share object was accessed | Provides network-share access context |
| 5145 | A network share object was checked to see whether client can be granted desired access | Provides detailed share-access checking context |

**Important:** Events 5140 and 5145 record network-share access-related activity. They are not guaranteed records of every share-enumeration command. Their availability depends on the relevant Windows audit policy and event collection configuration.

### Additional telemetry

Sysmon Event ID 3 may provide network connection context when enabled. However, a network connection event alone does not identify which shares were enumerated.

---

## 5. Splunk Detection Searches

### Query 1 — Detect Net Share Execution

```spl id="s5m9qc"
index=windows EventCode=1
Image="*\\net.exe"
CommandLine="*share*"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies process creation events involving commands containing `share`.

### Query 2 — Detect Network View Execution

```spl id="u2j8kd"
index=windows EventCode=1
Image="*\\net.exe"
CommandLine="*view*"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies process creation events associated with `net view`.

### Query 3 — Detect PowerShell SMB Share Discovery

```spl id="p4w7mn"
index=windows EventCode=1
Image="*\\powershell.exe"
(
    CommandLine="*Get-SmbShare*"
    OR CommandLine="*Get-SmbConnection*"
    OR CommandLine="*Get-SmbMapping*"
)
| table _time host User Image CommandLine ParentImage
| sort - _time
```

**Purpose:** Identifies selected PowerShell commands associated with SMB share discovery.

### Query 4 — Review Windows Network Share Access Events

```spl id="q6v3hr"
index=windows EventCode IN (5140,5145)
| table _time host EventCode SubjectUserName SubjectDomainName ShareName ShareLocalPath RelativeTargetName
| sort - _time
```

**Purpose:** Reviews available network-share access and access-checking events.

The exact field names depend on the Windows event input and Splunk field extraction.

### Query 5 — Summarize Network Share Discovery Candidates

```spl id="k8x2bt"
index=windows EventCode=1
(
    (Image="*\\net.exe" CommandLine="*share*")
    OR (Image="*\\net.exe" CommandLine="*view*")
    OR (
        Image="*\\powershell.exe"
        AND (
            CommandLine="*Get-SmbShare*"
            OR CommandLine="*Get-SmbConnection*"
            OR CommandLine="*Get-SmbMapping*"
        )
    )
)
| stats count values(CommandLine) as commands values(ParentImage) as parent_processes by host User
| sort - count
```

**Purpose:** Summarizes candidate share-discovery commands by endpoint and user.

**Query assumptions:** These examples assume a `windows` index, `EventCode=1` for Sysmon process creation, Windows Security events in the same index, and the listed field names. Actual index names, sourcetypes, and field extraction must be adapted to the deployment.

These searches identify candidate activity and do not independently establish malicious intent.

---

## 6. SOC Analyst Investigation Procedure

When network-share discovery is identified:

1. Record the event timestamp and affected endpoint.
2. Identify the executing user.
3. Review the executable path and command-line arguments.
4. Examine the parent process.
5. Determine whether the activity originated from an authorized administrative tool.
6. Review available Windows Security Events 5140 and 5145.
7. Examine share-access context and related activity.
8. Correlate the event with subsequent file-access or network activity.
9. Document findings and map suspicious behavior to T1135.

### Investigation workflow

```mermaid id="m3r9xw"
flowchart TD
    A["T1135 Candidate Event"] --> B["Identify Share Enumeration Command"]
    B --> C["Review Command Line"]
    C --> D["Identify User and Endpoint"]
    D --> E["Inspect Parent Process"]
    E --> F["Review Share Access Events"]
    F --> G["Examine Related File Activity"]
    G --> H{"Unexpected Context?"}
    H -->|Yes| I["Escalate for Investigation"]
    H -->|No| J["Document Expected Activity"]
    H -->|Unclear| K["Collect Additional Telemetry"]
    I --> L["Map to MITRE T1135"]
    J --> M["Close or Monitor"]
    K --> L
```

---

## 7. Potential False Positives

Network-share discovery is a common administrative activity.

Potential false-positive scenarios include:

- IT support and troubleshooting.
- Shared-folder inventory.
- File-server administration.
- Backup and synchronization software.
- Authorized security assessments.
- Network management applications.
- Routine business access to shared resources.

### False-positive assessment

Analysts should consider:

- Whether the user is authorized to access or enumerate shares.
- Whether the parent process belongs to trusted administrative software.
- Whether the endpoint is performing a scheduled inventory or backup task.
- Whether the activity involves unusual endpoints or unexpected shares.
- Whether subsequent file access is consistent with the user's normal responsibilities.

---

## 8. Detection Limitations

- Sysmon Event ID 1 records execution of the enumeration command, not the complete list of discovered shares.
- Windows Security Events 5140 and 5145 provide access-related information, not comprehensive records of every enumeration action.
- Audit policy configuration affects event availability.
- Some share-discovery methods may use APIs or applications rather than the listed commands.
- Network connection telemetry alone does not prove share enumeration.
- A single share-discovery event does not establish malicious intent.

---

## 9. Screenshot and Visual Documentation

Suggested screenshot directory:

`screenshots/discovery/`

### Visual prompt — T1135 Network Share Discovery

> Create a professional cybersecurity SOC documentation infographic for MITRE ATT&CK T1135 — Network Share Discovery. Illustrate a Windows 11 endpoint, network share enumeration commands, SMB shared folders, Sysmon process creation telemetry, Windows Security share-access logging, Splunk SIEM analysis, and a SOC analyst investigating access to shared resources. Include labels "T1135", "Sysmon Event ID 1", "Windows Security Events 5140 and 5145", and "Splunk Detection". Use a modern dark navy and blue cybersecurity portfolio theme with clear icons and readable text. Clearly display "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Do not invent actual share names, user accounts, hostnames, timestamps, or detection results.

### Genuine evidence to capture if the lab is implemented later

- Actual process creation event for a network-share enumeration utility.
- Actual Windows Security share-access event, if generated and collected.
- Actual Splunk search results showing available telemetry.

Illustrative visuals must not be presented as genuine lab evidence.

---

## 10. Validation Status

| Validation Item | Status |
|---|---|
| MITRE technique reference | Documented |
| Windows command examples | Documented |
| Sysmon telemetry requirements | Documented |
| Windows Security event references | Documented |
| Splunk detection searches | Illustrative |
| SOC investigation workflow | Documented |
| Actual simulation | Not performed |
| Detection effectiveness | Not validated |
| Genuine screenshots | Not available |

---

## 11. Expected SOC Analyst Learning Outcomes

This technique demonstrates how a SOC analyst can:

- Understand Windows network-share discovery.
- Identify share-enumeration utilities.
- Analyze Sysmon process creation telemetry.
- Interpret Windows Security share-access events.
- Investigate user and parent-process context.
- Correlate share discovery with file-access activity.
- Develop Splunk detection searches.
- Map candidate behavior to MITRE ATT&CK T1135.

**Conclusion:** T1135 monitoring helps identify potential reconnaissance involving shared network resources. Combining process execution telemetry with Windows share-access auditing and file activity provides stronger context for SOC investigations.
