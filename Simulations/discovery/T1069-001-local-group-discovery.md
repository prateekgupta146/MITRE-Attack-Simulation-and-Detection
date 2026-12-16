# T1069.001 — Permission Groups Discovery: Local Groups

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1069.001 |
| Technique Name | Permission Groups Discovery: Local Groups |
| Tactic | Discovery |
| Platform | Windows |
| Primary Telemetry | Sysmon Process Creation and Windows Security Logs |
| SIEM | Splunk Enterprise |
| Reference | https://attack.mitre.org/techniques/T1069/001/ |

### Description

Permission Groups Discovery involves identifying groups and their memberships within an environment.

The Local Groups sub-technique focuses on discovering groups configured on a local Windows system.

An adversary may inspect local groups to identify administrative privileges, understand user permissions, and determine which accounts have elevated access.

For a SOC analyst, monitoring local group enumeration can help identify reconnaissance activity involving account privileges.

---

## 2. Detection Objective

The objective is to identify commands and activities associated with local group discovery.

The detection approach focuses on:

- Identifying local group enumeration commands.
- Monitoring process creation events.
- Reviewing command-line arguments.
- Examining executing users and parent processes.
- Reviewing relevant Windows Security events.
- Correlating group discovery with account-related activity.
- Mapping candidate behavior to MITRE ATT&CK T1069.001.

---

## 3. Illustrative Windows Commands

The following are standard Windows utilities associated with local group enumeration.

| Command | Purpose |
|---|---|
| `net localgroup` | Displays local groups on a Windows computer. |
| `net localgroup Administrators` | Displays members of the local Administrators group. |
| `Get-LocalGroup` | Retrieves local groups through PowerShell. |
| `Get-LocalGroupMember Administrators` | Retrieves members of the local Administrators group. |
| `Get-CimInstance Win32_Group` | Retrieves group information through Windows CIM. |

These are benign administrative commands included as documentation examples. They are not claims of executed simulation activity.

---

## 4. Telemetry Collection

### Sysmon Event ID 1 — Process Creation

Sysmon Event ID 1 can record execution of local group enumeration utilities.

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

Windows Security auditing can provide additional visibility into group membership enumeration and group changes.

| Event ID | Description | Investigation Relevance |
|---|---|---|
| 4798 | A user's local group membership was enumerated | Relevant to group membership discovery |
| 4799 | A security-enabled local group membership was enumerated | Relevant to local group enumeration |
| 4732 | A member was added to a security-enabled local group | Useful for investigating subsequent group changes |
| 4733 | A member was removed from a security-enabled local group | Useful for investigating group membership changes |

**Important:** Events 4798 and 4799 are related to group membership enumeration. They are not guaranteed records of every `net localgroup` or PowerShell command. Event availability depends on Windows auditing configuration and the activity performed.

---

## 5. Splunk Detection Searches

### Query 1 — Detect Net Localgroup Execution

```spl id="f2x8mv"
index=windows EventCode=1
Image="*\\net.exe"
CommandLine="*localgroup*"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies process creation events involving the `net localgroup` command.

### Query 2 — Detect PowerShell Local Group Enumeration

```spl id="j6r4kp"
index=windows EventCode=1
Image="*\\powershell.exe"
(
    CommandLine="*Get-LocalGroup*"
    OR CommandLine="*Get-LocalGroupMember*"
)
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies selected PowerShell commands associated with local group enumeration.

### Query 3 — Review Windows Group Enumeration Events

```spl id="z9m5tw"
index=windows EventCode IN (4798,4799)
| table _time host EventCode SubjectUserName SubjectDomainName TargetUserName TargetDomainName
| sort - _time
```

**Purpose:** Reviews available Windows Security events associated with group membership enumeration.

The exact fields depend on Windows event ingestion and Splunk field extraction.

### Query 4 — Summarize Local Group Discovery Candidates

```spl id="b3q7hn"
index=windows EventCode=1
(
    (Image="*\\net.exe" CommandLine="*localgroup*")
    OR (
        Image="*\\powershell.exe"
        AND (
            CommandLine="*Get-LocalGroup*"
            OR CommandLine="*Get-LocalGroupMember*"
        )
    )
)
| stats count values(CommandLine) as commands values(ParentImage) as parent_processes by host User
| sort - count
```

**Purpose:** Summarizes local group enumeration process events by endpoint and user.

**Query assumptions:** These examples assume the `windows` index, `EventCode=1` for Sysmon process creation, Windows Security events in the same index, and the listed field names. In a real Splunk deployment, use the correct index, sourcetype, and extracted fields for each source.

These searches identify candidate activity, not confirmed malicious behavior.

---

## 6. SOC Analyst Investigation Procedure

When local group discovery activity is identified:

1. Record the event timestamp and endpoint.
2. Identify the executing user.
3. Review the executable path and command-line arguments.
4. Examine the parent process.
5. Determine whether the activity originated from an authorized administrative application.
6. Review available Windows Security events 4798 and 4799.
7. Examine relevant group membership changes where available.
8. Correlate activity with local account discovery events.
9. Document the investigation and map suspicious behavior to T1069.001.

### Investigation workflow

```mermaid id="y7m4qs"
flowchart TD
    A["T1069.001 Candidate Event"] --> B["Identify Group Enumeration Command"]
    B --> C["Review Command Line"]
    C --> D["Identify User and Endpoint"]
    D --> E["Inspect Parent Process"]
    E --> F["Review Windows Security Events"]
    F --> G["Examine Group Membership Context"]
    G --> H{"Unexpected Context?"}
    H -->|Yes| I["Escalate for Investigation"]
    H -->|No| J["Document Expected Activity"]
    H -->|Unclear| K["Collect Additional Telemetry"]
    I --> L["Map to MITRE T1069.001"]
    J --> M["Close or Monitor"]
    K --> L
```

---

## 7. Potential False Positives

Local group enumeration is common during legitimate administrative and security operations.

Potential false-positive scenarios include:

- IT support troubleshooting.
- Privileged access reviews.
- Local account audits.
- Endpoint inventory collection.
- Authorized security assessments.
- System administration scripts.
- Security software evaluating local privileges.

### False-positive assessment

Analysts should consider:

- Whether the user is authorized to inspect local groups.
- Whether the parent process belongs to trusted administrative software.
- Whether the activity occurred during an authorized audit.
- Whether multiple account and group discovery commands occurred together.
- Whether unexpected group membership changes followed the discovery activity.

---

## 8. Detection Limitations

- Sysmon Event ID 1 records process execution, not the full group membership output.
- Windows Security events depend on appropriate audit policies and event generation conditions.
- Events 4798 and 4799 do not represent every possible local group enumeration method.
- Group enumeration and group modification are different activities.
- PowerShell logging depends on configuration and successful event ingestion.
- A single group enumeration event does not establish malicious intent.

---

## 9. Screenshot and Visual Documentation

Suggested screenshot directory:

`screenshots/discovery/`

### Visual prompt — T1069.001 Local Group Discovery

> Create a professional cybersecurity SOC documentation infographic for MITRE ATT&CK T1069.001 — Permission Groups Discovery: Local Groups. Illustrate a Windows 11 endpoint, local group enumeration utilities, Sysmon process creation telemetry, Windows Security auditing, Splunk SIEM analysis, and a SOC analyst reviewing group membership activity. Include labels "T1069.001", "Sysmon Event ID 1", "Windows Security Event 4799", and "Splunk Detection". Use a modern dark navy and blue cybersecurity portfolio theme with clean icons and readable text. Clearly display "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Do not invent real account names, event records, timestamps, hostnames, or detection results.

### Genuine evidence to capture if the lab is implemented later

- Actual process creation event for a local group enumeration command.
- Actual Windows Security group enumeration event, if generated and collected.
- Actual Splunk search results and investigation context.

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

- Understand local permission group discovery.
- Identify Windows group enumeration utilities.
- Analyze process creation telemetry.
- Interpret Windows Security group enumeration events.
- Investigate account and group membership context.
- Develop Splunk detection searches.
- Distinguish authorized administration from suspicious reconnaissance.
- Map candidate behavior to MITRE ATT&CK T1069.001.

**Conclusion:** T1069.001 monitoring helps identify potential local privilege reconnaissance by examining group enumeration commands and Windows Security telemetry. Correlating account discovery, group membership information, and surrounding endpoint activity provides stronger investigative context.
