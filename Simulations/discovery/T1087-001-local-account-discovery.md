# T1087.001 — Account Discovery: Local Account

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1087.001 |
| Technique Name | Account Discovery: Local Account |
| Tactic | Discovery |
| Platform | Windows |
| Primary Telemetry | Sysmon Process Creation and Windows Security Logs |
| SIEM | Splunk Enterprise |
| Reference | https://attack.mitre.org/techniques/T1087/001/ |

### Description

Account Discovery involves identifying accounts configured on a system.

The Local Account sub-technique focuses on discovering user accounts associated with a local Windows computer.

An adversary may enumerate local accounts to understand the available identities, identify privileged users, and gather information about the system's security environment.

For SOC analysts, monitoring account-enumeration activity can help identify reconnaissance and potential preparation for further actions.

---

## 2. Detection Objective

The objective is to identify commands and activities associated with local account discovery.

The detection approach focuses on:

- Identifying local account enumeration utilities.
- Monitoring process creation events.
- Reviewing command-line arguments.
- Examining the executing user and parent process.
- Reviewing relevant Windows Security events.
- Correlating account discovery with other suspicious activity.
- Mapping candidate behavior to MITRE ATT&CK T1087.001.

---

## 3. Illustrative Windows Commands

The following are legitimate Windows administrative utilities that can display local account information.

| Command | Purpose |
|---|---|
| `net user` | Displays local user accounts. |
| `net user username` | Displays information about a specified local account. |
| `Get-LocalUser` | Retrieves local user account information through PowerShell. |
| `Get-CimInstance Win32_UserAccount` | Retrieves account information through Windows CIM. |

These examples are included for detection documentation. They are not claims of executed simulations.

---

## 4. Telemetry Collection

### Sysmon Event ID 1 — Process Creation

Sysmon Event ID 1 can record the execution of account-enumeration commands.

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

Windows Security auditing can provide additional context about account-related activity.

Relevant events may include:

| Event ID | Description | Investigation Relevance |
|---|---|---|
| 4798 | A user's local group membership was enumerated | May provide account enumeration context |
| 4799 | A security-enabled local group membership was enumerated | May provide group enumeration context |
| 4732 | A member was added to a security-enabled local group | Useful for investigating subsequent account or privilege changes |
| 4733 | A member was removed from a security-enabled local group | Useful for account and group change investigations |

**Important:** Events 4798 and 4799 concern group membership enumeration. They are not guaranteed records of every `net user` or `Get-LocalUser` command. Event availability depends on Windows auditing configuration and the activity performed.

---

## 5. Splunk Detection Searches

### Query 1 — Detect Net User Execution

```spl id="v5k9na"
index=windows EventCode=1 Image="*\\net.exe" CommandLine="*user*"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies `net.exe` process events with command lines containing `user`.

### Query 2 — Detect PowerShell Local Account Discovery

```spl id="c8m3pt"
index=windows EventCode=1
Image="*\\powershell.exe"
(
    CommandLine="*Get-LocalUser*"
    OR CommandLine="*Win32_UserAccount*"
)
| table _time host User Image CommandLine ParentImage
| sort - _time
```

**Purpose:** Identifies selected PowerShell commands associated with local account enumeration.

### Query 3 — Review Local Group Membership Enumeration Events

```spl id="k2r6wb"
index=windows EventCode IN (4798,4799)
| table _time host SubjectUserName SubjectDomainName TargetUserName TargetDomainName EventCode
| sort - _time
```

**Purpose:** Reviews Windows Security events associated with local group membership enumeration.

The exact field names depend on the Windows event input and Splunk field extraction.

### Query 4 — Summarize Account Discovery Candidates

```spl id="p7j4xc"
index=windows EventCode=1
(
    (Image="*\\net.exe" CommandLine="*user*")
    OR (
        Image="*\\powershell.exe"
        AND (
            CommandLine="*Get-LocalUser*"
            OR CommandLine="*Win32_UserAccount*"
        )
    )
)
| stats count values(CommandLine) as commands values(ParentImage) as parent_processes by host User
| sort - count
```

**Purpose:** Groups account-enumeration process events by endpoint and executing user.

**Query assumptions:** These examples assume a `windows` index, `EventCode=1` for Sysmon process creation, Windows Security events normalized into the same index, and the listed field names. In a real Splunk environment, use the correct index, sourcetype, and extracted fields for each event source.

These searches identify candidate behavior, not confirmed malicious activity.

---

## 6. SOC Analyst Investigation Procedure

When local account discovery is identified:

1. Record the event timestamp and affected endpoint.
2. Identify the executing user.
3. Review the executable path and command-line arguments.
4. Examine the parent process.
5. Determine whether the activity originated from authorized administrative software.
6. Review relevant Windows Security events.
7. Examine whether other account or group-related activity occurred.
8. Correlate the activity with additional Discovery events.
9. Document the investigation and map suspicious behavior to T1087.001.

### Investigation workflow

```mermaid id="h7w2qd"
flowchart TD
    A["T1087.001 Candidate Event"] --> B["Identify Account Enumeration Command"]
    B --> C["Review Command Line"]
    C --> D["Identify User and Endpoint"]
    D --> E["Inspect Parent Process"]
    E --> F["Review Windows Security Logs"]
    F --> G["Correlate Account-Related Activity"]
    G --> H{"Unexpected Context?"}
    H -->|Yes| I["Escalate for Investigation"]
    H -->|No| J["Document Expected Activity"]
    H -->|Unclear| K["Collect Additional Telemetry"]
    I --> L["Map to MITRE T1087.001"]
    J --> M["Close or Monitor"]
    K --> L
```

---

## 7. Potential False Positives

Local account enumeration is a normal administrative activity.

Potential false-positive scenarios include:

- IT support and troubleshooting.
- Local account inventory collection.
- Endpoint management software.
- Authorized security assessments.
- User account audits.
- Administrative PowerShell scripts.
- System configuration checks.

### False-positive assessment

Analysts should examine:

- Whether the executing user is authorized to inspect local accounts.
- Whether the parent process is associated with trusted administrative software.
- Whether the activity occurred during scheduled maintenance.
- Whether multiple account-enumeration commands were executed.
- Whether unexpected account or group changes followed the activity.

---

## 8. Detection Limitations

- Sysmon Event ID 1 records command execution, not the complete account information returned.
- Windows Security events depend on the relevant audit policies and event generation conditions.
- Events 4798 and 4799 are not comprehensive records of every local account enumeration method.
- PowerShell logging depends on the configured logging policy.
- Some enumeration methods may use APIs or tools not covered by the example queries.
- Account discovery activity alone does not prove compromise.

---

## 9. Screenshot and Visual Documentation

Suggested screenshot directory:

`screenshots/discovery/`

### Visual prompt — T1087.001 Local Account Discovery

> Create a professional cybersecurity SOC documentation infographic for MITRE ATT&CK T1087.001 — Account Discovery: Local Account. Illustrate a Windows 11 endpoint, local account enumeration utilities, Sysmon process creation telemetry, Windows Security auditing, Splunk SIEM analysis, and a SOC analyst investigating account-related activity. Include the labels "T1087.001", "Sysmon Event ID 1", "Windows Security Logs", and "Splunk Detection". Use a modern dark navy and blue cybersecurity portfolio theme with readable text and clear icons. Clearly display "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Do not invent account names, real event records, timestamps, hostnames, or detection results.

### Genuine evidence to capture if the lab is implemented later

- Actual process creation event associated with an account-enumeration command.
- Actual Windows Security event, if generated and collected.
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

- Understand local account discovery behavior.
- Identify Windows account-enumeration utilities.
- Analyze Sysmon process creation events.
- Interpret relevant Windows Security events.
- Investigate user and parent-process context.
- Develop Splunk searches for account discovery.
- Recognize legitimate account administration.
- Map candidate behavior to MITRE ATT&CK T1087.001.

**Conclusion:** T1087.001 monitoring helps identify potential local account reconnaissance through process telemetry and Windows Security auditing. Effective investigation requires understanding the account context, auditing configuration, and surrounding endpoint activity.
