# T1083 — File and Directory Discovery

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1083 |
| Technique Name | File and Directory Discovery |
| Tactic | Discovery |
| Platform | Windows |
| Primary Telemetry | Sysmon Process Creation and File System Activity |
| SIEM | Splunk Enterprise |
| Reference | https://attack.mitre.org/techniques/T1083/ |

### Description

File and Directory Discovery involves searching for files and directories on a system to understand the available data and resources.

An adversary may inspect directory structures, identify files of interest, and locate information that could support further activity.

For a SOC analyst, identifying unusual file and directory enumeration is useful for recognizing potential reconnaissance and understanding what resources an account or process may be exploring.

---

## 2. Detection Objective

The objective is to identify suspicious or unusual file and directory discovery activity on Windows endpoints.

The detection approach focuses on:

- Identifying commands commonly used to enumerate files and directories.
- Monitoring process creation and command-line arguments.
- Reviewing the user and parent process associated with enumeration.
- Examining relevant file-system telemetry when available.
- Identifying unusual directory traversal patterns.
- Correlating discovery activity with other suspicious endpoint events.
- Mapping candidate behavior to MITRE ATT&CK T1083.

---

## 3. Illustrative Windows Commands

The following are legitimate Windows commands that can be used to inspect files and directories.

| Command | Purpose |
|---|---|
| `dir` | Lists files and directories. |
| `tree` | Displays a directory structure. |
| `Get-ChildItem` | Retrieves files and directories using PowerShell. |
| `Get-Item` | Retrieves information about a specified file or directory. |
| `where.exe` | Searches for files in directories listed in the PATH environment variable. |

### Example commands

```powershell
# Display files and directories in the current location
Get-ChildItem

# Display directory information
Get-ChildItem -Directory

# Display files in a selected directory
Get-ChildItem -File

# Display a directory structure
tree
```

These are benign examples provided for documentation. They are not claims of executed simulation activity.

---

## 4. Telemetry Collection

### Sysmon Event ID 1 — Process Creation

Sysmon Event ID 1 can capture execution of commands associated with file and directory discovery.

| Field | Investigation Purpose |
|---|---|
| Image | Executable path |
| CommandLine | Executed command and arguments |
| User | Executing account |
| ParentImage | Parent process |
| ProcessId | Process identifier |
| Computer | Reporting endpoint |
| UtcTime | Event timestamp |

Examples of processes that may be relevant include:

- `cmd.exe`
- `powershell.exe`
- `tree.com`
- `where.exe`

### Sysmon Event ID 11 — File Create

Sysmon Event ID 11 records file creation activity.

It may provide additional context when file creation occurs during or after discovery activity. However, it does not record every file or directory listing operation.

### Additional telemetry considerations

- PowerShell Script Block Logging can provide script-content visibility through Windows PowerShell Operational Event ID 4104, when configured.
- Windows Security Object Access auditing may provide file-access context when appropriate auditing and SACLs are configured.
- File-system activity monitoring may help establish which resources were accessed.
- Process creation telemetry alone does not reveal every file or directory inspected.

---

## 5. Splunk Detection Searches

The following SPL searches are illustrative detection templates.

### Query 1 — Detect Directory Listing Commands

```spl
index=windows EventCode=1
(
    (Image="*\\cmd.exe" CommandLine="*dir*")
    OR (Image="*\\powershell.exe" CommandLine="*Get-ChildItem*")
)
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies selected command-line activity associated with directory listing.

### Query 2 — Detect Directory Tree Enumeration

```spl
index=windows EventCode=1
(
    Image="*\\tree.com"
    OR Image="*\\tree.exe"
)
| table _time host User Image CommandLine ParentImage
| sort - _time
```

**Purpose:** Identifies execution of the Windows directory tree utility.

### Query 3 — Detect File Search Activity

```spl
index=windows EventCode=1
Image="*\\where.exe"
| table _time host User Image CommandLine ParentImage
| sort - _time
```

**Purpose:** Identifies execution of `where.exe`, which can be used to search for files in configured search paths.

### Query 4 — Review PowerShell Script Block Activity

```spl
index=windows EventCode=4104
(
    Message="*Get-ChildItem*"
    OR Message="*Get-Item*"
)
| table _time host User Message
| sort - _time
```

**Purpose:** Reviews available PowerShell script-block events containing selected file and directory discovery commands.

**Note:** The exact field names and event representation depend on the PowerShell log input and Splunk field extraction.

### Query 5 — Summarize Candidate File and Directory Discovery

```spl
index=windows EventCode=1
(
    (Image="*\\cmd.exe" CommandLine="*dir*")
    OR (Image="*\\powershell.exe" CommandLine="*Get-ChildItem*")
    OR (Image="*\\powershell.exe" CommandLine="*Get-Item*")
    OR (Image="*\\tree.com")
    OR (Image="*\\where.exe")
)
| stats count values(CommandLine) as commands values(ParentImage) as parent_processes by host User
| sort - count
```

**Purpose:** Summarizes candidate discovery activity by endpoint and user.

### Query assumptions

These examples assume:

- The Splunk index is named `windows`.
- Sysmon process creation events use `EventCode=1`.
- PowerShell Script Block Logging events use `EventCode=4104`.
- Relevant fields such as `Image`, `CommandLine`, `User`, `ParentImage`, and `Message` are extracted.

Actual field names, index names, sourcetypes, and event normalization must be adapted to the deployment.

These searches identify candidate activity. They do not independently establish malicious intent.

---

## 6. SOC Analyst Investigation Procedure

When file and directory discovery activity is identified:

1. Record the event timestamp and affected endpoint.
2. Identify the executing user and process.
3. Review the command-line arguments.
4. Examine the parent process and process execution context.
5. Determine which directory or file paths appear in the available telemetry.
6. Check whether the activity is consistent with normal user or administrative behavior.
7. Review available PowerShell script-block and file-access telemetry.
8. Correlate the activity with other discovery or suspicious endpoint events.
9. Document findings and map suspicious behavior to T1083.

### Investigation workflow

```mermaid
flowchart TD
    A["T1083 Candidate Event"] --> B["Identify Discovery Command"]
    B --> C["Review Command Line"]
    C --> D["Identify User and Endpoint"]
    D --> E["Inspect Parent Process"]
    E --> F["Review Available File-System Telemetry"]
    F --> G["Correlate Related Endpoint Activity"]
    G --> H{"Activity Unusual?"}
    H -->|Yes| I["Escalate for Investigation"]
    H -->|No| J["Document Expected Activity"]
    H -->|Unclear| K["Collect Additional Telemetry"]
    I --> L["Map to MITRE T1083"]
    J --> M["Close or Monitor"]
    K --> L
```

---

## 7. Potential False Positives

File and directory enumeration is common during legitimate system usage.

Potential false-positive scenarios include:

- Users browsing their own directories.
- IT support troubleshooting.
- System administrators inspecting file structures.
- Antivirus and endpoint security scans.
- Backup and inventory applications.
- Software installation and update processes.
- Authorized scripts performing file inventory.
- Developers searching project directories.

### False-positive assessment

Analysts should consider:

- Whether the user normally accesses the inspected directories.
- Whether the executable and parent process are expected.
- Whether the command was launched interactively or by an authorized script.
- Whether the activity occurred during a scheduled maintenance task.
- Whether unusual access is followed by suspicious file collection or transfer activity.

---

## 8. Detection Limitations

- Sysmon Event ID 1 captures process creation, not every file enumeration operation.
- Sysmon Event ID 11 records file creation, not directory listing.
- PowerShell Event ID 4104 requires appropriate logging configuration.
- Windows file-access auditing requires suitable audit policy and object-level auditing configuration.
- Some applications enumerate files through APIs without using obvious command-line utilities.
- Command-line searches can generate false positives and may miss alternative discovery methods.
- A file or directory listing operation alone does not demonstrate malicious behavior.

---

## 9. Screenshot and Visual Documentation

Suggested screenshot directory:

`screenshots/discovery/`

### Visual prompt — T1083 File and Directory Discovery

> Create a professional cybersecurity SOC documentation infographic for MITRE ATT&CK T1083 — File and Directory Discovery. Show a Windows 11 endpoint with a directory tree, file and folder icons, benign enumeration commands such as dir, tree, and Get-ChildItem, Sysmon Process Creation telemetry, PowerShell logging, Splunk SIEM detection, and a SOC analyst investigating unusual file discovery. Include readable labels "T1083", "Sysmon Event ID 1", "PowerShell Event ID 4104", and "Splunk Detection". Use a modern dark navy and blue cybersecurity portfolio design. Clearly display "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Do not invent actual hostnames, usernames, file paths, timestamps, or detection results.

### Genuine evidence to capture if the lab is implemented later

- Actual process creation event showing a file or directory discovery command.
- Actual PowerShell Event ID 4104, if script-block logging is configured.
- Actual file-access telemetry, if object access auditing is configured.
- Actual Splunk search results containing collected events.

Illustrative visuals must not be presented as genuine lab evidence.

---

## 10. Validation Status

| Validation Item | Status |
|---|---|
| MITRE technique reference | Documented |
| Windows command examples | Documented |
| Sysmon telemetry requirements | Documented |
| PowerShell logging reference | Documented |
| Splunk detection searches | Illustrative |
| SOC investigation workflow | Documented |
| Actual simulation | Not performed |
| Detection effectiveness | Not validated |
| Genuine screenshots | Not available |

---

## 11. Expected SOC Analyst Learning Outcomes

This technique demonstrates how a SOC analyst can:

- Understand Windows file and directory discovery.
- Identify common enumeration utilities.
- Analyze Sysmon process creation telemetry.
- Understand PowerShell script-block logging.
- Examine available file-system activity.
- Investigate parent processes and user context.
- Develop Splunk searches for candidate discovery behavior.
- Map suspicious activity to MITRE ATT&CK T1083.

**Conclusion:** Monitoring file and directory discovery can help SOC analysts identify potential reconnaissance of endpoint resources. Combining process execution, PowerShell logging, and available file-access telemetry provides stronger investigative context for T1083.
