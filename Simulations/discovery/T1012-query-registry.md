# T1012 — Query Registry

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1012 |
| Technique Name | Query Registry |
| Tactic | Discovery |
| Platform | Windows |
| Primary Telemetry | Sysmon Registry Events and Process Creation |
| SIEM | Splunk Enterprise |
| Reference | https://attack.mitre.org/techniques/T1012/ |

### Description

Query Registry involves accessing the Windows Registry to obtain system, application, configuration, or user-related information.

The Windows Registry stores configuration data used by the operating system and installed applications.

An adversary may query registry keys to discover system information, installed software, security configurations, or other details that could support subsequent activity.

From a SOC analyst perspective, monitoring registry-query activity can help identify suspicious reconnaissance and provide context about processes interacting with important registry locations.

---

## 2. Detection Objective

The objective is to identify potentially unusual registry-query activity on Windows endpoints.

The detection approach focuses on:

- Identifying registry-query utilities and commands.
- Monitoring process creation and command-line arguments.
- Reviewing registry access telemetry when available.
- Identifying processes accessing security- or system-related registry locations.
- Examining user, parent process, and execution context.
- Correlating registry activity with other discovery techniques.
- Mapping candidate behavior to MITRE ATT&CK T1012.

---

## 3. Illustrative Windows Commands

The following are legitimate Windows commands that can query registry information.

| Command | Purpose |
|---|---|
| `reg query` | Queries registry keys and values. |
| `Get-ItemProperty` | Retrieves registry values through PowerShell. |
| `Get-ChildItem` | Lists registry keys when used with a Registry provider path. |

### Example commands

```cmd
:: Query a Windows registry location
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
```

```powershell
# Retrieve Windows version-related registry values
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"

# List available subkeys under a registry path
Get-ChildItem "HKLM:\SOFTWARE\Microsoft"
```

These are benign read-only examples for documentation. They are not claims of executed simulation activity.

---

## 4. Telemetry Collection

### Sysmon Event ID 1 — Process Creation

Sysmon Event ID 1 can identify execution of utilities associated with registry queries.

Relevant processes include:

- `reg.exe`
- `powershell.exe`

| Field | Investigation Purpose |
|---|---|
| Image | Executable path |
| CommandLine | Executed command and arguments |
| User | Executing account |
| ParentImage | Parent process |
| ProcessId | Process identifier |
| Computer | Reporting endpoint |
| UtcTime | Event timestamp |

### Sysmon Event ID 12 — Registry Object Create/Delete

Records registry key creation and deletion activity.

This event is not a general record of registry queries.

### Sysmon Event ID 13 — Registry Value Set

Records registry value modifications.

This is useful for identifying changes, but it does not represent ordinary registry reads.

### Sysmon Event ID 14 — Registry Key/Value Rename

Records registry key and value rename operations.

This event can provide additional registry activity context but is not a general query event.

### Important telemetry distinction

Sysmon Event IDs 12, 13, and 14 focus on registry changes and rename activity. They do not provide comprehensive visibility into registry reads.

Registry-query detection may therefore rely on process creation and command-line telemetry, supplemented by other available endpoint monitoring capabilities.

---

## 5. Splunk Detection Searches

The following SPL searches are illustrative detection templates.

### Query 1 — Detect Reg Query Execution

```spl
index=windows EventCode=1
Image="*\\reg.exe"
CommandLine="*query*"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies process creation involving the Windows Registry query utility.

### Query 2 — Detect PowerShell Registry Queries

```spl
index=windows EventCode=1
Image="*\\powershell.exe"
(
    CommandLine="*Get-ItemProperty*"
    OR CommandLine="*HKLM:*"
    OR CommandLine="*HKCU:*"
)
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies selected PowerShell command lines that may interact with registry locations.

### Query 3 — Review Registry Modification Telemetry

```spl
index=windows EventCode IN (12,13,14)
| table _time host EventCode Image TargetObject User
| sort - _time
```

**Purpose:** Reviews available Sysmon registry creation, modification, and rename events for additional context.

This query does not detect registry reads by itself.

### Query 4 — Summarize Candidate Registry Query Activity

```spl
index=windows EventCode=1
(
    (Image="*\\reg.exe" CommandLine="*query*")
    OR (
        Image="*\\powershell.exe"
        AND (
            CommandLine="*Get-ItemProperty*"
            OR CommandLine="*HKLM:*"
            OR CommandLine="*HKCU:*"
        )
    )
)
| stats count values(CommandLine) as commands values(ParentImage) as parent_processes by host User
| sort - count
```

**Purpose:** Summarizes candidate registry-query activity by endpoint and user.

### Query assumptions

These examples assume:

- The Splunk index is named `windows`.
- Sysmon process creation events use `EventCode=1`.
- Sysmon registry events use EventCode values 12, 13, and 14.
- Fields such as `Image`, `CommandLine`, `User`, `ParentImage`, and `TargetObject` are available.

Actual index names, sourcetypes, and field extraction must be adapted to the deployment.

These searches identify candidate behavior and do not independently establish malicious intent.

---

## 6. SOC Analyst Investigation Procedure

When registry-query activity is identified:

1. Record the event timestamp and affected endpoint.
2. Identify the executable and command-line arguments.
3. Determine the registry path referenced in the command.
4. Identify the executing user.
5. Examine the parent process and process execution context.
6. Determine whether the queried registry location is relevant to system or security configuration.
7. Review available registry modification events for related activity.
8. Correlate the event with other discovery or suspicious endpoint behavior.
9. Document findings and map suspicious activity to T1012.

### Investigation workflow

```mermaid
flowchart TD
    A["T1012 Candidate Event"] --> B["Identify Registry Query Utility"]
    B --> C["Review Command Line"]
    C --> D["Identify Registry Path"]
    D --> E["Identify User and Endpoint"]
    E --> F["Inspect Parent Process"]
    F --> G["Review Related Registry Telemetry"]
    G --> H["Correlate Other Endpoint Activity"]
    H --> I{"Activity Unusual?"}
    I -->|Yes| J["Escalate for Investigation"]
    I -->|No| K["Document Expected Activity"]
    I -->|Unclear| L["Collect Additional Telemetry"]
    J --> M["Map to MITRE T1012"]
    K --> N["Close or Monitor"]
    L --> M
```

---

## 7. Potential False Positives

Registry queries are common during legitimate Windows operations.

Potential false-positive scenarios include:

- Windows operating system components.
- Software installation and troubleshooting.
- Endpoint security applications.
- IT support and system administration.
- Software inventory tools.
- Authorized PowerShell automation.
- Application compatibility checks.
- Configuration management software.

### False-positive assessment

Analysts should consider:

- Whether the executable is legitimate.
- Whether the registry path is commonly accessed by the application.
- Whether the parent process is expected.
- Whether the executing user is authorized.
- Whether the query is part of a scheduled administrative activity.
- Whether related activity indicates unexpected registry modification or execution.

---

## 8. Detection Limitations

- Sysmon Event ID 1 identifies command execution but does not prove the registry query succeeded.
- Sysmon Events 12, 13, and 14 do not provide comprehensive registry-read visibility.
- Some applications query registry values through APIs without launching `reg.exe` or PowerShell.
- Command-line searches may miss obfuscated or alternative query methods.
- Registry paths can be legitimate and frequently accessed by normal applications.
- Registry-query activity alone does not demonstrate malicious intent.

---

## 9. Screenshot and Visual Documentation

Suggested screenshot directory:

`screenshots/discovery/`

### Visual prompt — T1012 Query Registry

> Create a professional cybersecurity SOC documentation infographic for MITRE ATT&CK T1012 — Query Registry. Show a Windows 11 endpoint, a simplified Windows Registry tree with HKLM and HKCU branches, benign registry-query commands using reg query and PowerShell Get-ItemProperty, Sysmon process creation telemetry, registry event monitoring, Splunk SIEM analysis, and a SOC analyst reviewing registry activity. Include readable labels "T1012", "Sysmon Event ID 1", "Registry Events 12/13/14", and "Splunk Detection". Use a modern dark navy and blue cybersecurity portfolio theme. Clearly display "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Do not invent actual hostnames, user accounts, registry findings, timestamps, or detection results.

### Genuine evidence to capture if the lab is implemented later

- Actual process creation event involving `reg.exe` or PowerShell.
- Actual command-line arguments showing a registry query.
- Actual registry telemetry, if generated and collected.
- Actual Splunk search results containing collected events.

Illustrative visuals must not be presented as genuine lab evidence.

---

## 10. Validation Status

| Validation Item | Status |
|---|---|
| MITRE technique reference | Documented |
| Windows command examples | Documented |
| Sysmon telemetry requirements | Documented |
| Registry event distinctions | Documented |
| Splunk detection searches | Illustrative |
| SOC investigation workflow | Documented |
| Actual simulation | Not performed |
| Detection effectiveness | Not validated |
| Genuine screenshots | Not available |

---

## 11. Expected SOC Analyst Learning Outcomes

This technique demonstrates how a SOC analyst can:

- Understand Windows Registry structure and purpose.
- Identify common registry-query utilities.
- Analyze process creation telemetry.
- Interpret Sysmon registry event limitations.
- Review registry paths and command-line arguments.
- Investigate user and parent-process context.
- Develop Splunk detection searches.
- Map candidate behavior to MITRE ATT&CK T1012.

**Conclusion:** Monitoring registry-query commands can help SOC analysts identify potential system reconnaissance. Combining process creation telemetry with available registry and endpoint context improves investigation quality for MITRE ATT&CK T1012.
