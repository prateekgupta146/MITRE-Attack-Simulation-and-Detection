# T1518.001 — Security Software Discovery

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1518.001 |
| Technique Name | Security Software Discovery |
| Tactic | Discovery |
| Platform | Windows |
| Primary Telemetry | Sysmon Process Creation and Windows Security Telemetry |
| SIEM | Splunk Enterprise |
| Reference | https://attack.mitre.org/techniques/T1518/001/ |

### Description

Security Software Discovery involves identifying security products and defensive tools installed or running on a system.

An adversary may inspect antivirus software, endpoint detection and response (EDR) products, firewalls, and other security applications to understand the target environment.

For a SOC analyst, identifying unusual security-software discovery activity can help detect reconnaissance that may precede attempts to evade defensive monitoring.

---

## 2. Detection Objective

The objective is to identify processes and commands used to discover installed or running security software.

The detection approach focuses on:

- Identifying commands used to enumerate installed applications and security products.
- Monitoring process creation and command-line arguments.
- Reviewing PowerShell execution telemetry.
- Identifying access to Windows Security Center information.
- Examining user and parent-process context.
- Correlating security-software discovery with suspicious follow-on activity.
- Mapping candidate behavior to MITRE ATT&CK T1518.001.

---

## 3. Illustrative Windows Commands

The following are legitimate Windows commands that can retrieve software and security-product information.

| Command | Purpose |
|---|---|
| `Get-MpComputerStatus` | Retrieves Microsoft Defender status information. |
| `Get-CimInstance Win32_Product` | Queries Windows Installer product information. |
| `Get-Service` | Retrieves information about Windows services. |
| `Get-Process` | Retrieves information about running processes. |
| `Get-MpPreference` | Retrieves Microsoft Defender preference information. |

### Example commands

```powershell
# Retrieve Microsoft Defender status
Get-MpComputerStatus

# Retrieve running processes
Get-Process

# Retrieve services associated with Defender
Get-Service -Name "*Defend*"

# Retrieve Microsoft Defender configuration information
Get-MpPreference |
    Select-Object DisableRealtimeMonitoring, MAPSReporting
```

**Important:** `Get-CimInstance Win32_Product` is included as a reference to a common software-inventory query, but it can trigger Windows Installer consistency checks. It is not recommended as a routine inventory method. Safer alternatives include querying installed-software registry locations or using approved inventory tools.

These are benign documentation examples. They are not claims of executed simulation activity.

---

## 4. Telemetry Collection

### Sysmon Event ID 1 — Process Creation

Sysmon Event ID 1 can identify execution of commands associated with security-software discovery.

Relevant processes include:

- `powershell.exe`
- `cmd.exe`
- `sc.exe`
- `tasklist.exe`
- `wmic.exe`

| Field | Investigation Purpose |
|---|---|
| Image | Executable path |
| CommandLine | Executed command and arguments |
| User | Executing account |
| ParentImage | Parent process |
| ProcessId | Process identifier |
| Computer | Reporting endpoint |
| UtcTime | Event timestamp |

### Sysmon Event ID 7 — Image Loaded

Sysmon Event ID 7 records image or module loading activity when image-load monitoring is configured.

It may provide supporting context about loaded modules, but it does not independently identify every security product installed on a system.

### Windows Security and Defender Telemetry

Windows Defender and Windows Security-related logs may provide information about security-product status and detection activity.

Relevant sources include:

- Microsoft-Windows-Windows Defender/Operational
- Windows Security Center information, where available
- Windows service information
- Endpoint security product management logs

### Important telemetry distinction

Process creation records show that an enumeration command was executed. They do not necessarily reveal the complete list of security products discovered.

Security-product status logs and endpoint inventory telemetry can provide additional context.

---

## 5. Splunk Detection Searches

The following SPL searches are illustrative detection templates.

### Query 1 — Detect Defender Status Discovery

```spl
index=windows EventCode=1
Image="*\\powershell.exe"
CommandLine="*Get-MpComputerStatus*"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies PowerShell process creation containing a Microsoft Defender status query.

### Query 2 — Detect Security-Related Process Enumeration

```spl
index=windows EventCode=1
(
    (Image="*\\tasklist.exe")
    OR (Image="*\\sc.exe")
    OR (Image="*\\wmic.exe")
)
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies selected process and service enumeration utilities.

This is a broad search. These utilities have many legitimate uses, so the command-line arguments and surrounding context must be reviewed.

### Query 3 — Detect Defender Preference Queries

```spl
index=windows EventCode=1
Image="*\\powershell.exe"
CommandLine="*Get-MpPreference*"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies PowerShell commands querying Microsoft Defender preferences.

### Query 4 — Review Defender Operational Events

```spl
index=windows
sourcetype="WinEventLog:Microsoft-Windows-Windows Defender/Operational"
| table _time host EventCode Message
| sort - _time
```

**Purpose:** Reviews available Defender operational events for additional security-product context.

The exact sourcetype and event fields depend on the Windows event collection configuration.

### Query 5 — Summarize Candidate Security Software Discovery

```spl
index=windows EventCode=1
(
    (Image="*\\powershell.exe" CommandLine="*Get-MpComputerStatus*")
    OR (Image="*\\powershell.exe" CommandLine="*Get-MpPreference*")
    OR (Image="*\\tasklist.exe")
    OR (Image="*\\sc.exe")
    OR (Image="*\\wmic.exe")
)
| stats count values(CommandLine) as commands values(ParentImage) as parent_processes by host User
| sort - count
```

**Purpose:** Summarizes candidate security-software discovery activity by endpoint and user.

### Query assumptions

These examples assume:

- The Splunk index is named `windows`.
- Sysmon process creation events use `EventCode=1`.
- Relevant fields such as `Image`, `CommandLine`, `User`, and `ParentImage` are extracted.
- Defender operational events are collected where applicable.

Actual index names, sourcetypes, and field extraction must be adapted to the deployment.

These searches identify candidate behavior and do not independently establish malicious intent.

---

## 6. SOC Analyst Investigation Procedure

When security-software discovery activity is identified:

1. Record the event timestamp and affected endpoint.
2. Identify the executable and command-line arguments.
3. Determine which security product or configuration is being queried.
4. Identify the executing user.
5. Examine the parent process and process execution context.
6. Determine whether the activity is consistent with approved administration.
7. Review available Defender or endpoint-security telemetry.
8. Correlate the activity with suspicious process, registry, or defense-evasion events.
9. Document findings and map suspicious behavior to T1518.001.

### Investigation workflow

```mermaid
flowchart TD
    A["T1518.001 Candidate Event"] --> B["Identify Enumeration Command"]
    B --> C["Review Command Line"]
    C --> D["Identify Security Product"]
    D --> E["Identify User and Endpoint"]
    E --> F["Inspect Parent Process"]
    F --> G["Review Defender and EDR Telemetry"]
    G --> H["Correlate Related Endpoint Activity"]
    H --> I{"Activity Unusual?"}
    I -->|Yes| J["Escalate for Investigation"]
    I -->|No| K["Document Expected Activity"]
    I -->|Unclear| L["Collect Additional Telemetry"]
    J --> M["Map to MITRE T1518.001"]
    K --> N["Close or Monitor"]
    L --> M
```

---

## 7. Potential False Positives

Security-software enumeration is common in legitimate system administration and security operations.

Potential false-positive scenarios include:

- Antivirus health checks.
- EDR inventory collection.
- IT asset management.
- Endpoint compliance assessments.
- Security configuration audits.
- IT support troubleshooting.
- Authorized vulnerability assessments.
- Software inventory scripts.

### False-positive assessment

Analysts should consider:

- Whether the user is authorized to inspect security configuration.
- Whether the process belongs to approved endpoint-management software.
- Whether the parent process is expected.
- Whether the command runs on a known administrative endpoint.
- Whether the activity is followed by suspicious defense-evasion behavior.
- Whether the activity is unusual for the account or endpoint.

---

## 8. Detection Limitations

- Sysmon Event ID 1 records command execution, not necessarily the results of enumeration.
- Sysmon Event ID 7 provides module-load context, not comprehensive software inventory.
- Some applications discover security products through Windows APIs without launching recognizable commands.
- Security-product information may be available only through vendor-specific telemetry.
- Broad process and service enumeration searches can generate false positives.
- Defender-specific commands may not be available on systems using other security products.
- Security-software discovery alone does not establish malicious intent.

---

## 9. Screenshot and Visual Documentation

Suggested screenshot directory:

`screenshots/discovery/`

### Visual prompt — T1518.001 Security Software Discovery

> Create a professional cybersecurity SOC documentation infographic for MITRE ATT&CK T1518.001 — Security Software Discovery. Show a Windows 11 endpoint with conceptual antivirus, endpoint detection and response, firewall, and security-monitoring icons. Illustrate benign security inventory commands such as Get-MpComputerStatus, Get-MpPreference, Get-Process, and Get-Service. Show Sysmon Process Creation telemetry flowing into Splunk SIEM, with a SOC analyst reviewing security-software enumeration. Include readable labels "T1518.001", "Sysmon Event ID 1", "Security Software Inventory", and "Splunk Detection". Use a modern dark navy and blue cybersecurity portfolio theme. Clearly display "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Do not invent actual installed products, hostnames, usernames, timestamps, or detection results.

### Genuine evidence to capture if the lab is implemented later

- Actual process creation event involving a security-software discovery command.
- Actual command-line arguments.
- Actual Defender or endpoint-security telemetry, if collected.
- Actual Splunk search results containing collected events.

Illustrative visuals must not be presented as genuine lab evidence.

---

## 10. Validation Status

| Validation Item | Status |
|---|---|
| MITRE technique reference | Documented |
| Windows command examples | Documented |
| Sysmon telemetry requirements | Documented |
| Defender telemetry references | Documented |
| Splunk detection searches | Illustrative |
| SOC investigation workflow | Documented |
| Actual simulation | Not performed |
| Detection effectiveness | Not validated |
| Genuine screenshots | Not available |

---

## 11. Expected SOC Analyst Learning Outcomes

This technique demonstrates how a SOC analyst can:

- Understand security-software discovery.
- Identify common security-product enumeration commands.
- Analyze Sysmon process creation telemetry.
- Review Defender and endpoint-security information.
- Investigate command-line and parent-process context.
- Correlate discovery activity with potential defense evasion.
- Develop Splunk searches for candidate reconnaissance.
- Map suspicious behavior to MITRE ATT&CK T1518.001.

**Conclusion:** Monitoring security-software discovery can help SOC analysts identify potential reconnaissance involving defensive tools. Combining process execution, endpoint-security logs, and behavioral context provides a stronger foundation for investigating T1518.001.
