# T1059.001 — PowerShell

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1059.001 |
| Technique | Command and Scripting Interpreter: PowerShell |
| Tactic | Execution |
| Platform | Windows |
| Data Source | Process, Command Execution, PowerShell Logs |
| Primary Tool | Splunk Enterprise |
| Endpoint Telemetry | Sysmon |
| Additional Telemetry | PowerShell Operational Logs |
| Detection Language | SPL |

**MITRE ATT&CK Reference:** https://attack.mitre.org/techniques/T1059/001/

## 2. Description

PowerShell is a command-line shell and scripting language included in Windows environments.

It supports administrative operations, system automation, and interaction with Windows components.

Adversaries may abuse PowerShell to execute commands, automate malicious activity, and interact with endpoint resources.

From a SOC analyst perspective, PowerShell activity requires contextual monitoring because both legitimate administrators and adversaries use it.

The objective of this detection use case is to identify potentially suspicious PowerShell execution through endpoint process telemetry and PowerShell logging.

## 3. Detection Objectives

The detection strategy focuses on:

1. Identifying PowerShell process creation.
2. Reviewing command-line arguments.
3. Identifying unusual parent-child process relationships.
4. Monitoring encoded or obfuscated command-line patterns.
5. Reviewing PowerShell Script Block Logging.
6. Correlating execution events with other endpoint activity.
7. Documenting suspicious activity for further investigation.

## 4. Attack Simulation Concept

This use case represents controlled PowerShell execution in a Windows endpoint environment.

The conceptual workflow is:

```mermaid
flowchart TD
    A["Windows 11 Endpoint"] --> B["PowerShell Execution"]
    B --> C["Sysmon Process Creation Event"]
    B --> D["PowerShell Operational Logging"]
    C --> E["Splunk Universal Forwarder"]
    D --> E
    E --> F["Splunk Enterprise"]
    F --> G["SPL Detection"]
    G --> H["SOC Investigation"]
    H --> I["MITRE ATT&CK T1059.001"]
```

This diagram describes the intended telemetry flow. It does not establish that a simulation was executed.

## 5. Safe PowerShell Execution Examples

The following commands are benign examples for illustrating ordinary PowerShell activity. They are not destructive and do not establish that any event was generated or collected.

### Example 1 — Identify the current user

```powershell
whoami
```

**Purpose:** Displays the current Windows user identity.

### Example 2 — Display operating-system information

```powershell
Get-ComputerInfo | Select-Object WindowsProductName, WindowsVersion, OsArchitecture
```

**Purpose:** Retrieves basic operating-system information.

### Example 3 — List running processes

```powershell
Get-Process | Select-Object -First 10 ProcessName, Id
```

**Purpose:** Displays a sample of running processes.

### Example 4 — Display network configuration

```powershell
Get-NetIPConfiguration
```

**Purpose:** Displays network adapter and IP configuration information.

These examples demonstrate normal administrative commands. Their execution is not automatically suspicious.

## 6. Windows Telemetry Sources

### 6.1 Sysmon Event ID 1 — Process Creation

Sysmon Event ID 1 records process creation information.

Useful fields may include:

| Field | Investigation Purpose |
|---|---|
| Image | Executable path |
| CommandLine | Command-line arguments |
| ParentImage | Parent executable |
| ParentCommandLine | Parent process arguments |
| User | Executing account |
| ProcessId | Process identifier |
| ParentProcessId | Parent process identifier |
| Computer | Endpoint identifier |
| UtcTime | Event timestamp |

The actual available fields depend on the Sysmon configuration and Splunk field extraction.

### 6.2 PowerShell Event ID 4104 — Script Block Logging

PowerShell Script Block Logging can record script-block content in the PowerShell Operational event log.

Relevant information may include:

- Script-block content.
- Script-block identifiers.
- Execution context.
- Event timestamp.
- Associated endpoint.

Script Block Logging must be enabled and the relevant event channel must be collected.

### 6.3 PowerShell Event ID 4103 — Module Logging

PowerShell Module Logging can provide information about PowerShell module activity when configured.

It can provide additional context during an investigation, but it should not be assumed to capture every PowerShell action.

## 7. Splunk Detection Queries

The following SPL searches are illustrative detection templates.

**Assumptions:**
- The Splunk index is named `windows`.
- Sysmon process creation events are normalized using `EventCode=1`.
- PowerShell Operational logs use `EventCode=4104` or an equivalent extracted field.
- The required Windows event channels are being collected.

### 7.1 Detect PowerShell Process Creation

```spl
index=windows EventCode=1
Image="*\\powershell.exe"
| table _time host User Image CommandLine ParentImage ProcessId ParentProcessId
| sort - _time
```

**Detection objective:** Identify PowerShell process execution and review its command-line context.

### 7.2 Detect PowerShell Core Execution

```spl
index=windows EventCode=1
Image="*\\pwsh.exe"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Detection objective:** Identify PowerShell 7 executable activity, where present.

### 7.3 Identify Potentially Suspicious Command-Line Patterns

```spl
index=windows EventCode=1
(Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| where match(
    lower(CommandLine),
    "(-enc|-encodedcommand|-windowstyle hidden|-executionpolicy bypass)"
)
| table _time host User Image CommandLine ParentImage
| sort - _time
```

**Detection objective:** Surface selected command-line patterns for investigation.

**Important:** These patterns are not proof of malicious activity. Legitimate scripts and administrative tools may use similar arguments.

### 7.4 Detect PowerShell Script Block Events

```spl
index=windows EventCode=4104
| table _time host User Message
| sort - _time
```

**Detection objective:** Review collected PowerShell Script Block Logging events.

### 7.5 Correlate PowerShell Execution With Script Block Events

```spl
index=windows (EventCode=1 OR EventCode=4104)
| eval event_type=case(
    EventCode=1, "Process Creation",
    EventCode=4104, "PowerShell Script Block"
)
| table _time host event_type User Image CommandLine Message
| sort 0 _time
```

**Detection objective:** Review process creation and script-block telemetry together.

This search provides a combined event view. It does not perform a guaranteed one-to-one correlation between process IDs and script-block events.

## 8. SOC Analyst Investigation Procedure

When a PowerShell alert or suspicious event is identified, the analyst should follow a structured investigation process.

### Step 1 — Identify the Endpoint

Record the hostname, timestamp, and associated user account.

### Step 2 — Review the Executable

Confirm whether the process is `powershell.exe` or `pwsh.exe`.

Review its executable path and surrounding process activity.

### Step 3 — Analyze the Command Line

Review command-line arguments for:

- Unusual encoded commands.
- Hidden-window options.
- Unexpected execution-policy arguments.
- Unusual script locations.
- Suspicious command combinations.

Do not treat any single argument as conclusive evidence.

### Step 4 — Inspect Parent Process

Review the parent process and determine whether the PowerShell process originated from an expected application or an unusual execution chain.

### Step 5 — Review Script Block Logging

If Event ID 4104 is available, examine the script content and associated execution context.

### Step 6 — Correlate Additional Telemetry

Review related:

- Network connection events.
- File creation events.
- Registry modifications.
- Authentication activity.
- Other process creation events.

### Step 7 — Assess the Activity

Determine whether the activity is expected, suspicious, or inconclusive based on the collected evidence.

### Step 8 — Document Findings

Record the evidence, investigation timeline, assessment, and recommended action.

## 9. Investigation Workflow Diagram

```mermaid
flowchart TD
    A["PowerShell Event Identified"] --> B["Review Endpoint and User"]
    B --> C["Analyze Command Line"]
    C --> D["Inspect Parent Process"]
    D --> E["Review Event ID 4104"]
    E --> F["Correlate Additional Telemetry"]
    F --> G{"Suspicious Evidence?"}
    G -->|Yes| H["Escalate for Incident Investigation"]
    G -->|No| I["Document Legitimate Activity"]
    G -->|Inconclusive| J["Collect Additional Evidence"]
    H --> K["Map to MITRE ATT&CK"]
    I --> L["Close or Continue Monitoring"]
    J --> K
```

## 10. Potential False Positives

PowerShell is widely used for legitimate administration.

Potential false positives include:

- System administration scripts.
- IT support operations.
- Software installation and configuration.
- Endpoint management solutions.
- Developer automation.
- Scheduled maintenance tasks.
- Security testing and authorized assessments.

Analysts should validate the user, endpoint, command, process ancestry, and surrounding activity before escalating an alert.

## 11. Detection Limitations

- Sysmon Event ID 1 records process creation, not the complete script content.
- Event ID 4104 depends on Script Block Logging configuration.
- Some PowerShell activity may occur within an existing process.
- Command-line arguments can be incomplete or misleading.
- Obfuscation can reduce the effectiveness of simple string matching.
- Legitimate administrative activity may resemble suspicious execution.
- Logging gaps can prevent complete reconstruction of an execution sequence.

## 12. Screenshot Documentation

Suggested directory:

`screenshots/execution/`

### Screenshot 1 — PowerShell Process Creation Detection

**Illustrative visual prompt:**

> Create a realistic-looking but clearly illustrative Splunk SIEM dashboard for a cybersecurity portfolio titled "PowerShell Process Creation Monitoring — T1059.001". Show a search panel with an example SPL query filtering Sysmon Event ID 1 for powershell.exe. Include clearly labeled example columns: timestamp, host, user, Image, CommandLine, ParentImage, and ProcessId. Use fictional placeholder data only. Add a visible banner stating "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Use a professional dark navy SOC dashboard design. Do not claim that the events were actually generated or collected.

### Screenshot 2 — PowerShell Script Block Logging

**Illustrative visual prompt:**

> Create an educational cybersecurity infographic showing Windows PowerShell Script Block Logging, Event ID 4104, flowing into Splunk Enterprise through the Splunk Universal Forwarder. Include example labels for script content, event timestamp, host, and user. Clearly mark the image "ILLUSTRATIVE MOCKUP — NOT ACTUAL EVENT EVIDENCE". Use a clean professional SOC analyst portfolio style.

### Screenshot 3 — SOC Investigation Workflow

**Illustrative visual prompt:**

> Create a professional SOC analyst investigation flowchart for MITRE ATT&CK T1059.001. Include event identification, command-line analysis, parent-process inspection, Event ID 4104 review, telemetry correlation, evidence assessment, and incident documentation. Use a cybersecurity-themed visual design and clearly label it "ILLUSTRATIVE WORKFLOW".

**Note:** These prompts are for illustrative visuals. Genuine evidence screenshots must only be added when actual lab evidence is available.

## 13. Validation Status

| Validation Item | Status |
|---|---|
| MITRE ATT&CK mapping | Documented |
| Safe PowerShell examples | Provided |
| Sysmon telemetry mapping | Documented |
| PowerShell logging references | Documented |
| SPL detection templates | Provided |
| SOC investigation workflow | Documented |
| Actual simulation execution | Not performed |
| Detection effectiveness testing | Not validated |
| Genuine event screenshots | Not available |

## 14. Expected SOC Analyst Skills

This use case demonstrates knowledge of:

- Windows PowerShell monitoring.
- Endpoint process analysis.
- Sysmon Event ID 1 investigation.
- PowerShell Script Block Logging.
- Splunk SIEM searches.
- SPL detection engineering.
- Parent-child process analysis.
- False-positive assessment.
- MITRE ATT&CK technique mapping.
- SOC investigation documentation.

## 15. Conclusion

PowerShell monitoring is an important part of Windows endpoint threat detection.

By analyzing process creation events, command-line arguments, parent-child relationships, and PowerShell Script Block Logging, SOC analysts can investigate potentially suspicious script execution.

This use case demonstrates a structured detection approach for **MITRE ATT&CK T1059.001 — Command and Scripting Interpreter: PowerShell**.
