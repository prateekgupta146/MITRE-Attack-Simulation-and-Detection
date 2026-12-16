# Execution — MITRE ATT&CK Simulation & Detection

## 1. Section Overview

The Execution tactic focuses on techniques adversaries may use to execute commands, scripts, or other instructions within a compromised environment.

In Windows environments, PowerShell and Windows Command Shell are important execution mechanisms because they provide access to system administration functions, scripting capabilities, and operating-system utilities.

From a SOC analyst perspective, monitoring command execution helps identify suspicious activity, investigate process relationships, and detect potentially malicious script execution.

This section documents two Windows execution techniques from the MITRE ATT&CK framework.

---

## 2. Techniques Covered

| No. | MITRE ATT&CK ID | Technique Name | Platform |
|---|---|---|---|
| 1 | T1059.001 | Command and Scripting Interpreter: PowerShell | Windows |
| 2 | T1059.003 | Command and Scripting Interpreter: Windows Command Shell | Windows |

### Technique 1 — T1059.001: PowerShell

PowerShell is a Windows command-line shell and scripting language.

Adversaries may use PowerShell to execute commands, automate activities, and interact with Windows components.

**Detection focus:**
- PowerShell process creation.
- Command-line argument analysis.
- PowerShell Script Block Logging.
- Parent-child process relationships.
- Suspicious encoded or obfuscated command-line patterns.
- Unusual execution context.

MITRE reference: https://attack.mitre.org/techniques/T1059/001/

### Technique 2 — T1059.003: Windows Command Shell

Windows Command Shell provides a command-line interface for executing commands and scripts.

Adversaries may use `cmd.exe` to execute operating-system utilities, automate tasks, and perform other actions.

**Detection focus:**
- Command Prompt process execution.
- Command-line argument analysis.
- Parent-child process relationships.
- Suspicious command chaining.
- Unusual execution context.
- Correlation with other endpoint events.

MITRE reference: https://attack.mitre.org/techniques/T1059/003/

---

## 3. Detection Architecture

The Execution detection workflow uses Windows endpoint telemetry collected through Sysmon and the Splunk Universal Forwarder.

```mermaid
flowchart TD
    A["Windows 11 Endpoint"] --> B["PowerShell / CMD Execution"]
    B --> C["Sysmon Process Creation"]
    B --> D["PowerShell Operational Logging"]
    C --> E["Splunk Universal Forwarder"]
    D --> E
    E --> F["Splunk Enterprise"]
    F --> G["SPL Detection Searches"]
    G --> H["SOC Analyst Investigation"]
    H --> I["MITRE ATT&CK Mapping"]
    I --> J["Document Findings"]
```

This is a logical architecture diagram, not proof of a deployed or tested environment.

---

## 4. Telemetry Sources

| Telemetry Source | Event ID | Purpose |
|---|---:|---|
| Sysmon | 1 | Process creation and command-line context |
| PowerShell Operational | 4104 | Script Block Logging, when enabled |
| PowerShell Operational | 4103 | Module logging, when enabled |
| Windows Security | 4688 | Process creation auditing, when configured |

### Important telemetry considerations

- Sysmon Event ID 1 provides process execution information.
- PowerShell Event ID 4104 can provide script-block content when Script Block Logging is enabled.
- PowerShell Event ID 4103 can provide module logging information when configured.
- Windows Security Event ID 4688 requires appropriate process-creation auditing.
- Event availability depends on logging configuration and collection.

---

## 5. Splunk Detection Overview

The following are illustrative SPL detection templates.

### PowerShell process execution

```spl
index=windows EventCode=1
Image="*\\powershell.exe"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

### PowerShell Script Block Logging

```spl
index=windows EventCode=4104
| table _time host User Message
| sort - _time
```

### Windows Command Shell execution

```spl
index=windows EventCode=1
Image="*\\cmd.exe"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

### Assumptions

These examples assume:

- The Splunk index is named `windows`.
- Sysmon process creation uses `EventCode=1`.
- PowerShell Event ID 4104 is collected where enabled.
- Relevant fields are extracted by the Windows event collection configuration.

Actual index names, sourcetypes, and field mappings must be adapted to the deployment.

These searches identify candidate execution activity, not confirmed malicious behavior.

---

## 6. SOC Analyst Investigation Workflow

1. Identify the PowerShell or CMD process.
2. Review the complete command line.
3. Identify the executing user and endpoint.
4. Examine parent and child process relationships.
5. Review PowerShell script-block events when available.
6. Look for suspicious command patterns or unusual execution context.
7. Correlate with network, registry, file, and authentication telemetry.
8. Assess whether the activity is authorized.
9. Document the investigation and map suspicious behavior to the relevant ATT&CK technique.

```mermaid
flowchart TD
    A["Execution Candidate Event"] --> B["Identify Process"]
    B --> C["Review Command Line"]
    C --> D["Inspect User and Parent Process"]
    D --> E["Review Script or Command Telemetry"]
    E --> F["Correlate Endpoint Events"]
    F --> G{"Suspicious Context?"}
    G -->|Yes| H["Escalate Investigation"]
    G -->|No| I["Document Expected Activity"]
    G -->|Unclear| J["Collect Additional Evidence"]
    H --> K["Map to ATT&CK"]
    I --> L["Close or Monitor"]
    J --> K
```

---

## 7. Potential False Positives

- Authorized PowerShell administration.
- IT support troubleshooting.
- Software installation scripts.
- Windows maintenance tasks.
- Endpoint management applications.
- Developer automation.
- Authorized batch files.
- Security assessment activities.

Analysts should consider user authorization, command-line content, process ancestry, endpoint role, and surrounding telemetry before determining whether an event is suspicious.

---

## 8. Detection Limitations

- Process creation telemetry does not always capture complete script content.
- Script Block Logging requires configuration.
- Some commands may execute through alternative interpreters or APIs.
- Legitimate administration frequently uses PowerShell and CMD.
- Command-line patterns can be modified or obfuscated.
- A single execution event does not establish malicious intent.

---

## 9. Screenshot and Visual Documentation

Suggested screenshot directory:

`screenshots/execution/`

### Visual prompt — Execution Detection Architecture

> Create a professional cybersecurity SOC portfolio infographic titled "MITRE ATT&CK Execution — Windows PowerShell and Command Shell". Show a Windows 11 endpoint with PowerShell and CMD terminal icons, Sysmon Process Creation telemetry, PowerShell Script Block Logging, Splunk Universal Forwarder, Splunk Enterprise SIEM, SPL detection searches, and a SOC analyst investigation workflow. Include readable labels "T1059.001", "T1059.003", "Sysmon Event ID 1", "PowerShell Event ID 4104", and "Splunk SIEM". Use a modern dark navy and blue cybersecurity portfolio theme. Clearly display "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Do not invent actual execution logs, hostnames, usernames, timestamps, or detection results.

Illustrative visuals must not be presented as genuine lab evidence.

---

## 10. Validation Status

| Validation Item | Status |
|---|---|
| MITRE technique references | Documented |
| Technique descriptions | Documented |
| Telemetry sources | Documented |
| SPL detection templates | Illustrative |
| SOC investigation workflow | Documented |
| Actual simulation | Not performed |
| Detection effectiveness | Not validated |
| Genuine screenshots | Not available |

---

## 11. Expected SOC Analyst Learning Outcomes

This section demonstrates how a SOC analyst can:

- Understand Windows command and script execution.
- Investigate PowerShell and CMD process activity.
- Analyze process creation telemetry.
- Understand PowerShell Script Block Logging.
- Investigate parent-child process relationships.
- Develop SPL searches for execution monitoring.
- Correlate execution activity with other endpoint telemetry.
- Map suspicious behavior to MITRE ATT&CK.

**Conclusion:** Execution monitoring is an important part of Windows endpoint threat detection. Combining process creation telemetry, PowerShell logging, and contextual investigation helps SOC analysts identify suspicious command and script execution.
