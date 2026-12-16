# Defense Evasion

## 1. Overview

The Defense Evasion section documents selected MITRE ATT&CK techniques associated with activities that adversaries may use to avoid detection, reduce visibility, or interfere with security monitoring.

This section focuses on the **SOC analyst's defensive perspective**: understanding relevant telemetry, identifying suspicious patterns, investigating process activity, preserving evidence, and developing detection logic.

The documentation uses Windows 11, Sysmon, PowerShell logging, Windows Event Logs, Splunk, and MITRE ATT&CK as its reference technology stack.

> **Important:** This repository provides defensive analysis and illustrative detection content. It does not claim that the techniques have been executed or validated in a live lab.

---

## 2. Objectives

- Understand selected Defense Evasion techniques from MITRE ATT&CK.
- Identify suspicious process execution and parent-child relationships.
- Monitor file deletion and potential evidence-removal activity.
- Understand indicators associated with PowerShell history manipulation.
- Monitor suspicious Windows Registry modifications.
- Develop Splunk SPL queries for identifying candidate events.
- Document investigation procedures and evidence-preservation practices.

---

## 3. Techniques Covered

This section covers four techniques:

| No. | Technique ID | Technique Name | Primary Monitoring Focus |
|---|---|---|---|
| 1 | T1218.011 | System Binary Proxy Execution: Rundll32 | Rundll32 execution and process relationships |
| 2 | T1070.004 | Indicator Removal: File Deletion | File deletion activity and affected paths |
| 3 | T1070.003 | Indicator Removal: Clear Command History | PowerShell history and file activity |
| 4 | T1112 | Modify Registry | Registry key and value modifications |

### MITRE ATT&CK Tactic

**Defense Evasion**

The techniques are documented to help analysts recognize behavior that may reduce the visibility of suspicious activity or interfere with investigation.

---

## 4. Monitoring Architecture

The following diagram represents the conceptual defensive monitoring workflow.

```mermaid
flowchart TD
    A["Windows 11 Endpoint"] --> B["Suspicious or Unusual Activity"]

    B --> C["Sysmon Telemetry"]
    B --> D["PowerShell Logging"]
    B --> E["Windows Event Logs"]

    C --> F["Splunk Universal Forwarder"]
    D --> F
    E --> F

    F --> G["Splunk SIEM"]

    G --> H["SPL Detection Queries"]
    H --> I["Candidate Events"]

    I --> J["SOC Investigation"]
    J --> K["Evidence Preservation"]
    K --> L["Incident Documentation"]
    L --> M["Response and Recommendations"]
```

**Note:** This is a logical architecture diagram. It does not represent proof of an installed or operational environment.

---

## 5. Telemetry and Event Sources

Defense Evasion monitoring requires multiple telemetry sources because no single Windows event log provides complete visibility into every technique.

| Data Source | Event / Information | Monitoring Purpose |
|---|---|---|
| Sysmon | Event ID 1 | Process creation |
| Sysmon | Event ID 3 | Network connections, when enabled |
| Sysmon | Event ID 7 | Image loading, when configured |
| Sysmon | Event ID 11 | File creation |
| Sysmon | Event ID 12 | Registry object creation or deletion |
| Sysmon | Event ID 13 | Registry value modification |
| Sysmon | Event ID 14 | Registry key/value rename |
| Sysmon | Event ID 23 | File deletion, when configured |
| Sysmon | Event ID 26 | File deletion detected, when configured |
| PowerShell Operational | Event ID 4104 | Script block logging, when enabled |
| Windows Security Logs | Relevant audit events | Supporting security and account context |

**Important technical distinctions:**

- Sysmon Event ID 11 records file creation, not file deletion.
- Sysmon Events 23 and 26 can provide file deletion visibility when configured.
- Sysmon Registry Events 12, 13, and 14 cover registry object and value changes; they do not provide general registry-read visibility.
- PowerShell Event ID 4104 can provide script-block content when the corresponding logging policy is enabled.
- Process creation telemetry can reveal commands associated with suspicious activity, but it does not independently prove that a file or command history was successfully removed.
- Event availability depends on operating-system configuration, audit policies, Sysmon configuration, and forwarding settings.

---

## 6. Technique-Wise Detection Focus

### 6.1 T1218.011 — System Binary Proxy Execution: Rundll32

**Detection focus:**

- Unusual rundll32.exe execution.
- Unexpected command-line arguments.
- Suspicious parent-child process relationships.
- Unusual DLL paths or image-loading activity.
- Unexpected network connections associated with the process.

**Primary telemetry:**

- Sysmon Event ID 1.
- Sysmon Event ID 7, when configured.
- Sysmon Event ID 3, when configured.

### 6.2 T1070.004 — Indicator Removal: File Deletion

**Detection focus:**

- Unexpected deletion of files in monitored locations.
- Deletion activity involving security-related files.
- Unusual deletion patterns.
- File deletion occurring alongside suspicious process activity.

**Primary telemetry:**

- Sysmon Event ID 23 or 26, when configured.
- Sysmon Event ID 1 for process context.
- Windows file-system auditing, when configured.

### 6.3 T1070.003 — Indicator Removal: Clear Command History

**Detection focus:**

- Suspicious activity involving PowerShell history files.
- Unusual file deletion or modification involving command-history locations.
- PowerShell commands associated with history manipulation.
- Missing or incomplete command-history evidence during an investigation.

**Primary telemetry:**

- PowerShell Operational Event ID 4104, when enabled.
- Sysmon Event ID 1.
- Sysmon Event ID 23 or 26, when configured.
- Relevant file-system monitoring.

**Investigation note:** A process event or missing history file alone does not prove that command history was deliberately cleared. Analysts should correlate multiple sources and preserve available evidence.

### 6.4 T1112 — Modify Registry

**Detection focus:**

- Unexpected registry value changes.
- Modifications to sensitive configuration locations.
- Registry changes associated with unusual processes.
- Registry modifications occurring near other suspicious events.

**Primary telemetry:**

- Sysmon Event ID 12.
- Sysmon Event ID 13.
- Sysmon Event ID 14.
- Sysmon Event ID 1 for process context.

---

## 7. Illustrative Splunk Detection Queries

The following SPL examples are templates for documentation. They assume Sysmon events are available in the selected index and that the field names are normalized as shown.

Actual Splunk deployments may use `EventCode`, `EventID`, `source`, or different field names depending on the ingestion configuration.

### Query 1: Identify Rundll32 Execution

```spl
index=windows EventCode=1
Image="*\\rundll32.exe"
| table _time host User ParentImage Image CommandLine ProcessId
| sort - _time
```

**Purpose:** Surface rundll32 process creation events for further review.

### Query 2: Review File Deletion Events

```spl
index=windows (EventCode=23 OR EventCode=26)
| table _time host User Image TargetFilename ProcessId
| sort - _time
```

**Purpose:** Review file deletion events captured by the configured Sysmon version and configuration.

### Query 3: Investigate PowerShell Activity

```spl
index=windows EventCode=4104
| search ScriptBlockText="*History*" OR ScriptBlockText="*Clear-History*"
| table _time host User ScriptBlockText
| sort - _time
```

**Purpose:** Surface PowerShell script blocks containing history-related terms.

**Limitation:** This is keyword-based hunting, not proof of successful history removal.

### Query 4: Identify Registry Modifications

```spl
index=windows (EventCode=12 OR EventCode=13 OR EventCode=14)
| table _time host User Image EventCode TargetObject Details
| sort - _time
```

**Purpose:** Review registry object and value changes for suspicious context.

### Query 5: Correlate Process and Registry Activity

```spl
index=windows EventCode=1
| search Image="*\\reg.exe" OR Image="*\\powershell.exe"
| table _time host User ParentImage Image CommandLine ProcessId
| sort - _time
```

**Purpose:** Identify process activity that may warrant correlation with registry modification events.

**Detection caveat:** These queries identify candidate activity. They do not independently establish malicious intent.

---

## 8. SOC Analyst Investigation Workflow

```mermaid
flowchart TD
    A["Candidate Defense Evasion Event"] --> B["Review Event Details"]
    B --> C["Identify Host and User"]
    C --> D["Examine Process and Command Line"]
    D --> E["Correlate Sysmon and Windows Logs"]

    E --> F{"Suspicious Context?"}

    F -->|Yes| G["Preserve Relevant Evidence"]
    F -->|No| H["Document Benign Explanation"]

    G --> I["Assess Scope and Impact"]
    I --> J["Escalate According to SOC Procedure"]
    J --> K["Document Findings"]

    H --> K
```

### Investigation Checklist

1. Record the event timestamp and affected endpoint.
2. Identify the user account and process involved.
3. Review the process command line and parent process.
4. Examine associated file, registry, and PowerShell telemetry.
5. Correlate relevant events within the same time window.
6. Identify whether the activity is expected or unauthorized.
7. Preserve relevant logs and evidence before remediation.
8. Document findings, confidence, and recommended response.

---

## 9. Evidence Preservation

Evidence preservation is essential when investigating possible Defense Evasion behavior.

Recommended practices:

- Preserve original event records and relevant timestamps.
- Record affected file paths and registry locations.
- Retain process details and available command-line information.
- Export relevant PowerShell and Sysmon event records.
- Document missing telemetry as an investigation limitation.
- Maintain a clear timeline of observed events.
- Follow organizational evidence-handling procedures.

Avoid modifying the affected endpoint unnecessarily before relevant evidence has been collected.

---

## 10. False Positives and Investigation Considerations

| Activity | Possible Benign Explanation |
|---|---|
| rundll32.exe execution | Legitimate Windows components or installed applications |
| File deletion | Normal application cleanup or administrator maintenance |
| PowerShell history changes | User profile maintenance or normal shell behavior |
| Registry modifications | Software installation, updates, or configuration changes |

Analysts should consider process context, user authorization, file location, timing, and related telemetry before escalating an event.

---

## 11. Screenshots and Visual Documentation

The repository may include illustrative visual references for explaining the detection workflow.

**Important:** Generated visuals must be labelled as illustrative. They must not be represented as actual Splunk results, Windows logs, or executed attack evidence.

Suggested visuals:

### Visual 1: Rundll32 Process Investigation

**Prompt:**

Create a professional cybersecurity SOC dashboard illustration showing a Windows process investigation involving rundll32.exe. Include a fictional process tree, timestamp, parent process, command-line field, and analyst investigation panel. Use clearly fictional sample data and add a visible label: "ILLUSTRATIVE MOCKUP — NOT REAL LAB EVIDENCE". Dark blue security operations interface, clean enterprise design.

### Visual 2: File Deletion Monitoring

**Prompt:**

Create an educational SOC monitoring dashboard illustration showing file deletion telemetry from Sysmon Event ID 23 and Event ID 26. Include fictional file paths, timestamps, process names, and a small investigation timeline. Clearly label the image: "ILLUSTRATIVE MOCKUP — NOT REAL LAB EVIDENCE".

### Visual 3: PowerShell History Investigation

**Prompt:**

Create a cybersecurity investigation interface illustrating PowerShell Operational Event ID 4104, Sysmon process creation, and command-history file monitoring. Show fictional event records and an analyst correlation panel. Clearly label: "ILLUSTRATIVE MOCKUP — NOT REAL LAB EVIDENCE".

### Visual 4: Registry Modification Monitoring

**Prompt:**

Create a professional SOC dashboard illustration showing Sysmon registry monitoring with Event IDs 12, 13, and 14. Display fictional registry paths, process names, timestamps, and value-change information. Clearly label: "ILLUSTRATIVE MOCKUP — NOT REAL LAB EVIDENCE".

---

## 12. Validation Status

| Component | Documentation Status | Execution Status |
|---|---|---|
| Rundll32 detection | Documented | Not validated |
| File deletion monitoring | Documented | Not validated |
| PowerShell history monitoring | Documented | Not validated |
| Registry modification monitoring | Documented | Not validated |
| Splunk detection queries | Provided as templates | Not validated |
| SOC investigation workflow | Documented | Not validated |

No live simulation, event collection, or detection validation is claimed by this documentation.

---

## 13. Expected Learning Outcomes

This section demonstrates an understanding of:

- MITRE ATT&CK Defense Evasion techniques.
- Windows process and command-line monitoring.
- Sysmon file and registry telemetry.
- PowerShell script-block logging.
- Splunk SPL-based threat hunting.
- Event correlation and investigation.
- Evidence preservation and SOC documentation.
- False-positive analysis and detection limitations.

---

## 14. Conclusion

The Defense Evasion section provides a defensive reference for investigating suspicious Windows process execution, file deletion, PowerShell history activity, and registry modifications.

By correlating Sysmon, PowerShell, and Windows event telemetry in Splunk, SOC analysts can identify candidate behaviors, investigate their context, preserve relevant evidence, and document findings using a structured investigation process.

The next section of this repository will continue expanding the MITRE ATT&CK technique coverage and associated detection documentation.
