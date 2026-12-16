# T1070.003 — Indicator Removal: Clear Command History

## 1. Technique Overview

| Attribute | Details |
|---|---|
| Technique ID | T1070.003 |
| Technique Name | Indicator Removal: Clear Command History |
| Tactic | Defense Evasion |
| Platform | Windows |
| Primary Monitoring Tools | PowerShell Logging, Sysmon, Windows Event Logs, Splunk |
| Detection Focus | Suspicious command-history manipulation and potential removal of investigation artifacts |

### Description

Command history records can help investigators understand commands previously entered by a user or process.

Adversaries may attempt to remove command history to make their activity more difficult to investigate.

In Windows environments, PowerShell maintains command history through its PSReadLine functionality. The history file can provide useful context during endpoint investigations.

From a SOC analyst's perspective, monitoring should focus on:

- Unusual activity involving PowerShell history.
- Suspicious commands associated with history management.
- Unexpected modification or deletion of history files.
- PowerShell script-block logging.
- Related process execution and file-system events.
- Gaps in expected investigation evidence.

**Important:** Missing command history does not automatically indicate malicious activity. Analysts must consider normal user behavior, profile configuration, and other available evidence.

---

## 2. MITRE ATT&CK Mapping

| Attribute | Value |
|---|---|
| ATT&CK Technique | T1070.003 |
| Technique Name | Clear Command History |
| Tactic | Defense Evasion |
| Platform | Windows |
| Detection Objective | Identify suspicious command-history manipulation and investigate related activity |

Reference: https://attack.mitre.org/techniques/T1070/003/

---

## 3. Detection Objectives

The primary objectives are:

1. Understand where PowerShell command history may be stored.
2. Identify PowerShell activity associated with history management.
3. Monitor relevant PowerShell script-block events.
4. Review suspicious file modification or deletion activity.
5. Correlate process creation with file-system telemetry.
6. Preserve available command history and event logs.
7. Document potential evidence-removal activity.

---

## 4. Monitoring Architecture

```mermaid id="u3e7cv"
flowchart TD
    A["Windows Endpoint"] --> B["PowerShell Activity"]

    B --> C["PowerShell Operational Logging"]
    B --> D["Sysmon Process Creation"]
    B --> E["File-System Monitoring"]

    C --> F["Splunk Universal Forwarder"]
    D --> F
    E --> F

    F --> G["Splunk SIEM"]

    G --> H["History-Related Detection Queries"]
    H --> I["Candidate Events"]

    I --> J["SOC Investigation"]
    J --> K["Correlate Process and File Events"]
    K --> L["Preserve Evidence"]
    L --> M["Incident Documentation"]
```

---

## 5. Relevant Telemetry

| Data Source | Event ID / Information | Monitoring Purpose |
|---|---|---|
| PowerShell Operational | Event ID 4104 | Script-block logging, when enabled |
| PowerShell Operational | Event ID 4103 | Module logging, when enabled |
| Sysmon | Event ID 1 | Process creation |
| Sysmon | Event ID 23 | File deletion, when configured |
| Sysmon | Event ID 26 | File deletion detected, when configured |
| Sysmon | Event ID 11 | File creation |
| Windows file-system auditing | Relevant file access records | Additional file activity context, when configured |

### PowerShell History Location

The PSReadLine history file is commonly stored under the user's application data directory.

A typical location is:

```text
%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
```

The actual path may vary depending on the PowerShell host, PSReadLine configuration, user profile, and environment.

### Important Event Distinctions

- PowerShell Event ID 4104 records script-block content when Script Block Logging is enabled.
- PowerShell Event ID 4103 provides module logging information when enabled.
- Sysmon Event ID 1 records process creation; it does not prove a history file was modified.
- Sysmon Event IDs 23 and 26 can record file deletion when configured.
- Sysmon Event ID 11 records file creation, not file deletion.
- File-system monitoring and PowerShell logging provide complementary evidence.

---

## 6. Illustrative Windows Monitoring

The following PowerShell examples are read-only inspection commands.

### Example 1: Identify the Current PowerShell History Path

```powershell
(Get-PSReadLineOption).HistorySavePath
```

**Purpose:** Display the configured PSReadLine history file location.

### Example 2: Review the History File Metadata

```powershell
$HistoryPath = (Get-PSReadLineOption).HistorySavePath

Get-Item -LiteralPath $HistoryPath -ErrorAction SilentlyContinue |
Select-Object FullName, Length, CreationTime, LastWriteTime
```

**Purpose:** Inspect the history file's path and available metadata without changing it.

### Example 3: Check Whether the History File Exists

```powershell
$HistoryPath = (Get-PSReadLineOption).HistorySavePath

Test-Path -LiteralPath $HistoryPath
```

**Purpose:** Check whether the configured history file is present.

**Investigation note:** A missing file is only a lead. It does not prove that an adversary cleared command history.

---

## 7. Splunk Detection Queries

The following SPL queries are illustrative templates.

Assumptions:

- Windows and Sysmon telemetry is stored in `index=windows`.
- PowerShell Operational events are collected.
- `EventCode` is the normalized event ID field.
- The displayed field names are available after event parsing.

### Query 1: Identify PowerShell Script-Block Events

```spl
index=windows EventCode=4104
| table _time host User ScriptBlockText
| sort - _time
```

**Objective:** Review PowerShell script-block activity.

### Query 2: Search for History-Related Terms

```spl
index=windows EventCode=4104
| search ScriptBlockText="*History*" 
    OR ScriptBlockText="*PSReadLine*"
| table _time host User ScriptBlockText
| sort - _time
```

**Objective:** Identify script blocks containing history-related terms.

**Limitation:** Keyword matches are not proof of malicious activity. Legitimate scripts and administrative actions may contain these terms.

### Query 3: Review PowerShell Process Creation

```spl
index=windows EventCode=1
| search Image="*\\powershell.exe"
    OR Image="*\\pwsh.exe"
| table _time host User ParentImage Image CommandLine ProcessGuid ProcessId
| sort - _time
```

**Objective:** Review PowerShell process execution and its surrounding context.

### Query 4: Review File Deletion Activity

```spl
index=windows (EventCode=23 OR EventCode=26)
| search TargetFilename="*ConsoleHost_history.txt*"
| table _time host User Image TargetFilename ProcessGuid ProcessId
| sort - _time
```

**Objective:** Identify deletion events involving a commonly used PowerShell history filename.

**Limitation:** This query depends on the collection of Sysmon file deletion events and correct field extraction. A file deletion event alone does not establish the reason for deletion.

### Query 5: Review Related PowerShell and File Events

```spl
index=windows
(
    (EventCode=4104)
    OR
    (EventCode=23 OR EventCode=26)
)
| search ScriptBlockText="*History*"
    OR TargetFilename="*ConsoleHost_history.txt*"
| table _time host User EventCode Image ScriptBlockText TargetFilename
| sort - _time
```

**Objective:** Surface history-related PowerShell records and relevant file deletion events for timeline investigation.

**Limitation:** This is a broad event review, not a guaranteed correlation. Analysts should correlate timestamps, endpoint identity, process information, and available identifiers.

---

## 8. SOC Analyst Investigation Procedure

### Step 1 — Identify PowerShell Activity

Review PowerShell Operational Event ID 4104, if available.

Record:

- Timestamp.
- Hostname.
- User account.
- Script-block content.
- Related process information.

### Step 2 — Review History File Information

Identify the configured history file path and review available file metadata.

Determine whether the file exists and whether its timestamps are consistent with expected activity.

### Step 3 — Investigate Process Execution

Review Sysmon Event ID 1 for PowerShell-related process creation.

Examine:

- Process image.
- Parent process.
- Command-line arguments.
- User context.
- Process identifiers.

### Step 4 — Correlate File-System Events

Review Sysmon Event IDs 23 and 26, where available.

Determine whether file deletion activity involving the history file is recorded.

### Step 5 — Preserve Evidence

Preserve available PowerShell Operational logs, Sysmon events, and relevant history-file evidence according to organizational procedures.

Avoid modifying the affected profile or deleting additional files before evidence has been collected.

### Step 6 — Assess the Finding

Consider whether the activity is:

- Normal user or administrator behavior.
- Expected profile maintenance.
- Suspicious activity requiring further investigation.
- Confirmed malicious behavior supported by sufficient evidence.

### Investigation Flowchart

```mermaid id="4n1e6b"
flowchart TD
    A["History-Related Alert"] --> B["Review PowerShell Event 4104"]
    B --> C["Identify Host and User"]
    C --> D["Inspect Process Creation Events"]

    D --> E["Review History File Metadata"]
    E --> F["Correlate File-System Events"]

    F --> G{"Evidence of Suspicious Activity?"}

    G -->|No| H["Document Benign Explanation"]
    G -->|Yes| I["Preserve Available Evidence"]

    I --> J["Build Investigation Timeline"]
    J --> K["Assess Scope and Impact"]
    K --> L["Escalate According to SOC Procedure"]

    H --> M["Complete Investigation Record"]
    L --> M
```

---

## 9. False Positive Considerations

PowerShell history may be unavailable or changed for legitimate reasons.

| Observation | Possible Benign Explanation |
|---|---|
| History file missing | New user profile or normal profile configuration |
| History file modification | Normal PowerShell usage |
| History-related script block | Administrative or maintenance script |
| File deletion event | Authorized profile cleanup |
| PowerShell process execution | Normal administrative activity |

Analysts should avoid treating a missing history file or keyword match as sufficient proof of an attack.

---

## 10. Evidence Preservation Recommendations

When investigating possible command-history removal:

- Preserve available PowerShell Operational logs.
- Retain relevant Sysmon events.
- Record the configured history-file location.
- Document file metadata and timestamps.
- Preserve relevant process creation information.
- Record any missing or unavailable telemetry.
- Maintain an accurate event timeline.
- Follow organizational evidence-handling procedures.

Remember that command history is only one source of evidence. Other endpoint telemetry may remain available even if the history file is missing.

---

## 11. Recommended Detection Improvements

- Enable PowerShell Script Block Logging where appropriate.
- Enable suitable PowerShell Module Logging where appropriate.
- Collect Sysmon process creation events.
- Configure file deletion monitoring for relevant locations.
- Monitor PowerShell history-file activity.
- Forward Windows event logs to Splunk.
- Establish normal PowerShell activity baselines.
- Correlate script-block, process, and file-system events.
- Document telemetry limitations and false-positive conditions.

---

## 12. Screenshots and Visual Documentation

The following prompts are for creating educational mockups only. They must not be represented as actual lab evidence.

### Screenshot 1 — PowerShell History Location

**Prompt:**

Create an educational Windows PowerShell monitoring illustration showing a fictional PSReadLine history file path and its file metadata. Display filename, file location, file size, and timestamps. Use fictional sample information. Add a visible watermark: "ILLUSTRATIVE MOCKUP — NOT REAL LAB EVIDENCE".

### Screenshot 2 — PowerShell Event ID 4104

**Prompt:**

Create a professional Splunk-style SOC dashboard illustrating fictional PowerShell Operational Event ID 4104 records. Display timestamp, hostname, username, and script-block content containing harmless history-related keywords. Do not show destructive commands. Add the watermark: "ILLUSTRATIVE MOCKUP — NOT REAL LAB EVIDENCE".

### Screenshot 3 — History File Investigation

**Prompt:**

Create an educational SOC investigation dashboard showing fictional PowerShell process creation and file-system monitoring events related to a PowerShell history file. Include a timeline, process information, file metadata, and analyst notes. Clearly label: "ILLUSTRATIVE MOCKUP — NOT REAL LAB EVIDENCE".

### Screenshot 4 — Evidence Correlation

**Prompt:**

Create a professional cybersecurity incident investigation diagram showing three fictional evidence sources: PowerShell Event ID 4104, Sysmon Event ID 1, and Sysmon file deletion Event ID 23 or 26. Connect them to a central SOC analyst investigation timeline. Clearly label the image: "ILLUSTRATIVE MOCKUP — NOT REAL LAB EVIDENCE".

---

## 13. Validation Status

| Component | Documentation | Actual Validation |
|---|---|---|
| PSReadLine history path | Documented | Not validated |
| PowerShell Event ID 4104 | Documented | Not validated |
| PowerShell process monitoring | Documented | Not validated |
| History-file deletion monitoring | Documented | Not validated |
| Splunk SPL queries | Provided | Not validated |
| SOC investigation workflow | Documented | Not validated |

No history-clearing simulation, live event collection, or detection validation is claimed.

---

## 14. Key Learning Outcomes

This technique demonstrates knowledge of:

- MITRE ATT&CK T1070.003.
- PowerShell command-history concepts.
- PSReadLine history storage.
- PowerShell Script Block Logging.
- Sysmon process and file monitoring.
- Splunk SPL-based threat hunting.
- Evidence preservation.
- Event correlation.
- SOC investigation and documentation.

---

## 15. Conclusion

Command history can provide valuable information during Windows endpoint investigations. Attempts to remove or manipulate it may reduce one source of forensic visibility.

By monitoring PowerShell script-block activity, process creation, and relevant file-system events, SOC analysts can investigate potential history-removal behavior and preserve other available evidence.

The objective is to correlate multiple telemetry sources rather than relying on a missing history file or a single suspicious command as proof of malicious activity.
