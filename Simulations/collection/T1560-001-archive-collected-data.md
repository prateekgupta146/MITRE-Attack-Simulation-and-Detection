# T1560.001 — Archive Collected Data: Archive via Utility

## 1. Technique Overview

| Attribute | Details |
|---|---|
| Technique ID | T1560.001 |
| Technique Name | Archive Collected Data: Archive via Utility |
| MITRE Tactic | Collection |
| Platform | Windows |
| Monitoring Focus | Suspicious archive utility execution and archive creation |
| SIEM | Splunk |
| Endpoint Telemetry | Sysmon and Windows Event Logs |

**MITRE ATT&CK Reference:**  
https://attack.mitre.org/techniques/T1560/001/

### Description

T1560.001 describes adversary activity involving the use of archive utilities to package collected information.

Archives can combine multiple files into a single compressed package. This activity may be used for legitimate backup, software distribution, and file management, but can also occur during unauthorized data collection.

From a SOC analyst's perspective, the objective is to identify unusual archive utility execution and investigate the associated process and file activity.

## 2. Detection Objectives

The primary objectives are:

- Identify unusual archive utility execution.
- Monitor unexpected archive file creation.
- Review process command-line information.
- Investigate unusual archive storage locations.
- Correlate process creation and file creation events.
- Identify potentially unauthorized data packaging.
- Document investigation findings.

## 3. Relevant Telemetry

| Event Source | Event ID | Monitoring Purpose |
|---|---:|---|
| Sysmon | 1 | Process creation |
| Sysmon | 11 | File creation |
| Sysmon | 7 | Image loading, if configured |
| PowerShell Operational | 4104 | Script block logging, if enabled |
| EDR | Provider-specific | File and process behavior |

### Telemetry limitations

- Sysmon Event ID 1 records process creation and available command-line information.
- Sysmon Event ID 11 records file creation, not the full contents of an archive.
- Sysmon Event ID 7 records image loading when configured.
- Event ID 11 does not independently prove that a file is a valid archive.
- Archive creation is common legitimate activity.
- Additional file inspection or EDR telemetry may be necessary to establish the archive's characteristics.

## 4. Detection Architecture

```mermaid id="v4kz9m"
flowchart TD
    A["Windows Endpoint"] --> B["Archive Utility Execution"]
    A --> C["File Creation Activity"]
    B --> D["Sysmon Event ID 1"]
    C --> E["Sysmon Event ID 11"]
    D --> F["Splunk Universal Forwarder"]
    E --> F
    F --> G["Splunk SIEM"]
    G --> H["Archive Detection Searches"]
    H --> I["SOC Analyst Investigation"]
    I --> J["Evidence Correlation"]
    J --> K["Incident Documentation"]
```

## 5. Splunk Detection Queries

The following SPL examples are defensive detection templates. Adapt the index, source, and field names to the actual Splunk environment.

### 5.1 Monitor Archive Utility Execution

```spl id="t5q8we"
index=* source="*Sysmon*"
(EventCode=1 OR EventID=1)
| eval process_name=lower(Image)
| where match(process_name,
    "(7z\\.exe|7za\\.exe|winrar\\.exe|winzip\\.exe|tar\\.exe)")
| table _time Computer User Image ParentImage CommandLine ProcessId
| sort - _time
```

**Purpose:** Identify selected archive utility processes for contextual investigation.

This list is not exhaustive. Legitimate archive operations can produce these events.

### 5.2 Monitor Archive File Creation

```spl id="p6r2jk"
index=* source="*Sysmon*"
(EventCode=11 OR EventID=11)
| eval filename=lower(TargetFilename)
| where match(filename,
    "\\.(zip|7z|rar|tar|gz)$")
| table _time Computer User Image TargetFilename
| sort - _time
```

**Purpose:** Identify file creation events involving common archive extensions.

File extensions can be changed or misleading, so further inspection may be required.

### 5.3 Review Parent and Child Process Context

```spl id="h3m8yx"
index=* source="*Sysmon*"
(EventCode=1 OR EventID=1)
| eval process_name=lower(Image)
| where match(process_name,
    "(7z\\.exe|7za\\.exe|winrar\\.exe|winzip\\.exe|tar\\.exe)")
| table _time Computer User Image ParentImage
    CommandLine ProcessId ParentProcessId
| sort - _time
```

**Purpose:** Review process relationships and available command-line information.

### 5.4 Review PowerShell Activity

```spl id="j9w4qa"
index=* source="*PowerShell*"
(EventCode=4104 OR EventID=4104)
| table _time Computer User Message
| sort - _time
```

**Purpose:** Review available PowerShell script block activity for contextual investigation.

### 5.5 Combined Archive Investigation

```spl id="m2n6vb"
index=* source="*Sysmon*"
(
    (EventCode=1 OR EventID=1)
    OR
    (EventCode=11 OR EventID=11)
)
| eval event_type=case(
    EventCode=1 OR EventID=1, "Process Creation",
    EventCode=11 OR EventID=11, "File Creation",
    true(), "Other"
)
| table _time Computer event_type User Image
    ParentImage CommandLine ProcessId
    TargetFilename
| sort Computer _time
```

**Purpose:** Present relevant process and file creation events together for analyst investigation.

This search does not establish that an archive utility created a particular archive. Analysts should correlate process identifiers, timestamps, endpoint information, and available file telemetry.

## 6. SOC Investigation Workflow

### Step 1 — Identify Suspicious Activity

Review alerts involving archive utility execution or unexpected archive file creation.

### Step 2 — Identify the Endpoint

Record the hostname, user, timestamp, and relevant event identifiers.

### Step 3 — Review Process Execution

Examine the executable, parent process, command-line information, and process identifiers.

### Step 4 — Investigate the Archive

Review the file name, extension, location, size, hash, and available file metadata.

### Step 5 — Establish Business Context

Determine whether the archive creation is associated with approved backup, software deployment, or administrative activity.

### Step 6 — Correlate Events

Compare process creation and file creation telemetry to establish the relationship between the activity and the archive.

### Step 7 — Assess the Risk

Determine whether the activity is expected, suspicious, or inconclusive.

### Step 8 — Document Findings

Record the investigation timeline, evidence, assessment, and recommendations.

## 7. Investigation Flowchart

```mermaid id="n7w5lc"
flowchart TD
    A["Start: Archive Activity Review"] --> B["Identify Archive Utility or File Event"]
    B --> C["Identify Endpoint and User"]
    C --> D["Review Process Execution"]
    D --> E["Examine Archive Metadata"]
    E --> F["Correlate Process and File Events"]
    F --> G{"Activity Authorized?"}
    G -->|Yes| H["Document Expected Activity"]
    G -->|No| I["Escalate for Incident Response"]
    G -->|Unclear| J["Gather Additional Evidence"]
    J --> F
    I --> K["Record Findings and Recommendations"]
    H --> L["Close Investigation"]
    K --> L
```

## 8. Potential False Positives

Legitimate archive creation may occur during:

- Routine backup operations.
- Software packaging.
- Application deployment.
- Developer workflows.
- IT administration.
- File sharing.
- Data migration.
- Approved compression utilities.

SOC analysts should consider the user, process owner, business purpose, file location, and organizational policies before escalating an event.

## 9. Recommended Defensive Measures

- Monitor unusual archive utility execution.
- Review archive creation in unexpected directories.
- Apply least-privilege access controls.
- Restrict unauthorized software installation.
- Monitor suspicious process relationships.
- Use endpoint protection capabilities.
- Maintain suitable Sysmon logging.
- Preserve relevant file metadata and event records.
- Follow organizational data-handling policies.

## 10. Screenshot Documentation

The following prompts are for illustrative visuals only. Generated images must be labelled as mockups and must not be presented as actual lab evidence.

### Screenshot 1 — Archive Utility Monitoring

**Prompt:**

Create a professional Splunk-style SOC dashboard showing conceptual archive utility execution monitoring on Windows endpoints. Include process name, hostname, user, timestamp, parent process, and investigation status. Add the watermark "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 2 — Archive File Creation

**Prompt:**

Create a realistic endpoint monitoring dashboard showing conceptual Sysmon Event ID 11 archive-related file creation records. Include timestamp, computer, process image, target filename, and file path. Clearly label it "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 3 — Process and File Correlation

**Prompt:**

Create a professional SOC investigation timeline illustrating archive utility process execution and related file creation as separate telemetry events. Include timestamps and endpoint context. Do not claim that a real archive was created. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 4 — Archive Investigation Workflow

**Prompt:**

Create a professional Blue Team SOC flowchart showing archive utility identification, process investigation, archive metadata review, event correlation, authorization assessment, and incident documentation. Add "Illustrative Mockup — Not Actual Lab Evidence".

## 11. Validation Status

| Activity | Status |
|---|---|
| MITRE ATT&CK mapping | Documented |
| Detection objectives | Documented |
| Sysmon telemetry mapping | Documented |
| Splunk SPL templates | Provided |
| Investigation workflow | Documented |
| Actual archive simulation | Not performed |
| Actual archive detection validation | Not performed |
| Real endpoint screenshots | Not available |

No actual archive creation or successful detection is claimed.

## 12. Conclusion

T1560.001 — Archive Collected Data: Archive via Utility highlights the importance of investigating unexpected archive utility execution and file creation.

By combining Sysmon process monitoring, file activity analysis, and Splunk-based investigation, SOC analysts can identify suspicious data-packaging behavior and support evidence-based incident response.

This technique completes the Collection section of the MITRE ATT&CK Simulation & Detection Lab.
