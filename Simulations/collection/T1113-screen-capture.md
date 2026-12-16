# T1113 — Screen Capture Detection

## 1. Technique Overview

| Attribute | Details |
|---|---|
| Technique ID | T1113 |
| Technique Name | Screen Capture |
| MITRE Tactic | Collection |
| Platform | Windows |
| Monitoring Focus | Suspicious screen-capture activity |
| SIEM | Splunk |
| Endpoint Telemetry | Sysmon, Windows Event Logs, and application-specific monitoring |

**MITRE ATT&CK Reference:**  
https://attack.mitre.org/techniques/T1113/

### Description

Screen Capture describes adversary activity involving capturing screenshots of a victim's display.

Screenshots may expose confidential information, application content, documents, and other sensitive data.

From a SOC analyst's perspective, the objective is to identify suspicious applications and processes that may be associated with unauthorized screen capture.

**Important:** Process execution alone does not prove that a screenshot was captured. Reliable detection may require application-specific telemetry or EDR monitoring.

## 2. Detection Objectives

The monitoring objectives are:

- Identify unusual screen-capture application execution.
- Review suspicious process and parent-process relationships.
- Monitor unexpected screenshot-related file creation.
- Investigate applications accessing display-capture functionality where telemetry permits.
- Correlate process activity with file creation.
- Document suspicious behavior for incident response.

## 3. Relevant Telemetry

| Event Source | Event ID | Monitoring Purpose |
|---|---:|---|
| Sysmon | 1 | Process creation |
| Sysmon | 11 | File creation |
| Sysmon | 7 | Image loading, if configured |
| PowerShell Operational | 4104 | Script block logging, if enabled |
| EDR | Provider-specific | Application behavior and screen-capture monitoring |

### Telemetry limitations

- Sysmon Event ID 1 records process creation, not screenshot capture.
- Sysmon Event ID 11 records file creation, not the contents of the file.
- Sysmon Event ID 7 records image loading when configured, but does not establish that screen capture occurred.
- Application-specific or EDR telemetry may be needed to observe screen-capture behavior.
- File extensions and process names alone are insufficient evidence of malicious activity.

## 4. Detection Architecture

```mermaid
flowchart TD
    A["Windows Endpoint"] --> B["Process Execution"]
    A --> C["File Creation"]
    A --> D["Application-Specific Telemetry"]
    B --> E["Sysmon and Windows Logging"]
    C --> E
    D --> F["EDR or Supported Monitoring"]
    E --> G["Splunk Universal Forwarder"]
    F --> G
    G --> H["Splunk SIEM"]
    H --> I["SOC Analyst Investigation"]
```

## 5. Splunk Detection Queries

The following SPL searches are illustrative defensive templates. Adjust the index, source, and field names to match the actual log-ingestion configuration.

### 5.1 Monitor Process Creation

```spl
index=* source="*Sysmon*"
(EventCode=1 OR EventID=1)
| table _time Computer User Image ParentImage CommandLine ProcessId
| sort - _time
```

**Purpose:** Review processes that may require further investigation.

### 5.2 Review Common Screen-Capture Applications

```spl
index=* source="*Sysmon*"
(EventCode=1 OR EventID=1)
| eval process_name=lower(Image)
| where match(process_name,
    "(snippingtool|snip|screencapture|screenshot|sharex)")
| table _time Computer User Image ParentImage CommandLine
| sort - _time
```

**Purpose:** Identify selected screenshot-related applications for contextual review.

This is not a comprehensive detection rule. Legitimate users and administrators frequently use screenshot utilities.

### 5.3 Monitor File Creation

```spl
index=* source="*Sysmon*"
(EventCode=11 OR EventID=11)
| table _time Computer User Image TargetFilename
| sort - _time
```

**Purpose:** Review file creation activity that may provide additional context.

### 5.4 Identify Potential Screenshot-Related File Names

```spl
index=* source="*Sysmon*"
(EventCode=11 OR EventID=11)
| eval filename=lower(TargetFilename)
| where match(filename,
    "(screenshot|screen.?capture|snip).*(\\.png|\\.jpg|\\.jpeg|\\.bmp)$")
| table _time Computer User Image TargetFilename
| sort - _time
```

**Purpose:** Identify file names that may be associated with screenshots.

**Limitation:** This search may miss screenshots with ordinary file names and may identify unrelated files. It must not be treated as proof of screen capture.

### 5.5 Review Related Process and File Events

```spl
index=* source="*Sysmon*"
(EventCode=1 OR EventID=1 OR EventCode=11 OR EventID=11)
| eval event_type=case(
    EventCode=1 OR EventID=1, "Process Creation",
    EventCode=11 OR EventID=11, "File Creation",
    true(), "Other"
)
| table _time Computer event_type User Image
    ParentImage CommandLine TargetFilename ProcessId
| sort Computer _time
```

**Purpose:** Present process and file events together for analyst investigation.

This query does not independently establish that a process created a particular screenshot. Validate process identifiers, timestamps, and available event relationships.

## 6. SOC Investigation Workflow

### Step 1 — Identify Suspicious Activity

Review unusual process execution or file creation alerts.

### Step 2 — Identify the Endpoint

Record the affected computer, user, and event timestamp.

### Step 3 — Examine Process Context

Review the process image, parent process, command line, and process identifier.

### Step 4 — Review File Activity

Investigate relevant file names, paths, timestamps, and available metadata.

### Step 5 — Check Application Telemetry

Review supported EDR or application-specific monitoring data for evidence of screen-capture functionality.

### Step 6 — Correlate Events

Compare available process and file events to establish their relationship.

### Step 7 — Document Findings

Record the evidence, assessment, potential business impact, and recommended defensive action.

## 7. Investigation Flowchart

```mermaid
flowchart TD
    A["Start: Screen Capture Investigation"] --> B["Review Process or File Alert"]
    B --> C["Identify Endpoint and User"]
    C --> D["Examine Process Context"]
    D --> E["Review File Creation Events"]
    E --> F["Check EDR or Application Telemetry"]
    F --> G{"Evidence of Unauthorized Activity?"}
    G -->|Yes| H["Escalate for Incident Response"]
    G -->|No| I["Document Expected Activity"]
    G -->|Inconclusive| J["Collect Additional Evidence"]
    J --> F
    H --> K["Record Findings and Recommendations"]
    I --> L["Close Investigation"]
    K --> L
```

## 8. Potential False Positives

Legitimate applications may generate similar activity:

- Windows Snipping Tool.
- Authorized screenshot utilities.
- Remote desktop software.
- Video conferencing applications.
- Technical support tools.
- Training and documentation software.
- Approved screen-recording applications.

Analysts should assess application ownership, user activity, business purpose, process relationships, and organizational policy.

## 9. Recommended Defensive Measures

- Monitor unusual application execution.
- Use EDR capabilities where available.
- Apply least-privilege access controls.
- Restrict unauthorized software installation.
- Monitor suspicious file creation.
- Review access to sensitive information.
- Maintain appropriate endpoint logging.
- Preserve relevant evidence during incident investigations.

## 10. Screenshot Documentation

The following prompts are for illustrative visuals only. They must be labelled as mockups and must not be presented as actual endpoint evidence.

### Screenshot 1 — Screen Capture Monitoring Dashboard

**Prompt:**

Create a professional cybersecurity SOC dashboard showing conceptual screen-capture monitoring on a Windows endpoint. Include process name, username, hostname, timestamp, and investigation status. Use a dark SIEM interface with readable labels. Add the watermark "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 2 — Sysmon Process Investigation

**Prompt:**

Create a realistic Splunk-style interface showing conceptual Sysmon Event ID 1 process creation records. Include timestamp, computer, user, image, parent image, command line, and process ID. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 3 — Screenshot-Related File Activity

**Prompt:**

Create a professional endpoint monitoring dashboard displaying conceptual file creation events involving screenshot-related file names. Include target filename, process image, endpoint, and timestamp. Clearly state that the records are illustrative. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 4 — SOC Investigation Workflow

**Prompt:**

Create a professional blue-team SOC investigation flowchart showing alert identification, endpoint identification, process investigation, file activity review, EDR telemetry examination, evidence correlation, and incident documentation. Use a clean cybersecurity visual style. Add "Illustrative Mockup — Not Actual Lab Evidence".

## 11. Validation Status

| Activity | Status |
|---|---|
| MITRE ATT&CK mapping | Documented |
| Detection objectives | Documented |
| Sysmon telemetry mapping | Documented |
| Splunk SPL templates | Provided |
| Investigation workflow | Documented |
| Actual screen-capture simulation | Not performed |
| Actual screen-capture detection validation | Not performed |
| Real endpoint screenshots | Not available |

No actual screenshot capture or successful detection is claimed.

## 12. Conclusion

T1113 — Screen Capture highlights the importance of monitoring potentially unauthorized access to visual information on Windows endpoints.

By combining process monitoring, file activity analysis, application-specific telemetry, and Splunk investigation workflows, SOC analysts can investigate suspicious screen-capture-related behavior and support evidence-based incident response.
