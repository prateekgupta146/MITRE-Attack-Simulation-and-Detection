# Collection — Detection and Investigation

## 1. Overview

This section focuses on identifying and investigating suspicious data collection activities on Windows endpoints.

Collection refers to adversary techniques used to gather information from systems before potentially using it for further malicious activity.

From a SOC analyst's perspective, monitoring suspicious screen capture, clipboard access, and data archiving behavior can help identify potentially unauthorized information collection.

This section documents defensive monitoring concepts, relevant endpoint telemetry, Splunk SPL templates, and investigation workflows.

## 2. MITRE ATT&CK Techniques

| Technique ID | Technique Name | Tactic |
|---|---|---|
| T1113 | Screen Capture | Collection |
| T1115 | Clipboard Data | Collection |
| T1560.001 | Archive Collected Data: Archive via Utility | Collection |

**MITRE ATT&CK references:**

- T1113: https://attack.mitre.org/techniques/T1113/
- T1115: https://attack.mitre.org/techniques/T1115/
- T1560.001: https://attack.mitre.org/techniques/T1560/001/

## 3. Lab Environment

| Component | Purpose |
|---|---|
| Windows 11 | Endpoint monitoring |
| Sysmon | Process and selected endpoint event collection |
| Splunk | SIEM monitoring and investigation |
| Splunk Universal Forwarder | Log forwarding |
| Kali Linux | Controlled security-testing environment |
| MITRE ATT&CK | Technique classification |

No Ubuntu Server is required.

## 4. Technique Descriptions

### T1113 — Screen Capture

Screen Capture describes adversary activity involving capturing screenshots of a victim's display.

**SOC monitoring focus:**
- Unusual screen-capture application execution.
- Unexpected screenshot-related file creation.
- Suspicious process behavior involving display-capture capabilities.
- Unusual activity associated with screenshot storage locations.

**Important:** Sysmon process creation events can identify applications and command-line context, but do not independently prove that a screenshot was captured.

### T1115 — Clipboard Data

Clipboard Data describes adversary collection of information stored in the system clipboard.

**SOC monitoring focus:**
- Unusual applications accessing clipboard-related functionality.
- Suspicious scripts or processes associated with clipboard operations.
- Unexpected clipboard-related behavior by applications.
- Correlation with other suspicious endpoint activity.

**Important:** Standard Sysmon process creation telemetry does not directly record clipboard contents or reliably establish clipboard access. Application-specific telemetry or suitable endpoint monitoring is needed.

### T1560.001 — Archive Collected Data: Archive via Utility

This technique involves using archive utilities to package collected information.

**SOC monitoring focus:**
- Unusual archive utility execution.
- Unexpected archive file creation.
- Suspicious command-line arguments.
- Archive creation in unusual directories.
- Processes creating archives shortly after suspicious collection activity.

**Important:** Archive creation is common in legitimate administration. It should be investigated in context rather than automatically classified as malicious.

## 5. Detection Architecture

```mermaid
flowchart TD
    A["Windows Endpoint"] --> B["Process and File Activity"]
    B --> C["Sysmon and Windows Telemetry"]
    C --> D["Splunk Universal Forwarder"]
    D --> E["Splunk SIEM"]
    E --> F["Collection Detection Searches"]
    F --> G["SOC Analyst Investigation"]
    G --> H["Evidence Correlation"]
    H --> I["Incident Response Documentation"]
```

## 6. Relevant Telemetry

| Telemetry | Event or Source | Monitoring Purpose |
|---|---|---|
| Sysmon | Event ID 1 | Process creation |
| Sysmon | Event ID 11 | File creation |
| Sysmon | Event ID 7 | Image loading, if configured |
| PowerShell Operational | Event ID 4104 | Script block logging, if enabled |
| Windows Security | Application-specific or audit events | Additional investigation context |
| EDR telemetry | Provider-specific | Application behavior and endpoint activity |

### Telemetry limitations

- Sysmon Event ID 1 records process creation, not the full behavior of an application.
- Sysmon Event ID 11 records file creation, not the contents or purpose of a file.
- Sysmon Event ID 7 records image loading when configured; it does not prove screen capture or clipboard access.
- Clipboard and screen-capture monitoring generally require application-specific or EDR telemetry.
- Event availability depends on endpoint configuration and logging policy.

## 7. Detection Objectives

The primary objectives are:

1. Identify unusual process execution.
2. Monitor unexpected file creation.
3. Review suspicious archive utility activity.
4. Investigate potential screen-capture behavior using appropriate telemetry.
5. Identify potential clipboard-related application activity where supported.
6. Correlate endpoint events to establish context.
7. Document findings and recommend defensive measures.

## 8. Splunk Detection Templates

The following queries are illustrative defensive templates. Field names and indexes must be adjusted to match the actual Splunk environment.

### 8.1 Process Monitoring

```spl
index=* source="*Sysmon*"
(EventCode=1 OR EventID=1)
| table _time Computer User Image ParentImage CommandLine ProcessId
| sort - _time
```

**Purpose:** Review process execution associated with potentially suspicious collection activity.

### 8.2 File Creation Monitoring

```spl
index=* source="*Sysmon*"
(EventCode=11 OR EventID=11)
| table _time Computer User Image TargetFilename
| sort - _time
```

**Purpose:** Review newly created files that may require further investigation.

### 8.3 Archive Utility Investigation

```spl
index=* source="*Sysmon*"
(EventCode=1 OR EventID=1)
| search Image="*\\7z.exe"
    OR Image="*\\WinRAR.exe"
    OR Image="*\\WinZip.exe"
    OR Image="*\\tar.exe"
| table _time Computer User Image ParentImage CommandLine
| sort - _time
```

**Purpose:** Identify execution of selected archive utilities for contextual review.

This is not a complete list of archive tools, and legitimate use is common.

### 8.4 Review Archive-Related File Creation

```spl
index=* source="*Sysmon*"
(EventCode=11 OR EventID=11)
| eval filename=lower(TargetFilename)
| where match(filename, "\\.(zip|7z|rar|tar|gz)$")
| table _time Computer User Image TargetFilename
| sort - _time
```

**Purpose:** Identify file creation events involving common archive extensions.

### 8.5 PowerShell Activity Review

```spl
index=* source="*PowerShell*"
(EventCode=4104 OR EventID=4104)
| table _time Computer User Message
| sort - _time
```

**Purpose:** Review available PowerShell script block events for potentially suspicious collection-related behavior.

## 9. SOC Investigation Workflow

1. Identify unusual process execution or file creation.
2. Determine the affected endpoint and user.
3. Review process names, parent processes, and command-line context.
4. Examine relevant file paths and timestamps.
5. Investigate archive utilities and newly created archives.
6. Review application-specific telemetry where screen capture or clipboard access is suspected.
7. Correlate related endpoint events.
8. Assess whether the activity is authorized, suspicious, or inconclusive.
9. Document findings and recommend appropriate defensive actions.

## 10. Investigation Flowchart

```mermaid
flowchart TD
    A["Start: Collection Activity Review"] --> B["Identify Suspicious Endpoint Event"]
    B --> C["Review Process and File Telemetry"]
    C --> D["Check Application-Specific Evidence"]
    D --> E["Correlate Related Events"]
    E --> F{"Suspicious Activity?"}
    F -->|Yes| G["Escalate for Investigation"]
    F -->|No| H["Document Expected Activity"]
    F -->|Inconclusive| I["Gather Additional Telemetry"]
    I --> E
    G --> J["Record Findings and Recommendations"]
    H --> K["Close Investigation"]
    J --> K
```

## 11. Common False Positives

Legitimate activities may resemble collection behavior:

- Authorized screenshot utilities.
- Video conferencing and screen-sharing applications.
- Clipboard managers.
- Password managers.
- Backup applications.
- Approved archive utilities.
- Software installation and update processes.
- Administrative data packaging.

SOC analysts should consider application ownership, user context, business purpose, process relationships, and endpoint policies.

## 12. Recommended Defensive Measures

- Monitor unusual application execution.
- Maintain appropriate endpoint logging.
- Use EDR capabilities where available for application behavior monitoring.
- Apply least-privilege access controls.
- Monitor suspicious archive creation.
- Review unusual file storage locations.
- Restrict unauthorized applications.
- Preserve relevant telemetry during investigations.

## 13. Screenshot Documentation

The following prompts are for illustrative visuals only. They must be clearly labelled as mockups, not actual endpoint evidence.

### Screenshot 1 — Collection Detection Dashboard

**Prompt:**

Create a professional cybersecurity SOC dashboard showing three collection-related monitoring categories: Screen Capture, Clipboard Data, and Archive Creation. Include process activity, endpoint information, and investigation status panels. Use a dark SIEM interface and add the watermark "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 2 — Process Investigation

**Prompt:**

Create a realistic Splunk-style interface displaying conceptual Sysmon Event ID 1 process creation records. Include timestamp, hostname, user, process image, parent process, and command line columns. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 3 — Archive Activity Monitoring

**Prompt:**

Create a professional SOC monitoring dashboard showing conceptual archive utility execution and archive file creation events. Include process names, file paths, timestamps, and endpoint details. Clearly label it "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 4 — Collection Investigation Workflow

**Prompt:**

Create a professional cybersecurity investigation flowchart showing process monitoring, file activity review, application-specific telemetry, event correlation, analyst investigation, and incident documentation. Use a clean blue-team SOC visual style. Add "Illustrative Mockup — Not Actual Lab Evidence".

## 14. Validation Status

| Activity | Status |
|---|---|
| MITRE ATT&CK mapping | Documented |
| Detection objectives | Documented |
| Telemetry mapping | Documented |
| Splunk SPL templates | Provided |
| SOC investigation workflow | Documented |
| Actual screen-capture detection validation | Not performed |
| Actual clipboard detection validation | Not performed |
| Actual archive detection validation | Not performed |
| Screenshots | Illustrative concepts only |

No actual collection activity or successful detection is claimed.

## 15. Conclusion

The Collection tactic highlights the importance of monitoring suspicious application behavior, file creation, and potential information-gathering activity.

By combining endpoint telemetry, appropriate application-specific monitoring, and Splunk investigation workflows, SOC analysts can improve their ability to identify and investigate potentially unauthorized data collection.

This section contributes three techniques to the broader MITRE ATT&CK Simulation & Detection Lab.
