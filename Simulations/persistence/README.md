# Persistence — MITRE ATT&CK Simulation & Detection

## 1. Section Overview

Persistence is a MITRE ATT&CK tactic that describes techniques adversaries may use to maintain access to a system across interruptions such as system restarts, credential changes, or other disruptions.

In Windows environments, persistence mechanisms may involve scheduled tasks, registry-based startup entries, and Background Intelligent Transfer Service (BITS) jobs.

From a SOC analyst perspective, monitoring persistence-related activity helps identify unauthorized changes that may allow suspicious programs or commands to execute again in the future.

This section documents three Windows persistence techniques and their detection approaches using endpoint telemetry and Splunk SIEM.

## 2. Techniques Covered

| No. | MITRE ATT&CK ID | Technique Name | Detection Focus |
|---|---|---|---|
| 1 | T1053.005 | Scheduled Task/Job: Scheduled Task | Scheduled task creation and modification |
| 2 | T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Startup configuration changes |
| 3 | T1197 | BITS Jobs | Background transfer job activity |

### Technique 1 — T1053.005: Scheduled Task

Windows Task Scheduler allows programs and scripts to run automatically according to configured triggers.

Adversaries may abuse scheduled tasks to establish recurring execution or maintain access.

**Detection focus:**
- Scheduled task creation.
- Task modification.
- Task execution.
- Task action and trigger analysis.
- Task-related process creation.
- Unexpected task configuration.

MITRE reference: https://attack.mitre.org/techniques/T1053/005/

### Technique 2 — T1547.001: Registry Run Keys / Startup Folder

Windows provides registry locations and startup folders that allow applications to launch automatically when a user logs in or the system starts.

Adversaries may abuse these locations to maintain execution across logon or reboot events.

**Detection focus:**
- Registry Run key modifications.
- Registry value creation or modification.
- Startup folder changes.
- Executable path analysis.
- User context and persistence entry ownership.

MITRE reference: https://attack.mitre.org/techniques/T1547/001/

### Technique 3 — T1197: BITS Jobs

Background Intelligent Transfer Service (BITS) is a Windows service designed to transfer files in the background.

Adversaries may abuse BITS jobs to transfer files or support persistence-related activity.

**Detection focus:**
- BITS job creation and modification.
- Unexpected transfer activity.
- Unusual job owners.
- Suspicious destination information.
- Related process execution.
- BITS operational event logs.

MITRE reference: https://attack.mitre.org/techniques/T1197/

## 3. Persistence Detection Architecture

The intended monitoring architecture uses Windows endpoint telemetry collected by Sysmon, Windows event logging, and the Splunk Universal Forwarder.

```mermaid id="d9p4xw"
flowchart TD
    A["Windows 11 Endpoint"] --> B["Persistence-Related Activity"]
    B --> C["Scheduled Task Activity"]
    B --> D["Registry Startup Changes"]
    B --> E["BITS Job Activity"]
    C --> F["Windows / Sysmon Telemetry"]
    D --> F
    E --> F
    F --> G["Splunk Universal Forwarder"]
    G --> H["Splunk Enterprise"]
    H --> I["SPL Detection Searches"]
    I --> J["SOC Analyst Investigation"]
    J --> K["MITRE ATT&CK Mapping"]
    K --> L["Investigation Documentation"]
```

This is a logical architecture diagram. It does not represent proof of a deployed or tested environment.

## 4. Telemetry Sources

| Telemetry Source | Event ID / Source | Purpose |
|---|---|---|
| Sysmon | Event ID 1 | Process creation |
| Sysmon | Event IDs 12, 13, 14 | Registry object and value changes |
| Windows Security | Event ID 4698 | Scheduled task created |
| Windows Security | Event ID 4702 | Scheduled task updated |
| Windows Security | Event ID 4699 | Scheduled task deleted |
| Windows Security | Event ID 4700 | Scheduled task enabled |
| Windows Security | Event ID 4701 | Scheduled task disabled |
| Task Scheduler Operational | Event channel | Task registration and execution context |
| BITS Client Operational | Event channel | BITS job activity |

### Important telemetry considerations

- Windows Security scheduled-task events depend on the appropriate audit configuration.
- Sysmon Event ID 1 can provide process execution context for task-related activity.
- Sysmon Event IDs 12, 13, and 14 can record selected registry changes, depending on configuration.
- Registry modification events do not automatically identify every startup-related change.
- BITS activity should be investigated using BITS-specific logs and related process telemetry.
- Exact event availability depends on Windows configuration and event collection.

## 5. Detection Strategy

The detection approach focuses on identifying changes that may establish automatic or recurring execution.

### Scheduled Task Monitoring

Review task creation, modification, deletion, and execution events.

### Registry Startup Monitoring

Review modifications to relevant startup registry locations and investigate the executable or command referenced by the changed value.

### BITS Job Monitoring

Review BITS operational events, job metadata, transfer context, and related process activity.

### Cross-Source Correlation

Correlate persistence-related activity with:
- Process creation.
- Registry modifications.
- File creation.
- Network connections.
- User authentication.
- Scheduled task activity.
- BITS operational logs.

## 6. Splunk Detection Overview

The following searches are illustrative SPL templates.

### 6.1 Scheduled Task Creation

```spl id="h8m2qz"
index=windows EventCode=4698
| table _time host SubjectUserName TaskName
| sort - _time
```

### 6.2 Scheduled Task Modification

```spl id="k7v3fd"
index=windows EventCode=4702
| table _time host SubjectUserName TaskName
| sort - _time
```

### 6.3 Registry Startup Location Monitoring

```spl id="n6y4wb"
index=windows EventCode=13
| search TargetObject="*\\Software\\Microsoft\\Windows\\CurrentVersion\\Run*"
    OR TargetObject="*\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce*"
| table _time host User Image TargetObject Details
| sort - _time
```

This example assumes Sysmon registry value-set events are collected and the relevant registry paths are included in the Sysmon configuration.

### 6.4 BITS Operational Log Review

```spl id="q2f8jx"
index=windows
sourcetype="WinEventLog:Microsoft-Windows-Bits-Client/Operational"
| table _time host EventCode Message
| sort - _time
```

The sourcetype and event fields must be adapted to the actual Splunk input configuration.

### SPL Assumptions

- The Splunk index is named `windows`.
- Windows Security events are collected.
- Sysmon registry and process telemetry is configured.
- BITS Operational events are forwarded.
- Field names and sourcetypes may differ between deployments.

These searches identify candidate activity, not confirmed malicious persistence.

## 7. SOC Analyst Investigation Workflow

1. Identify the persistence-related event.
2. Determine the endpoint and associated user.
3. Review the affected task, registry entry, or BITS job.
4. Examine the executable path or associated command.
5. Identify the process responsible for the change where available.
6. Correlate the activity with process, network, and authentication events.
7. Determine whether the configuration change is authorized.
8. Document evidence and map suspicious behavior to MITRE ATT&CK.

```mermaid id="z7b3kp"
flowchart TD
    A["Persistence-Related Alert"] --> B["Identify Endpoint and User"]
    B --> C["Identify Persistence Mechanism"]
    C --> D["Review Configuration Change"]
    D --> E["Inspect Associated Process"]
    E --> F["Correlate Additional Telemetry"]
    F --> G{"Unauthorized or Suspicious?"}
    G -->|Yes| H["Escalate Investigation"]
    G -->|No| I["Document Expected Change"]
    G -->|Unclear| J["Gather More Evidence"]
    H --> K["Map to ATT&CK"]
    I --> L["Close or Monitor"]
    J --> K
```

## 8. Potential False Positives

Persistence-related activity may be generated by legitimate software and administrators.

Examples include:

- Authorized scheduled maintenance.
- Software updates.
- Endpoint management applications.
- Legitimate startup applications.
- System configuration changes.
- Backup and synchronization utilities.
- Windows service and task maintenance.
- Legitimate background file transfers.

Analysts should validate the change against approved software, administrative activity, endpoint role, and change-management records.

## 9. Detection Limitations

- Not every persistence mechanism generates the same telemetry.
- Event collection and auditing must be appropriately configured.
- Sysmon registry events depend on configured registry monitoring rules.
- Task creation events do not establish malicious intent.
- Registry monitoring may produce substantial event volume.
- BITS job events require the relevant operational logging.
- Some changes may occur before monitoring is configured.
- A single event rarely provides enough evidence for a complete incident conclusion.

## 10. Screenshot Documentation

Suggested directory:

`screenshots/persistence/`

### Screenshot 1 — Persistence Detection Architecture

**Illustrative visual prompt:**

> Create a professional cybersecurity SOC architecture infographic titled "Windows Persistence Detection — MITRE ATT&CK". Show three branches: Scheduled Tasks T1053.005, Registry Run Keys T1547.001, and BITS Jobs T1197. Connect Windows endpoint telemetry through Splunk Universal Forwarder to Splunk Enterprise and a SOC analyst investigation workflow. Include relevant Windows event-log sources. Clearly label the visual "ILLUSTRATIVE ARCHITECTURE — NOT LIVE TELEMETRY". Use a dark navy and blue cybersecurity portfolio theme.

### Screenshot 2 — Scheduled Task Monitoring

**Illustrative visual prompt:**

> Create a professional Splunk-style SIEM dashboard for Windows scheduled task monitoring. Include an illustrative search for Windows Security Event ID 4698 and columns for timestamp, host, username, and task name. Use fictional placeholder data only. Add a visible banner stating "ILLUSTRATIVE MOCKUP — NOT ACTUAL EVENT EVIDENCE".

### Screenshot 3 — Registry Startup Monitoring

**Illustrative visual prompt:**

> Create an educational cybersecurity dashboard illustrating Windows registry startup monitoring. Show the registry path Software\Microsoft\Windows\CurrentVersion\Run, Sysmon Event ID 13, a Splunk detection search, and a SOC analyst reviewing the registry modification. Clearly label it "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY".

### Screenshot 4 — BITS Job Monitoring

**Illustrative visual prompt:**

> Create a cybersecurity infographic illustrating Windows Background Intelligent Transfer Service monitoring. Show a Windows endpoint, BITS Client Operational event logging, Splunk Universal Forwarder, Splunk Enterprise, and a SOC analyst investigating background transfer activity. Label the technique T1197 and clearly display "ILLUSTRATIVE WORKFLOW — NOT ACTUAL TEST RESULTS".

Illustrative images must not be represented as genuine lab screenshots or validated detection evidence.

## 11. Validation Status

| Validation Item | Status |
|---|---|
| MITRE ATT&CK technique mapping | Documented |
| Telemetry sources | Documented |
| Detection objectives | Documented |
| SPL detection templates | Provided |
| SOC investigation workflow | Documented |
| Actual persistence simulation | Not performed |
| Detection effectiveness testing | Not validated |
| Genuine screenshots | Not available |

## 12. Expected SOC Analyst Learning Outcomes

This section demonstrates knowledge of:

- Windows persistence mechanisms.
- Scheduled task monitoring.
- Registry startup monitoring.
- BITS operational logging.
- Sysmon telemetry analysis.
- Windows Security event investigation.
- Splunk SIEM searches.
- SPL detection engineering.
- Persistence investigation workflows.
- MITRE ATT&CK mapping.
- False-positive assessment.
- SOC investigation documentation.

## 13. Conclusion

Persistence monitoring is an important part of Windows endpoint threat detection.

By monitoring scheduled tasks, registry startup locations, and BITS jobs, SOC analysts can investigate changes that may allow suspicious activity to continue across system restarts or user logons.

This section establishes the detection foundation for three MITRE ATT&CK persistence techniques:

- T1053.005 — Scheduled Task.
- T1547.001 — Registry Run Keys / Startup Folder.
- T1197 — BITS Jobs.
