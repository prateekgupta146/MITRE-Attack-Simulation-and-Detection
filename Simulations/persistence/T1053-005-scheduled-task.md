# T1053.005 — Scheduled Task

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1053.005 |
| Technique | Scheduled Task/Job: Scheduled Task |
| Tactic | Persistence |
| Platform | Windows |
| Primary Component | Windows Task Scheduler |
| Primary Telemetry | Windows Security Event Logs |
| Additional Telemetry | Sysmon Event ID 1 |
| SIEM Platform | Splunk Enterprise |
| Detection Language | SPL |

**MITRE ATT&CK Reference:** https://attack.mitre.org/techniques/T1053/005/

## 2. Description

Windows Task Scheduler is a built-in Windows component that allows applications and scripts to execute automatically based on configured schedules or triggers.

Administrators commonly use scheduled tasks for maintenance, software updates, backups, and system administration.

Adversaries may abuse scheduled tasks to establish persistence or execute commands at predetermined intervals or system events.

From a SOC analyst perspective, monitoring scheduled task creation and modification helps identify potentially unauthorized mechanisms that may allow programs to execute automatically.

This use case documents how scheduled task activity can be monitored and investigated using Windows event telemetry and Splunk SIEM.

## 3. Detection Objectives

The main objectives are:

1. Monitor scheduled task creation.
2. Identify scheduled task modifications.
3. Review task execution events.
4. Examine task names, actions, and triggers.
5. Identify unexpected executable paths.
6. Correlate task activity with process creation events.
7. Determine whether task changes are authorized.
8. Map suspicious activity to MITRE ATT&CK T1053.005.

## 4. Scheduled Task Persistence Concept

The following diagram illustrates the general relationship between scheduled tasks and automatic execution.

```mermaid id="t5x9km"
flowchart TD
    A["Windows Task Scheduler"] --> B["Task Configuration"]
    B --> C["Trigger or Schedule"]
    C --> D["Configured Program or Script"]
    D --> E["Process Execution"]
    E --> F["Windows Event Logging"]
    F --> G["Splunk Universal Forwarder"]
    G --> H["Splunk Enterprise"]
    H --> I["SOC Analyst Investigation"]
```

This is a conceptual diagram, not evidence of an actual task created in a Windows environment.

## 5. Windows Telemetry Sources

### 5.1 Windows Security Event ID 4698 — Scheduled Task Created

Event ID 4698 records the creation of a scheduled task when the relevant auditing is enabled.

Potentially useful information includes:

- Task name.
- Subject account.
- Event timestamp.
- Task XML information, where present.
- Endpoint information.

### 5.2 Windows Security Event ID 4702 — Scheduled Task Updated

Event ID 4702 records scheduled task updates.

Analysts can examine task modifications to identify unexpected changes to task actions, triggers, or configuration.

### 5.3 Windows Security Event ID 4699 — Scheduled Task Deleted

Event ID 4699 records scheduled task deletion.

This event may help establish changes to an existing scheduled task during an investigation.

### 5.4 Windows Security Event IDs 4700 and 4701

| Event ID | Description |
|---|---|
| 4700 | Scheduled task enabled |
| 4701 | Scheduled task disabled |

These events provide additional context about task state changes.

### 5.5 Sysmon Event ID 1 — Process Creation

Sysmon Event ID 1 may capture process execution associated with a scheduled task.

Useful fields include:

- Image.
- CommandLine.
- ParentImage.
- User.
- ProcessId.
- ParentProcessId.
- UtcTime.

**Important:** Process creation alone does not prove that Task Scheduler launched the process. Correlate with task-specific logs and available execution context.

## 6. Safe Scheduled Task Inspection Examples

The following commands are read-only inspection examples. They do not create, modify, or delete scheduled tasks.

### Example 1 — List Scheduled Tasks

```powershell
Get-ScheduledTask
```

**Purpose:** Lists scheduled tasks registered on the Windows endpoint.

### Example 2 — Inspect a Specific Task

```powershell
Get-ScheduledTask -TaskName "MicrosoftEdgeUpdateTaskMachineCore"
```

**Purpose:** Retrieves information about a task by name, if it exists.

The task name is an example and may not exist on every Windows system.

### Example 3 — Display Task Information

```powershell
Get-ScheduledTask | Select-Object TaskName, TaskPath, State
```

**Purpose:** Displays task names, paths, and current states.

### Example 4 — Review Task Details

```powershell
Get-ScheduledTask | Get-ScheduledTaskInfo
```

**Purpose:** Retrieves runtime information for registered scheduled tasks.

These commands are included as technical reference examples. No actual task inspection is claimed.

## 7. Splunk Detection Queries

The following SPL searches are illustrative templates.

**Assumptions:**

- The Splunk index is named `windows`.
- Windows Security logs are collected.
- The relevant auditing is enabled.
- Event IDs are extracted using the `EventCode` field.
- Task-related fields are available where specified.

### 7.1 Detect Scheduled Task Creation

```spl
index=windows EventCode=4698
| table _time host SubjectUserName TaskName
| sort - _time
```

**Detection objective:** Identify newly created scheduled tasks.

### 7.2 Detect Scheduled Task Modification

```spl
index=windows EventCode=4702
| table _time host SubjectUserName TaskName
| sort - _time
```

**Detection objective:** Identify changes to existing scheduled tasks.

### 7.3 Monitor Scheduled Task Deletion

```spl
index=windows EventCode=4699
| table _time host SubjectUserName TaskName
| sort - _time
```

**Detection objective:** Review scheduled task deletion activity.

### 7.4 Monitor Task Enable and Disable Events

```spl
index=windows (EventCode=4700 OR EventCode=4701)
| eval task_action=case(
    EventCode=4700, "Task Enabled",
    EventCode=4701, "Task Disabled"
)
| table _time host SubjectUserName task_action TaskName
| sort - _time
```

**Detection objective:** Review changes in scheduled task state.

### 7.5 Review Process Creation Associated With Task Activity

```spl
index=windows EventCode=1
| search ParentImage="*\\taskeng.exe"
    OR ParentImage="*\\taskhostw.exe"
    OR ParentImage="*\\svchost.exe"
| table _time host User Image CommandLine ParentImage ProcessId ParentProcessId
| sort - _time
```

**Detection objective:** Surface selected process relationships for investigation.

These parent processes can have legitimate uses beyond scheduled task execution. A match does not independently establish Task Scheduler involvement.

### 7.6 Review Scheduled Task-Related Events Together

```spl
index=windows
(EventCode=4698 OR EventCode=4702 OR EventCode=4699 OR EventCode=4700 OR EventCode=4701)
| eval task_event=case(
    EventCode=4698, "Task Created",
    EventCode=4702, "Task Updated",
    EventCode=4699, "Task Deleted",
    EventCode=4700, "Task Enabled",
    EventCode=4701, "Task Disabled"
)
| table _time host SubjectUserName task_event TaskName
| sort - _time
```

**Detection objective:** Provide a consolidated view of scheduled task configuration events.

**Field note:** Windows event XML may expose task details under different field names. Adapt `TaskName` and `SubjectUserName` to the fields extracted in your Splunk environment.

## 8. SOC Analyst Investigation Procedure

### Step 1 — Identify the Event

Determine whether the event represents task creation, modification, deletion, enabling, or disabling.

### Step 2 — Identify the Endpoint

Record the hostname, timestamp, and associated user.

### Step 3 — Review Task Details

Inspect:

- Task name.
- Task path.
- Task action.
- Configured executable.
- Arguments.
- Trigger or schedule.
- Task execution context.

### Step 4 — Examine the Executable Path

Determine whether the configured executable or script is expected for the endpoint.

Pay attention to unusual locations, unexpected filenames, and unauthorized software.

### Step 5 — Identify Related Process Activity

Review Sysmon Event ID 1 for potentially related process execution.

Examine parent-child relationships and command-line arguments.

### Step 6 — Correlate Other Events

Review relevant file, registry, network, and authentication activity around the task change.

### Step 7 — Determine Authorization

Compare the change with approved administrative work, software deployment, and change-management records.

### Step 8 — Document Findings

Record the event, task details, supporting evidence, assessment, and recommended action.

## 9. Investigation Workflow

```mermaid id="x4w7nz"
flowchart TD
    A["Scheduled Task Event"] --> B["Identify Event Type"]
    B --> C["Review Host and User"]
    C --> D["Inspect Task Configuration"]
    D --> E["Examine Executable and Arguments"]
    E --> F["Review Related Process Events"]
    F --> G["Correlate Additional Telemetry"]
    G --> H{"Authorized Change?"}
    H -->|Yes| I["Document Expected Activity"]
    H -->|No| J["Escalate Investigation"]
    H -->|Unclear| K["Collect Additional Evidence"]
    J --> L["Map to T1053.005"]
    K --> L
    I --> M["Close or Monitor"]
```

## 10. Potential False Positives

Legitimate scheduled task activity may be generated by:

- Windows operating-system maintenance.
- Software update services.
- Antivirus and endpoint security products.
- Backup applications.
- IT administration scripts.
- Enterprise endpoint management systems.
- Authorized automation.
- Application installation and configuration.

A task creation or modification event should not automatically be classified as malicious.

## 11. Detection Limitations

- Scheduled task auditing must be enabled.
- Event fields can vary depending on the Windows event schema.
- Task registration events do not establish malicious intent.
- Sysmon Event ID 1 does not independently prove the execution source.
- Some task activity may not be collected by the SIEM.
- Legitimate applications can create numerous scheduled tasks.
- Additional correlation may be necessary to identify the full execution chain.

## 12. Screenshot Documentation

Suggested directory:

`screenshots/persistence/`

### Screenshot 1 — Scheduled Task Creation Detection

**Illustrative visual prompt:**

> Create a professional Splunk-style SOC dashboard titled "Scheduled Task Creation Monitoring — T1053.005". Show an illustrative SPL search for Windows Security Event ID 4698. Include columns for timestamp, hostname, subject username, and task name. Use fictional placeholder event information only. Add a prominent label "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Use a modern dark navy cybersecurity dashboard theme.

### Screenshot 2 — Scheduled Task Investigation

**Illustrative visual prompt:**

> Create an educational SOC investigation infographic showing a Windows scheduled task configuration with task name, executable action, arguments, trigger, user context, and associated process information. Include Windows Security Event IDs 4698 and 4702 and Sysmon Event ID 1 as telemetry references. Clearly mark it "ILLUSTRATIVE INVESTIGATION — NOT ACTUAL LAB EVIDENCE".

### Screenshot 3 — Persistence Detection Workflow

**Illustrative visual prompt:**

> Create a professional cybersecurity flowchart for MITRE ATT&CK T1053.005. Include scheduled task event identification, task configuration review, executable path inspection, process correlation, authorization verification, and SOC incident documentation. Use a blue and dark navy visual style and label it "ILLUSTRATIVE WORKFLOW".

**Evidence note:** These visuals are illustrative only. Do not represent them as genuine event screenshots or proof of a completed simulation.

## 13. Validation Status

| Validation Item | Status |
|---|---|
| MITRE ATT&CK mapping | Documented |
| Scheduled task event references | Documented |
| Safe inspection commands | Provided |
| SPL detection templates | Provided |
| SOC investigation workflow | Documented |
| Actual task simulation | Not performed |
| Detection effectiveness testing | Not validated |
| Genuine screenshots | Not available |

## 14. Expected SOC Analyst Skills

This use case demonstrates knowledge of:

- Windows Task Scheduler.
- Persistence detection.
- Windows Security event analysis.
- Sysmon process monitoring.
- Splunk SIEM searches.
- SPL detection engineering.
- Process relationship analysis.
- Scheduled task investigation.
- False-positive assessment.
- MITRE ATT&CK mapping.
- SOC investigation documentation.

## 15. Conclusion

Scheduled task monitoring is an important part of Windows persistence detection.

By reviewing task creation, modification, deletion, and execution-related process activity, SOC analysts can identify potentially unauthorized mechanisms that may enable recurring execution.

This use case documents the detection approach for **MITRE ATT&CK T1053.005 — Scheduled Task**.
