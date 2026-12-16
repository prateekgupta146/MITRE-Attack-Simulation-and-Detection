# T1547.001 — Registry Run Keys / Startup Folder

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1547.001 |
| Technique | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder |
| Tactic | Persistence |
| Platform | Windows |
| Primary Components | Windows Registry and Startup Folders |
| Primary Telemetry | Sysmon Registry Events |
| Additional Telemetry | Windows Security and Process Creation Logs |
| SIEM Platform | Splunk Enterprise |
| Detection Language | SPL |

**MITRE ATT&CK Reference:** https://attack.mitre.org/techniques/T1547/001/

## 2. Description

Windows supports automatic application execution through registry-based startup locations and designated Startup folders.

These mechanisms allow legitimate applications to launch automatically when a user logs in or the system starts.

Adversaries may abuse these locations to establish persistence by registering an executable or script for automatic execution.

From a SOC analyst perspective, monitoring startup-related registry and folder changes helps identify potentially unauthorized modifications that could allow suspicious programs to execute repeatedly.

This use case documents how registry startup changes can be monitored, investigated, and mapped to MITRE ATT&CK using Sysmon and Splunk.

## 3. Detection Objectives

The main objectives are:

1. Monitor changes to Windows Run and RunOnce registry locations.
2. Identify registry values that reference unexpected executables.
3. Review registry modification events.
4. Investigate changes to Startup folders.
5. Identify the process responsible for a registry modification where telemetry permits.
6. Correlate registry changes with file creation and process execution.
7. Determine whether startup configuration changes are authorized.
8. Map suspicious activity to MITRE ATT&CK T1547.001.

## 4. Windows Persistence Locations

### 4.1 Common Registry Locations

The following are examples of Windows startup-related registry locations.

| Registry Location | Scope |
|---|---|
| `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` | Current user |
| `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce` | Current user, one-time execution |
| `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` | Local machine |
| `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce` | Local machine, one-time execution |
| `HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run` | 32-bit application compatibility context on 64-bit Windows |

These locations may vary in relevance depending on Windows version and application architecture.

### 4.2 Startup Folders

Windows also provides Startup folders that can contain shortcuts or applications configured to launch during user logon.

Common paths include:

**Current user:**

```text
%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup
```

**All users:**

```text
%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup
```

Unexpected files or shortcuts in these locations should be investigated in context.

## 5. Detection Architecture

```mermaid id="g4n9xv"
flowchart TD
    A["Windows 11 Endpoint"] --> B["Startup Configuration Change"]
    B --> C["Registry Run Key Modification"]
    B --> D["Startup Folder Modification"]
    C --> E["Sysmon Registry Telemetry"]
    D --> F["File System Telemetry"]
    E --> G["Splunk Universal Forwarder"]
    F --> G
    G --> H["Splunk Enterprise"]
    H --> I["SPL Detection Searches"]
    I --> J["SOC Analyst Investigation"]
    J --> K["MITRE ATT&CK T1547.001"]
```

This is a logical detection architecture, not evidence of a deployed or tested environment.

## 6. Windows Telemetry Sources

### 6.1 Sysmon Event ID 12 — Registry Object Create and Delete

Records selected registry key and value creation or deletion activity.

### 6.2 Sysmon Event ID 13 — Registry Value Set

Records registry value-setting activity.

This is particularly useful for monitoring changes to configured startup registry values.

### 6.3 Sysmon Event ID 14 — Registry Object Rename

Records selected registry key and value rename activity.

### 6.4 Sysmon Event ID 1 — Process Creation

Can provide process execution context for activity associated with a registry change.

Useful fields include:

- Image.
- CommandLine.
- User.
- ProcessId.
- ParentImage.
- ParentProcessId.
- UtcTime.

### 6.5 Sysmon Event ID 11 — File Creation

Can provide supporting file-creation telemetry when a file or shortcut is placed in a monitored Startup folder.

**Important:** Event ID 11 records file creation, not every file modification, deletion, or access. Appropriate monitoring and additional telemetry are required for broader Startup-folder coverage.

## 7. Safe Registry Inspection Examples

The following PowerShell examples are read-only. They inspect existing startup registry locations and do not create or modify persistence entries.

### Example 1 — Inspect Current User Run Key

```powershell id="q2rm7a"
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
```

**Purpose:** Displays values configured in the current user's Run key.

### Example 2 — Inspect Machine Run Key

```powershell id="x9k3tw"
Get-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
```

**Purpose:** Displays values configured in the machine-wide Run key.

### Example 3 — Inspect Current User RunOnce Key

```powershell id="j6z5pd"
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
```

**Purpose:** Reviews the current user's RunOnce values, if the key exists.

### Example 4 — List Current User Startup Folder

```powershell id="m8w4qn"
Get-ChildItem -Path "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
```

**Purpose:** Lists items in the current user's Startup folder.

### Example 5 — List All Users Startup Folder

```powershell id="c5f2yb"
Get-ChildItem -Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
```

**Purpose:** Lists items in the shared Startup folder.

These commands are provided as inspection examples only. Their output has not been collected or validated for this project.

## 8. Splunk Detection Queries

The following SPL searches are illustrative templates.

**Assumptions:**

- The Splunk index is named `windows`.
- Sysmon events are collected.
- Registry monitoring includes the relevant startup locations.
- Registry value-set events use `EventCode=13`.
- Field extraction provides `TargetObject`, `Details`, `Image`, and `User`.

### 8.1 Detect Current User Run Key Modifications

```spl id="w7m4nx"
index=windows EventCode=13
TargetObject="*\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\*"
| table _time host User Image TargetObject Details
| sort - _time
```

**Detection objective:** Identify changes to current-user Run key values.

### 8.2 Detect RunOnce Registry Modifications

```spl id="z3q6va"
index=windows EventCode=13
TargetObject="*\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\*"
| table _time host User Image TargetObject Details
| sort - _time
```

**Detection objective:** Review modifications to RunOnce registry values.

### 8.3 Detect Machine-Wide Run Key Modifications

```spl id="b8x5kr"
index=windows EventCode=13
TargetObject="*\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\*"
| table _time host User Image TargetObject Details
| sort - _time
```

**Detection objective:** Identify changes to machine-wide Run key values.

### 8.4 Review Registry Create, Set, and Rename Events

```spl id="v4p7mz"
index=windows (EventCode=12 OR EventCode=13 OR EventCode=14)
TargetObject="*\\CurrentVersion\\Run*"
| eval registry_action=case(
    EventCode=12, "Registry Object Create/Delete",
    EventCode=13, "Registry Value Set",
    EventCode=14, "Registry Object Rename"
)
| table _time host User Image registry_action TargetObject Details
| sort - _time
```

**Detection objective:** Provide a broader view of relevant startup registry activity.

Note that Event ID 12 can represent creation or deletion. Review the original event details to determine the precise operation.

### 8.5 Review Startup Folder File Creation

```spl id="f6t9qw"
index=windows EventCode=11
TargetFilename="*\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\*"
| table _time host User Image TargetFilename
| sort - _time
```

**Detection objective:** Identify file creation in monitored Startup folder locations.

The query depends on Sysmon Event ID 11 collection and the extracted `TargetFilename` field.

### 8.6 Correlate Registry Changes With Process Creation

```spl id="a1k8yd"
index=windows (EventCode=1 OR EventCode=13)
| eval event_type=case(
    EventCode=1, "Process Creation",
    EventCode=13, "Registry Value Set"
)
| search Image="*\\reg.exe"
    OR Image="*\\powershell.exe"
    OR Image="*\\pwsh.exe"
    OR TargetObject="*\\CurrentVersion\\Run*"
| table _time host User event_type Image CommandLine TargetObject Details
| sort 0 _time
```

**Detection objective:** Review selected process and registry events together.

This is an event review search, not a guaranteed causal correlation between a process and a registry modification.

## 9. SOC Analyst Investigation Procedure

### Step 1 — Identify the Registry Event

Determine which registry location was changed and identify the event type.

### Step 2 — Identify the Endpoint and User

Record the hostname, user context, and event timestamp.

### Step 3 — Inspect the Registry Value

Review the value name and configured data.

Determine whether it references an expected application or an unfamiliar executable or script.

### Step 4 — Examine the Referenced File

Where appropriate, inspect:

- File path.
- File name.
- Digital signature.
- File hash.
- File creation time.
- File reputation using approved security tools.

### Step 5 — Review the Responsible Process

Inspect the Sysmon event fields to identify the process associated with the registry change, where available.

### Step 6 — Investigate Startup Folder Activity

Review relevant file creation and folder monitoring events.

### Step 7 — Correlate Additional Telemetry

Review process creation, network connections, authentication events, and related registry activity.

### Step 8 — Assess and Document

Determine whether the modification is authorized, suspicious, or inconclusive.

Document the evidence and map suspicious behavior to T1547.001.

## 10. SOC Investigation Workflow

```mermaid id="p5w8jk"
flowchart TD
    A["Startup Registry or Folder Event"] --> B["Identify Host and User"]
    B --> C["Review Registry Path or File"]
    C --> D["Inspect Configured Executable"]
    D --> E["Review Responsible Process"]
    E --> F["Correlate Endpoint Telemetry"]
    F --> G{"Authorized Change?"}
    G -->|Yes| H["Document Expected Activity"]
    G -->|No| I["Escalate Investigation"]
    G -->|Unclear| J["Collect More Evidence"]
    I --> K["Map to T1547.001"]
    J --> K
    H --> L["Close or Monitor"]
```

## 11. Potential False Positives

Legitimate startup configuration changes may be generated by:

- Software installation.
- Application updates.
- User-installed applications.
- Enterprise endpoint management.
- Authorized login automation.
- Security software.
- Desktop synchronization applications.
- Operating-system maintenance.

A registry modification or Startup-folder file creation does not independently prove malicious persistence.

## 12. Detection Limitations

- Sysmon registry event coverage depends on the configured rules.
- Event ID 13 records value-setting activity, not all registry reads.
- Registry event telemetry may not explain why a change occurred.
- Event ID 11 does not capture every type of file modification or deletion.
- Startup-folder monitoring requires appropriate file-system telemetry.
- Legitimate applications frequently modify startup locations.
- Additional context is necessary to establish whether a change is unauthorized.

## 13. Screenshot Documentation

Suggested directory:

`screenshots/persistence/`

### Screenshot 1 — Registry Run Key Monitoring

**Illustrative visual prompt:**

> Create a professional SOC analyst Splunk dashboard titled "Registry Run Key Monitoring — T1547.001". Show an illustrative SPL search filtering Sysmon Event ID 13 for Windows CurrentVersion Run registry locations. Include columns for timestamp, hostname, username, process image, TargetObject, and Details. Use fictional placeholder values only. Clearly display "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Use a modern dark navy cybersecurity dashboard theme.

### Screenshot 2 — Windows Registry Startup Locations

**Illustrative visual prompt:**

> Create an educational Windows cybersecurity infographic showing the relationship between Windows Registry Run keys, RunOnce keys, and Startup folders. Include current-user and machine-wide examples, and explain how automatic application execution can occur during logon. Label the technique T1547.001 and clearly display "ILLUSTRATIVE DIAGRAM — NOT ACTUAL SYSTEM EVIDENCE".

### Screenshot 3 — Registry Change Investigation

**Illustrative visual prompt:**

> Create a professional SOC investigation workflow infographic for Windows startup persistence. Include registry event identification, value inspection, executable path analysis, file review, responsible-process investigation, telemetry correlation, authorization assessment, and incident documentation. Reference Sysmon Event IDs 1, 11, 12, 13, and 14. Clearly label it "ILLUSTRATIVE WORKFLOW".

**Evidence note:** These visuals are illustrative only. Do not represent them as genuine Windows or Splunk evidence.

## 14. Validation Status

| Validation Item | Status |
|---|---|
| MITRE ATT&CK mapping | Documented |
| Registry startup locations | Documented |
| Safe registry inspection examples | Provided |
| Sysmon telemetry references | Documented |
| SPL detection templates | Provided |
| SOC investigation workflow | Documented |
| Actual registry simulation | Not performed |
| Detection effectiveness testing | Not validated |
| Genuine screenshots | Not available |

## 15. Expected SOC Analyst Skills

This use case demonstrates knowledge of:

- Windows Registry monitoring.
- Startup persistence mechanisms.
- Sysmon registry event analysis.
- Windows endpoint telemetry.
- Splunk SIEM searches.
- SPL detection engineering.
- Registry value investigation.
- File and process correlation.
- False-positive assessment.
- MITRE ATT&CK mapping.
- SOC investigation documentation.

## 16. Conclusion

Monitoring Windows Registry Run keys and Startup folders is an important part of endpoint persistence detection.

By investigating startup-related registry modifications, file creation events, and associated process activity, SOC analysts can identify potentially unauthorized changes that may allow applications to execute automatically.

This use case documents the detection approach for **MITRE ATT&CK T1547.001 — Registry Run Keys / Startup Folder**.
