# T1112 — Modify Registry

## 1. Technique Overview

| Attribute | Details |
|---|---|
| Technique ID | T1112 |
| Technique Name | Modify Registry |
| Tactic | Defense Evasion |
| Platform | Windows |
| Primary Monitoring Tools | Sysmon, Windows Event Logs, Splunk |
| Detection Focus | Suspicious Windows Registry key and value modifications |

### Description

The Windows Registry stores configuration information used by the operating system, applications, and services.

Registry modifications are a normal part of Windows administration and software operation. However, adversaries may also modify registry keys or values to change system behavior, weaken security configurations, or support other malicious activities.

From a SOC analyst's perspective, monitoring should focus on:

- Unexpected registry key creation or deletion.
- Unusual registry value modifications.
- Changes to security-sensitive configuration locations.
- Registry modifications performed by unexpected processes.
- Changes associated with suspicious user accounts.
- Registry activity correlated with other endpoint events.

**Important:** A registry modification alone does not establish malicious intent. Analysts must investigate the affected location, process, user, and surrounding activity.

---

## 2. MITRE ATT&CK Mapping

| Attribute | Value |
|---|---|
| ATT&CK Technique | T1112 |
| Technique Name | Modify Registry |
| Tactic | Defense Evasion |
| Platform | Windows |
| Detection Objective | Identify and investigate suspicious registry modifications |

Reference: https://attack.mitre.org/techniques/T1112/

---

## 3. Detection Objectives

The primary objectives are:

1. Monitor Windows Registry key and value modifications.
2. Identify the process responsible for a change, where available.
3. Review affected registry paths.
4. Identify unusual modifications to security-sensitive locations.
5. Correlate registry activity with process creation.
6. Establish expected registry modification baselines.
7. Preserve relevant event records and document findings.

---

## 4. Monitoring Architecture

```mermaid id="9q8n6w"
flowchart TD
    A["Windows Endpoint"] --> B["Registry Activity"]

    B --> C["Sysmon Event ID 12"]
    B --> D["Sysmon Event ID 13"]
    B --> E["Sysmon Event ID 14"]

    C --> F["Splunk Universal Forwarder"]
    D --> F
    E --> F

    F --> G["Splunk SIEM"]

    G --> H["Registry Monitoring Queries"]
    H --> I["Candidate Events"]

    I --> J["SOC Analyst Investigation"]

    J --> K["Process and User Correlation"]
    K --> L["Registry Path Review"]
    L --> M["Evidence Preservation"]
    M --> N["Incident Documentation"]
```

---

## 5. Relevant Telemetry

### Sysmon Registry Event IDs

| Event ID | Description | Monitoring Purpose |
|---|---|---|
| 12 | Registry object create/delete | Identify registry key or object creation and deletion |
| 13 | Registry value set | Identify registry value modifications |
| 14 | Registry key/value rename | Identify registry key or value rename activity |

### Supporting Telemetry

| Data Source | Information | Purpose |
|---|---|---|
| Sysmon | Event ID 1 | Process creation and command-line context |
| Sysmon | Event ID 12 | Registry object changes |
| Sysmon | Event ID 13 | Registry value modifications |
| Sysmon | Event ID 14 | Registry renaming |
| Windows Security Logs | Relevant security events | Additional investigation context |
| PowerShell Operational | Event ID 4104, when enabled | Review relevant PowerShell script-block activity |

**Important:** Sysmon Events 12, 13, and 14 monitor registry modifications. They do not provide general visibility into registry reads.

### Important Fields

| Field | Purpose |
|---|---|
| UtcTime | Event timestamp |
| Computer | Endpoint generating the event |
| User | Associated user account |
| Image | Process responsible for the event |
| ProcessId | Process identifier |
| ProcessGuid | Process correlation identifier |
| EventType | Type of registry operation |
| TargetObject | Registry key or value involved |
| Details | Additional event details, where available |

Field names depend on Sysmon event formatting and Splunk extraction.

---

## 6. Illustrative Windows Registry Monitoring

The following PowerShell examples are read-only. They demonstrate how an analyst can inspect registry information.

### Example 1: Inspect a Registry Location

```powershell
Get-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" |
Select-Object Name
```

**Purpose:** Display the selected registry key.

### Example 2: Review Registry Values

```powershell
Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" |
Select-Object ProductName, DisplayVersion, CurrentBuild
```

**Purpose:** Inspect selected operating-system registry values.

### Example 3: Check Registry Key Availability

```powershell
Test-Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
```

**Purpose:** Check whether the selected registry path exists.

**Safety note:** These examples only inspect registry information. They do not create, modify, rename, or delete registry keys or values.

---

## 7. Splunk Detection Queries

The following SPL examples are illustrative templates.

Assumptions:

- Sysmon events are stored in `index=windows`.
- `EventCode` represents the event ID.
- Registry event fields are extracted.
- Sysmon registry monitoring is appropriately configured.

### Query 1: Identify Registry Modifications

```spl
index=windows (EventCode=12 OR EventCode=13 OR EventCode=14)
| table _time host User Image EventCode EventType TargetObject Details
| sort - _time
```

**Objective:** Review registry creation, deletion, value modification, and rename activity.

### Query 2: Identify Registry Value Modifications

```spl
index=windows EventCode=13
| table _time host User Image ProcessGuid ProcessId TargetObject Details
| sort - _time
```

**Objective:** Focus on registry value-setting events.

### Query 3: Review Registry Activity by Process

```spl
index=windows (EventCode=12 OR EventCode=13 OR EventCode=14)
| stats count
    values(TargetObject) as RegistryObjects
    values(User) as Users
    values(EventCode) as EventTypes
    by host Image ProcessGuid
| sort - count
```

**Objective:** Summarize registry activity by endpoint and process.

### Query 4: Review Registry Modifications by Selected Processes

```spl
index=windows (EventCode=12 OR EventCode=13 OR EventCode=14)
| search Image="*\\powershell.exe"
    OR Image="*\\pwsh.exe"
    OR Image="*\\reg.exe"
| table _time host User Image EventCode TargetObject Details ProcessGuid
| sort - _time
```

**Objective:** Review registry activity associated with selected administrative utilities.

**Limitation:** These processes are also used for legitimate administration. Their presence is not proof of malicious behavior.

### Query 5: Identify Frequently Modified Registry Objects

```spl
index=windows (EventCode=12 OR EventCode=13 OR EventCode=14)
| stats count
    values(Image) as AssociatedProcesses
    values(User) as AssociatedUsers
    by host TargetObject
| sort - count
```

**Objective:** Identify registry objects with frequent recorded changes for baseline analysis.

**Detection caveat:** These queries surface candidate events. They do not determine whether a registry modification is authorized or malicious.

---

## 8. SOC Analyst Investigation Procedure

### Step 1 — Identify the Registry Event

Review the relevant Sysmon Event ID 12, 13, or 14 record.

Record:

- Timestamp.
- Hostname.
- User account.
- Process image.
- Process identifier.
- Event type.
- Target registry object.

### Step 2 — Examine the Registry Location

Determine:

- Whether the key or value is security-sensitive.
- Whether the location is normally modified.
- Whether the change is consistent with expected application behavior.
- Whether the registry path is associated with system configuration or application settings.

### Step 3 — Investigate the Responsible Process

Review the process image and associated process creation event.

Consider:

- Executable path.
- Parent process.
- Command-line arguments.
- User context.
- Process signature and hash, where available.

### Step 4 — Correlate Other Telemetry

Review nearby events for:

- PowerShell execution.
- Command-shell activity.
- File creation or deletion.
- Scheduled task activity.
- Other registry modifications.
- Unexpected network connections.

### Step 5 — Assess the Change

Determine whether the modification is:

- Expected operating-system activity.
- Authorized administrative activity.
- Legitimate software installation or update.
- Suspicious activity requiring further investigation.

### Step 6 — Preserve Evidence

Preserve relevant Sysmon records, process details, timestamps, and registry information according to organizational procedures.

Avoid making additional registry changes before collecting relevant evidence.

### Investigation Flowchart

```mermaid
flowchart TD
    A["Registry Modification Event"] --> B["Review Event ID 12, 13, or 14"]
    B --> C["Identify Target Registry Object"]
    C --> D["Review User and Process"]

    D --> E["Inspect Parent Process and Command Line"]
    E --> F["Correlate Related Endpoint Events"]

    F --> G{"Suspicious Context?"}

    G -->|No| H["Document Expected Change"]
    G -->|Yes| I["Preserve Evidence"]

    I --> J["Assess Security Impact"]
    J --> K["Escalate According to SOC Procedure"]

    H --> L["Complete Investigation Record"]
    K --> L
```

---

## 9. False Positive Considerations

Registry modifications are common in Windows environments.

| Activity | Possible Benign Explanation |
|---|---|
| Registry value modification | Normal application configuration |
| Registry key creation | Software installation |
| Registry key deletion | Application uninstallation |
| Registry value update | Windows updates or configuration changes |
| PowerShell-related registry activity | Authorized administration |
| Frequent registry modifications | Normal software or operating-system behavior |

Analysts should consider the affected registry location, process, user, timing, and related activity before classifying an event.

---

## 10. Recommended Detection Improvements

- Configure appropriate Sysmon registry monitoring.
- Monitor relevant security-sensitive registry locations.
- Collect Event IDs 12, 13, and 14.
- Collect process creation events for correlation.
- Establish normal registry modification baselines.
- Monitor unusual administrative utilities and scripts.
- Forward relevant Windows events to Splunk.
- Tune queries to reduce false positives.
- Document registry monitoring coverage and limitations.

---

## 11. Screenshots and Visual Documentation

The following prompts are for educational illustrations only. They must not be presented as actual registry changes or live detection evidence.

### Screenshot 1 — Sysmon Registry Event

**Prompt:**

Create a professional cybersecurity SOC dashboard illustration showing fictional Sysmon registry monitoring events with Event IDs 12, 13, and 14. Display timestamps, hostname, username, process image, event type, TargetObject, and Details. Use fictional sample values and include a prominent watermark: "ILLUSTRATIVE MOCKUP — NOT REAL LAB EVIDENCE".

### Screenshot 2 — Splunk Registry Monitoring

**Prompt:**

Create a Splunk-inspired SIEM dashboard illustration showing a fictional search for Sysmon Event ID 13 registry value modifications. Include a search bar, event timeline, host, user, process image, registry path, and event details. Clearly label the image: "ILLUSTRATIVE MOCKUP — NOT REAL LAB EVIDENCE".

### Screenshot 3 — Registry Investigation Workflow

**Prompt:**

Create a professional SOC investigation workflow illustration showing a registry modification event moving through process identification, registry path analysis, event correlation, evidence preservation, and incident documentation. Use a clean cybersecurity operations design. Include the label: "ILLUSTRATIVE MOCKUP — NOT REAL LAB EVIDENCE".

---

## 12. Validation Status

| Component | Documentation | Actual Validation |
|---|---|---|
| Sysmon Event ID 12 | Documented | Not validated |
| Sysmon Event ID 13 | Documented | Not validated |
| Sysmon Event ID 14 | Documented | Not validated |
| Registry path monitoring | Documented | Not validated |
| Process correlation | Documented | Not validated |
| Splunk SPL queries | Provided | Not validated |
| SOC investigation workflow | Documented | Not validated |

No live registry modification simulation, event collection, or detection validation is claimed.

---

## 13. Key Learning Outcomes

This technique demonstrates knowledge of:

- MITRE ATT&CK T1112.
- Windows Registry fundamentals.
- Sysmon registry monitoring.
- Registry key and value modification analysis.
- Windows process investigation.
- Splunk SPL-based threat hunting.
- Event correlation.
- Evidence preservation.
- SOC incident documentation.

---

## 14. Conclusion

Windows Registry modifications are common in normal system and application operations, but unexpected changes can also be relevant to Defense Evasion investigations.

By monitoring Sysmon Event IDs 12, 13, and 14, examining affected registry locations, and correlating process information in Splunk, SOC analysts can investigate potentially suspicious configuration changes.

A strong investigation considers the complete endpoint context rather than treating every registry modification as malicious.
