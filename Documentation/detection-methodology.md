# Detection Methodology — MITRE ATT&CK Simulation & Detection Lab

## 1. Introduction

Detection engineering is a fundamental component of Security Operations Center operations. It involves identifying potentially malicious activities through security telemetry, developing detection logic, analyzing event patterns, and improving monitoring capabilities.

This project follows a structured detection methodology based on Windows endpoint telemetry, Sysmon event monitoring, Splunk SIEM searches, and MITRE ATT&CK technique mapping.

The objective is to document how selected adversary behaviors can be identified and investigated using a consistent detection approach.

## 2. Detection Engineering Objectives

The detection methodology focuses on:

- Identifying observable behaviors associated with selected ATT&CK techniques.
- Determining relevant endpoint telemetry sources.
- Selecting appropriate Sysmon event identifiers.
- Developing Splunk SPL detection searches.
- Identifying suspicious process and command-line activity.
- Analyzing registry, file system, and network events.
- Reducing false positives through contextual analysis.
- Documenting investigation findings and detection limitations.

## 3. Detection Engineering Lifecycle

```mermaid
flowchart TD
    A["Understand ATT&CK Technique"]
    B["Identify Adversary Behavior"]
    C["Determine Observable Events"]
    D["Select Telemetry Sources"]
    E["Develop Detection Logic"]
    F["Review SPL Search Results"]
    G["Evaluate False Positives"]
    H["Document Investigation"]
    I["Recommend Detection Improvements"]

    A --> B --> C --> D --> E --> F --> G --> H --> I

    style A fill:#e8eaf6,stroke:#3949ab,color:#123
    style E fill:#dceeff,stroke:#2878b5,color:#123
    style G fill:#fff0d9,stroke:#c58a26,color:#123
    style I fill:#e1f5e8,stroke:#28834a,color:#123
```

## 4. Telemetry Sources

The project primarily uses Windows endpoint telemetry.

### 4.1 Sysmon Telemetry

Sysmon provides detailed endpoint activity records that can support detection development.

| Event ID | Event Description | Potential Detection Use |
|---|---|---|
| 1 | Process Creation | Suspicious process execution |
| 3 | Network Connection | Unexpected network activity |
| 7 | Image Loaded | Unusual DLL loading |
| 8 | CreateRemoteThread | Suspicious process interaction |
| 10 | Process Access | Unusual process access |
| 11 | File Create | Unexpected file creation |
| 12 | Registry Object Create/Delete | Registry changes |
| 13 | Registry Value Set | Persistence-related registry changes |
| 14 | Registry Key/Value Rename | Registry modification activity |
| 22 | DNS Query | Unusual DNS activity |

### 4.2 Windows Security and System Events

Additional Windows event sources may provide useful context.

Examples include:

- Account and authentication events.
- Process and service-related activity.
- Scheduled task events.
- System configuration changes.
- Windows security policy events.

Their availability depends on audit policy, event channel configuration, and forwarding settings.

## 5. Detection Logic Development

Each detection query should be developed around observable behavior rather than relying only on a suspicious process name.

The detection logic should consider:

### Process Context

- Process image.
- Parent process image.
- Command-line arguments.
- User account.
- Process creation time.
- Hostname.

### Registry Context

- Registry key.
- Registry value.
- Registry modification activity.
- Associated process.
- User context.

### Network Context

- Source host.
- Destination address.
- Destination port.
- Process associated with the connection.
- Network activity timestamp.

### File System Context

- File path.
- File name.
- Process responsible for file creation.
- File operation timestamp.

## 6. Splunk SPL Detection Framework

Splunk Search Processing Language (SPL) is used to search and analyze endpoint telemetry.

The following examples illustrate the general query structure. They are templates and require adaptation to the actual index, source, and field names.

### 6.1 Process Creation Monitoring

```spl
index=windows EventCode=1
| table _time host User Image ParentImage CommandLine
| sort - _time
```

**Purpose:** Review process creation events and examine parent-child process relationships.

### 6.2 PowerShell Activity Monitoring

```spl
index=windows EventCode=1
(Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| table _time host User Image ParentImage CommandLine
| sort - _time
```

**Purpose:** Identify PowerShell process execution and review associated command-line information.

### 6.3 Registry Modification Monitoring

```spl
index=windows EventCode=13
| table _time host Image TargetObject Details User
| sort - _time
```

**Purpose:** Review registry value modifications recorded by Sysmon.

### 6.4 Network Connection Monitoring

```spl
index=windows EventCode=3
| table _time host Image User DestinationIp DestinationPort Protocol
| sort - _time
```

**Purpose:** Examine endpoint network connections and associated processes.

### 6.5 File Creation Monitoring

```spl
index=windows EventCode=11
| table _time host Image TargetFilename User
| sort - _time
```

**Purpose:** Review file creation events and identify potentially unusual file activity.

**Important:** These example queries assume an illustrative `windows` index and Sysmon field names. Actual Splunk sourcetypes, index names, and field extractions must be adapted to the data source. A query returning no results does not establish that an activity was absent.

## 7. False-Positive Analysis

Not every unusual event represents malicious activity.

Legitimate system and administrative operations may generate events that resemble adversary behavior.

Examples include:

| Activity | Possible Legitimate Explanation |
|---|---|
| PowerShell execution | Administrative automation |
| Registry modification | Software installation or configuration |
| Scheduled task creation | System maintenance |
| Network connections | Normal application communication |
| File creation | Application updates or user activity |
| Process access | Legitimate diagnostic software |

Detection analysis should consider process context, user privileges, execution timing, expected system behavior, and associated events.

## 8. Detection Prioritization

Detection findings may be categorized using the following investigation priorities.

| Priority | Description | Suggested Response |
|---|---|---|
| Critical | Strong indicators of potentially severe compromise | Immediate investigation |
| High | Suspicious behavior with significant security relevance | Prompt investigation |
| Medium | Unusual behavior requiring additional context | Further analysis |
| Low | Low-confidence or informational activity | Routine review |

These priorities are illustrative investigation categories, not automatically assigned severity levels by Splunk.

## 9. Detection Validation

A detection should be considered validated only when supporting evidence is available.

The validation process should consider:

1. Whether the relevant telemetry was collected.
2. Whether the expected event fields were available.
3. Whether the SPL query executed correctly.
4. Whether the returned results matched the intended behavior.
5. Whether legitimate activities were considered.
6. Whether the detection limitations were documented.

### Validation Status Categories

| Status | Meaning |
|---|---|
| Not Tested | No validation has been performed |
| Illustrative | Detection logic is documented as an example |
| Validated | Supporting telemetry and search results have been verified |

## 10. Detection Improvement Recommendations

The following practices can improve detection quality:

- Maintain appropriate endpoint event collection.
- Review Sysmon configuration regularly.
- Use relevant process and command-line context.
- Correlate multiple event sources when available.
- Review false-positive patterns.
- Use ATT&CK mappings consistently.
- Document detection gaps.
- Refine searches to improve detection precision.
- Maintain clear investigation records.

## 11. Conclusion

This detection methodology establishes a structured approach to developing and documenting endpoint threat detections.

By combining Sysmon telemetry, Splunk SPL searches, and MITRE ATT&CK technique mapping, the project demonstrates important SOC detection engineering concepts.

The methodology emphasizes observable behavior, contextual investigation, false-positive awareness, and evidence-based reporting.

---

**Document:** Detection Methodology  
**Project:** MITRE ATT&CK Simulation & Detection Lab  
**Focus:** Detection Engineering | Sysmon | Splunk SPL | SOC Investigation
