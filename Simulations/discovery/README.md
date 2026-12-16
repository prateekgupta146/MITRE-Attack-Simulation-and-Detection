# Discovery Techniques — MITRE ATT&CK Simulation & Detection

## 1. Overview

Discovery is a MITRE ATT&CK tactic in which an adversary attempts to understand the compromised system, its users, configuration, processes, network environment, and available resources.

This section documents 14 Discovery techniques and explains how their associated behaviors can be identified through Windows telemetry, Sysmon, and Splunk.

The objective is to demonstrate how a SOC analyst can recognize discovery-related activity, investigate suspicious patterns, and correlate endpoint events with MITRE ATT&CK.

**Platform:** Windows 11  
**Monitoring:** Sysmon  
**SIEM:** Splunk Enterprise  
**Adversary simulation reference:** Kali Linux and Atomic Red Team  
**ATT&CK tactic:** Discovery

> **Documentation note:** This repository describes a reference lab and its detection logic. Commands and SPL queries are illustrative templates, not proof that simulations were executed or detections were validated.

---

## 2. Discovery Techniques Covered

| No. | Technique ID | Technique Name |
|---|---|---|
| 1 | T1033 | System Owner/User Discovery |
| 2 | T1082 | System Information Discovery |
| 3 | T1057 | Process Discovery |
| 4 | T1016 | System Network Configuration Discovery |
| 5 | T1049 | System Network Connections Discovery |
| 6 | T1087.001 | Account Discovery: Local Account |
| 7 | T1069.001 | Permission Groups Discovery: Local Groups |
| 8 | T1135 | Network Share Discovery |
| 9 | T1083 | File and Directory Discovery |
| 10 | T1012 | Query Registry |
| 11 | T1124 | System Time Discovery |
| 12 | T1201 | Password Policy Discovery |
| 13 | T1518.001 | Security Software Discovery |
| 14 | T1120 | Peripheral Device Discovery |

MITRE ATT&CK reference:  
https://attack.mitre.org/tactics/TA0007/

---

## 3. Discovery Monitoring Architecture

The following diagram represents the logical telemetry and detection workflow.

```mermaid
flowchart TD
    A["Discovery Activity"] --> B["Windows 11 Endpoint"]
    B --> C["Windows Event Logging"]
    B --> D["Sysmon Telemetry"]
    C --> E["Splunk Universal Forwarder"]
    D --> E
    E --> F["Splunk Enterprise"]
    F --> G["SPL Detection Searches"]
    G --> H["SOC Analyst Investigation"]
    H --> I["MITRE ATT&CK Mapping"]
    I --> J["Incident Documentation"]
```

---

## 4. Detection Approach

Discovery activity is monitored by examining endpoint behavior and identifying commands or processes associated with system enumeration.

### Primary telemetry sources

| Telemetry Source | Monitoring Purpose |
|---|---|
| Sysmon Event ID 1 | Process creation and command-line activity |
| Sysmon Event ID 3 | Network connections, when configured |
| Sysmon Event ID 12 | Registry object creation/deletion |
| Sysmon Event ID 13 | Registry value modification |
| Sysmon Event ID 22 | DNS query activity |
| Windows Security Logs | Account and security-related activity, depending on audit configuration |
| Windows System Logs | System configuration and operating-system events |
| PowerShell Operational Logs | PowerShell execution and script-block activity, when enabled |

**Important:** Not every Discovery technique produces a dedicated Sysmon event. Some techniques require command-line telemetry, Windows auditing, PowerShell logging, or application-specific monitoring.

---

## 5. Illustrative Discovery Commands

The following examples demonstrate ordinary Windows administrative enumeration commands that may be relevant to Discovery detection.

These are documentation examples, not recorded lab results.

| Command | Associated Technique |
|---|---|
| `whoami` | T1033 |
| `systeminfo` | T1082 |
| `tasklist` | T1057 |
| `ipconfig /all` | T1016 |
| `netstat -ano` | T1049 |
| `net user` | T1087.001 |
| `net localgroup` | T1069.001 |
| `net share` | T1135 |
| `dir` | T1083 |
| `reg query` | T1012 |
| `date /t` and `time /t` | T1124 |
| `net accounts` | T1201 |

Commands alone do not establish malicious intent. Analysts should evaluate the initiating process, user context, command-line arguments, execution frequency, parent process, and surrounding activity.

---

## 6. Example Splunk Detection Search

The following SPL query provides an illustrative starting point for identifying common Discovery-related processes.

```spl
index=windows EventCode=1
(
    Image="*\\whoami.exe"
    OR Image="*\\systeminfo.exe"
    OR Image="*\\tasklist.exe"
    OR Image="*\\ipconfig.exe"
    OR Image="*\\netstat.exe"
    OR Image="*\\net.exe"
)
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

### Query purpose

- Identify process creation events associated with common enumeration utilities.
- Review the user account executing each process.
- Examine command-line arguments.
- Identify the parent process responsible for launching the command.
- Establish whether the activity is consistent with normal administration or requires further investigation.

**Field and index assumptions:** This example assumes an index named `windows`, Sysmon process-creation events normalized to `EventCode=1`, and fields such as `Image`, `CommandLine`, and `ParentImage`. Actual field names depend on Splunk ingestion and field extraction configuration.

---

## 7. SOC Analyst Investigation Workflow

```mermaid
flowchart TD
    A["Discovery-Related Event Detected"] --> B["Review Process Name"]
    B --> C["Examine Command-Line Arguments"]
    C --> D["Identify User and Host"]
    D --> E["Review Parent Process"]
    E --> F["Correlate Nearby Events"]
    F --> G{"Suspicious Context?"}
    G -->|Yes| H["Escalate for Investigation"]
    G -->|No| I["Document Benign Activity"]
    H --> J["Map to MITRE ATT&CK"]
    J --> K["Prepare Investigation Report"]
```

### Investigation checklist

1. Identify the affected endpoint.
2. Record the event timestamp.
3. Identify the executing user.
4. Review the process name and full command line.
5. Examine the parent process.
6. Check whether similar commands were executed repeatedly.
7. Correlate activity with other endpoint events.
8. Determine whether the behavior is expected or suspicious.
9. Record the relevant MITRE ATT&CK technique.
10. Document findings and recommended actions.

---

## 8. Potential False Positives

Discovery commands are frequently used by legitimate administrators, IT support teams, software installers, and monitoring tools.

Potential false-positive scenarios include:

- Routine IT troubleshooting.
- System inventory collection.
- Endpoint monitoring software.
- Scheduled administrative scripts.
- Software installation and maintenance.
- Authorized security assessments.

A process name by itself should not be treated as sufficient evidence of compromise.

---

## 9. Screenshot and Visual Documentation

Suggested repository image location:

`../../screenshots/discovery/`

### Suggested visuals

**Visual 1 — Discovery Detection Workflow**

Prompt:

> Create a professional cybersecurity documentation infographic illustrating a Windows 11 endpoint generating Discovery-related telemetry, Sysmon collecting process events, Splunk receiving logs, and a SOC analyst investigating suspicious enumeration activity. Use a clean blue-and-dark-gray SOC dashboard theme, clear labels, simple icons, and readable arrows. Add a visible label: "ILLUSTRATIVE ARCHITECTURE — NOT LIVE TELEMETRY". Do not include fabricated event counts, timestamps, hostnames, or detection results.

**Visual 2 — Discovery Technique Coverage**

Prompt:

> Create a clean MITRE ATT&CK Discovery tactic coverage infographic showing 14 technique IDs: T1033, T1082, T1057, T1016, T1049, T1087.001, T1069.001, T1135, T1083, T1012, T1124, T1201, T1518.001, and T1120. Use a professional cybersecurity portfolio style with clearly readable labels. Add the heading "DISCOVERY TECHNIQUES — DOCUMENTATION OVERVIEW". Label it "ILLUSTRATIVE VISUAL".

**Evidence standard:** These visuals are explanatory mockups only. They must not be presented as genuine Splunk screenshots, executed simulations, or validated detection evidence. Genuine evidence requires actual lab screenshots.

---

## 10. Individual Technique Documentation

Each technique will have a separate Markdown file containing:

1. MITRE ATT&CK technique identification.
2. Description and behavior.
3. Safe simulation concept.
4. Relevant Windows commands or telemetry.
5. Sysmon and Windows event considerations.
6. Splunk SPL detection query.
7. SOC investigation procedure.
8. False-positive analysis.
9. Screenshot or visual documentation prompt.
10. Validation status and limitations.

### Planned technique files

```text
simulations/
└── discovery/
    ├── README.md
    ├── T1033-system-owner-user-discovery.md
    ├── T1082-system-information-discovery.md
    ├── T1057-process-discovery.md
    ├── T1016-system-network-configuration-discovery.md
    ├── T1049-system-network-connections-discovery.md
    ├── T1087-001-local-account-discovery.md
    ├── T1069-001-local-group-discovery.md
    ├── T1135-network-share-discovery.md
    ├── T1083-file-and-directory-discovery.md
    ├── T1012-query-registry.md
    ├── T1124-system-time-discovery.md
    ├── T1201-password-policy-discovery.md
    ├── T1518-001-security-software-discovery.md
    └── T1120-peripheral-device-discovery.md
```

---

## 11. Validation Status

| Validation Item | Status |
|---|---|
| Technique documentation structure | Documented |
| MITRE technique mapping | Documented |
| Detection logic examples | Illustrative |
| Sysmon telemetry requirements | Documented |
| Splunk integration | Not independently verified |
| Attack simulation execution | Not performed |
| Detection effectiveness | Not validated |
| Genuine screenshots | Not available |

## 12. Expected SOC Learning Outcomes

This section demonstrates the documentation and analytical approach required to:

- Understand the MITRE ATT&CK Discovery tactic.
- Recognize common Windows enumeration behavior.
- Interpret Sysmon process-creation telemetry.
- Develop Splunk searches for suspicious activity.
- Investigate user, process, and endpoint context.
- Identify potential false positives.
- Document findings using MITRE ATT&CK references.

**Conclusion:** Discovery monitoring provides important visibility into how activity on an endpoint may reveal system, user, network, and security information. Effective detection requires contextual analysis rather than relying solely on individual commands or process names.
