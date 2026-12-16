# T1016 — System Network Configuration Discovery

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1016 |
| Technique Name | System Network Configuration Discovery |
| Tactic | Discovery |
| Platform | Windows |
| Primary Telemetry | Sysmon Process Creation |
| SIEM | Splunk Enterprise |
| Reference | https://attack.mitre.org/techniques/T1016/ |

### Description

System Network Configuration Discovery involves examining network configuration information on a system.

An adversary may inspect network interfaces, IP addresses, routing information, DNS configuration, and other network settings to understand the environment.

This information may help identify connected networks, communication paths, and potential targets for further activity.

From a SOC perspective, monitoring network-enumeration commands can help identify reconnaissance activity on Windows endpoints.

---

## 2. Detection Objective

The objective is to identify commands associated with network configuration discovery and investigate their execution context.

The detection approach focuses on:

- Identifying network configuration utilities.
- Monitoring process creation events.
- Reviewing command-line arguments.
- Examining the executing user and parent process.
- Correlating network discovery with other endpoint activity.
- Mapping candidate behavior to MITRE ATT&CK T1016.

---

## 3. Illustrative Windows Commands

The following are legitimate Windows utilities commonly associated with network configuration discovery.

| Command | Purpose |
|---|---|
| `ipconfig` | Displays network adapter configuration. |
| `ipconfig /all` | Displays detailed network configuration. |
| `route print` | Displays the system routing table. |
| `arp -a` | Displays the ARP cache. |
| `Get-NetIPConfiguration` | Retrieves IP configuration information through PowerShell. |
| `Get-NetRoute` | Retrieves network route information through PowerShell. |

These commands are included as documentation examples. They are not claims of executed simulations.

---

## 4. Telemetry Collection

### Sysmon Event ID 1 — Process Creation

Sysmon Event ID 1 can record the execution of network configuration utilities.

| Field | Investigation Purpose |
|---|---|
| Image | Executable path |
| CommandLine | Command and arguments |
| User | Executing account |
| ParentImage | Parent process |
| ProcessId | Process identifier |
| ParentProcessId | Parent process identifier |
| Computer | Reporting endpoint |
| UtcTime | Event timestamp |

### Additional telemetry

| Source | Monitoring Purpose |
|---|---|
| Sysmon Event ID 3 | Records network connections when configured |
| Sysmon Event ID 22 | Records DNS queries when configured |
| PowerShell Operational Logs | Provides additional PowerShell execution visibility |
| Windows network configuration data | Provides context about endpoint networking |

**Important:** Sysmon Event ID 3 records network connections, not the complete network configuration returned by commands such as `ipconfig`. Process creation telemetry and network connection telemetry serve different investigation purposes.

---

## 5. Splunk Detection Searches

### Query 1 — Detect IP Configuration Discovery

```spl
index=windows EventCode=1
Image="*\\ipconfig.exe"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies execution of `ipconfig.exe`.

### Query 2 — Detect Multiple Network Configuration Utilities

```spl
index=windows EventCode=1
(
    Image="*\\ipconfig.exe"
    OR Image="*\\route.exe"
    OR Image="*\\arp.exe"
)
| table _time host User Image CommandLine ParentImage
| sort - _time
```

**Purpose:** Identifies process creation events associated with selected network configuration commands.

### Query 3 — Detect PowerShell Network Configuration Discovery

```spl
index=windows EventCode=1
Image="*\\powershell.exe"
(
    CommandLine="*Get-NetIPConfiguration*"
    OR CommandLine="*Get-NetRoute*"
)
| table _time host User Image CommandLine ParentImage
| sort - _time
```

**Purpose:** Identifies PowerShell process creation events containing selected network configuration commands.

### Query 4 — Summarize Network Discovery Activity

```spl
index=windows EventCode=1
(
    Image="*\\ipconfig.exe"
    OR Image="*\\route.exe"
    OR Image="*\\arp.exe"
    OR (
        Image="*\\powershell.exe"
        AND (
            CommandLine="*Get-NetIPConfiguration*"
            OR CommandLine="*Get-NetRoute*"
        )
    )
)
| stats count values(CommandLine) as commands values(ParentImage) as parent_processes by host User
| sort - count
```

**Purpose:** Summarizes candidate network configuration discovery activity by endpoint and user.

**Query assumptions:** These examples assume an index named `windows`, Sysmon Event ID 1 normalized as `EventCode=1`, and the listed fields. Actual Splunk field extraction may differ. These searches identify candidate command execution, not confirmed malicious activity.

---

## 6. SOC Analyst Investigation Procedure

When a network configuration discovery event is identified:

1. Record the event timestamp and endpoint.
2. Identify the executing user.
3. Review the executable path and command-line arguments.
4. Examine the parent process.
5. Determine whether the activity originated from an expected administrative application or script.
6. Review other network-related commands executed around the same time.
7. Correlate available Sysmon network connection events.
8. Examine DNS and other relevant endpoint telemetry where available.
9. Document findings and map suspicious behavior to T1016.

### Investigation workflow

```mermaid
flowchart TD
    A["T1016 Candidate Event"] --> B["Identify Network Utility"]
    B --> C["Review Command Line"]
    C --> D["Identify User and Endpoint"]
    D --> E["Inspect Parent Process"]
    E --> F["Review Related Network Telemetry"]
    F --> G["Correlate Other Discovery Events"]
    G --> H{"Unexpected Context?"}
    H -->|Yes| I["Escalate for Investigation"]
    H -->|No| J["Document Expected Activity"]
    H -->|Unclear| K["Collect Additional Telemetry"]
    I --> L["Map to MITRE T1016"]
    J --> M["Close or Monitor"]
    K --> L
```

---

## 7. Potential False Positives

Network configuration commands are commonly used for legitimate administrative and diagnostic purposes.

Potential false-positive scenarios include:

- IT network troubleshooting.
- Network adapter diagnostics.
- VPN connection troubleshooting.
- System inventory tools.
- Network management scripts.
- Authorized security assessments.
- Routine endpoint maintenance.

### False-positive assessment

Analysts should examine:

- Whether the user normally performs network troubleshooting.
- Whether the command was initiated by a trusted administrative process.
- Whether the endpoint is undergoing network maintenance.
- Whether multiple discovery commands were executed in sequence.
- Whether the activity coincides with unusual network connections or other suspicious events.

---

## 8. Detection Limitations

- Process creation events record command execution, not the complete configuration output.
- Network configuration discovery may occur through APIs or scripts rather than the commands listed here.
- Sysmon Event ID 3 does not provide a complete representation of network interface configuration.
- PowerShell visibility depends on available logging and ingestion.
- Legitimate network troubleshooting can produce similar telemetry.
- A single matching command does not establish malicious intent.

---

## 9. Screenshot and Visual Documentation

Suggested screenshot directory:

`screenshots/discovery/`

### Visual prompt — T1016 Network Configuration Discovery

> Create a professional cybersecurity SOC documentation infographic for MITRE ATT&CK T1016 — System Network Configuration Discovery. Illustrate a Windows 11 endpoint with network configuration utilities, network interface information, Sysmon process creation telemetry, Splunk SIEM analysis, and a SOC analyst reviewing suspicious network enumeration. Include labels "T1016", "Network Configuration Discovery", "Sysmon Event ID 1", and "Splunk Detection". Use a modern dark navy and blue cybersecurity theme, clean icons, and readable typography. Clearly display "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Do not invent real IP addresses, hostnames, timestamps, event counts, or detection results.

### Genuine evidence to capture if the lab is implemented later

- Actual Windows process creation event for a network configuration utility.
- Actual Splunk search showing the matching event.
- Actual investigation view with available process context.

Illustrative visuals must not be represented as genuine test evidence.

---

## 10. Validation Status

| Validation Item | Status |
|---|---|
| MITRE technique reference | Documented |
| Windows command examples | Documented |
| Sysmon telemetry requirements | Documented |
| Splunk detection searches | Illustrative |
| SOC investigation workflow | Documented |
| Actual simulation | Not performed |
| Detection effectiveness | Not validated |
| Genuine screenshots | Not available |

---

## 11. Expected SOC Analyst Learning Outcomes

This technique demonstrates how a SOC analyst can:

- Understand Windows network configuration discovery.
- Identify common network enumeration utilities.
- Analyze process creation telemetry.
- Interpret command-line and parent-process information.
- Correlate endpoint events with available network telemetry.
- Develop Splunk detection searches.
- Distinguish administrative troubleshooting from potentially suspicious activity.
- Map candidate behavior to MITRE ATT&CK T1016.

**Conclusion:** T1016 monitoring helps identify potential network reconnaissance by examining endpoint network-configuration commands and their execution context. Effective detection combines process telemetry, network visibility, and investigation of surrounding activity.
