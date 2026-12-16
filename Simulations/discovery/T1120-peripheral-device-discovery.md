# T1120 — Peripheral Device Discovery

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1120 |
| Technique Name | Peripheral Device Discovery |
| Tactic | Discovery |
| Platform | Windows |
| Primary Telemetry | Sysmon Process Creation and Windows Device Information |
| SIEM | Splunk Enterprise |
| Reference | https://attack.mitre.org/techniques/T1120/ |

### Description

Peripheral Device Discovery involves identifying connected or available peripheral devices on a computer.

These devices may include:

- USB storage devices.
- External hard drives.
- Removable media.
- Printers.
- Other connected hardware.

An adversary may inspect connected devices to understand available resources and identify devices that could be relevant to subsequent activity.

For a SOC analyst, monitoring peripheral-device discovery can help identify unusual reconnaissance involving connected hardware and removable storage.

---

## 2. Detection Objective

The objective is to identify processes and commands used to enumerate peripheral devices on Windows endpoints.

The detection approach focuses on:

- Identifying commands used to retrieve device information.
- Monitoring process creation and command-line arguments.
- Reviewing PowerShell device-enumeration activity.
- Examining available Windows device and USB-related logs.
- Identifying unusual access to removable storage.
- Correlating device discovery with subsequent file activity.
- Mapping candidate behavior to MITRE ATT&CK T1120.

---

## 3. Illustrative Windows Commands

The following are legitimate Windows commands that can retrieve peripheral-device information.

| Command | Purpose |
|---|---|
| `Get-PnpDevice` | Retrieves Plug and Play device information. |
| `Get-CimInstance Win32_DiskDrive` | Retrieves physical disk-drive information. |
| `Get-CimInstance Win32_USBHub` | Retrieves USB hub information. |
| `Get-Volume` | Retrieves volume information. |
| `Get-PhysicalDisk` | Retrieves physical disk information where supported. |

### Example commands

```powershell
# Retrieve Plug and Play devices
Get-PnpDevice

# Retrieve disk-drive information
Get-CimInstance Win32_DiskDrive |
    Select-Object Model, InterfaceType, MediaType

# Retrieve USB hub information
Get-CimInstance Win32_USBHub

# Retrieve available volumes
Get-Volume
```

These are benign read-only examples provided for documentation. They are not claims of executed simulation activity.

---

## 4. Telemetry Collection

### Sysmon Event ID 1 — Process Creation

Sysmon Event ID 1 can record execution of commands associated with peripheral-device discovery.

Relevant processes include:

- `powershell.exe`
- `cmd.exe`
- `wmic.exe`

| Field | Investigation Purpose |
|---|---|
| Image | Executable path |
| CommandLine | Executed command and arguments |
| User | Executing account |
| ParentImage | Parent process |
| ProcessId | Process identifier |
| Computer | Reporting endpoint |
| UtcTime | Event timestamp |

### Windows Device and USB Telemetry

Windows provides device-related event information through several logging sources.

| Source | Investigation Relevance |
|---|---|
| Microsoft-Windows-Kernel-PnP | Device installation and Plug and Play activity |
| Microsoft-Windows-DriverFrameworks-UserMode/Operational | User-mode device and driver framework activity |
| Microsoft-Windows-Partition/Diagnostic | Storage and partition-related diagnostic information, where available |
| Windows System Log | Device and driver-related system events |

### Sysmon Event ID 6 — Driver Loaded

Sysmon Event ID 6 records driver loading activity.

It may provide supporting context when investigating device-related activity, but it does not identify every peripheral enumeration operation.

### Sysmon Event ID 11 — File Create

Sysmon Event ID 11 records file creation activity.

It may help investigate files created on a removable storage volume if the relevant activity is captured and the event includes useful path information.

However, it does not independently prove that a peripheral device was discovered or connected.

### Important telemetry distinction

- Sysmon Event ID 1 records execution of enumeration commands.
- Windows device logs may provide device installation and connection context.
- Sysmon Event ID 6 records driver loading, not complete device inventory.
- File activity can provide supporting context about subsequent use of removable storage.

Telemetry availability depends on Windows configuration and collection settings.

---

## 5. Splunk Detection Searches

The following SPL searches are illustrative detection templates.

### Query 1 — Detect PowerShell Device Enumeration

```spl
index=windows EventCode=1
Image="*\\powershell.exe"
(
    CommandLine="*Get-PnpDevice*"
    OR CommandLine="*Win32_DiskDrive*"
    OR CommandLine="*Win32_USBHub*"
)
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies selected PowerShell commands associated with peripheral-device discovery.

### Query 2 — Detect Volume Enumeration

```spl
index=windows EventCode=1
Image="*\\powershell.exe"
(
    CommandLine="*Get-Volume*"
    OR CommandLine="*Get-PhysicalDisk*"
)
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies commands that retrieve volume and physical-disk information.

### Query 3 — Detect WMIC Disk Enumeration

```spl
index=windows EventCode=1
Image="*\\wmic.exe"
CommandLine="*diskdrive*"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies WMIC command execution associated with disk-drive information retrieval.

### Query 4 — Review Available Device-Related Events

```spl
index=windows
(
    sourcetype="WinEventLog:System"
    OR sourcetype="XmlWinEventLog:Microsoft-Windows-Kernel-PnP/Configuration"
)
| table _time host EventCode Provider_Name Message
| sort - _time
```

**Purpose:** Reviews available Windows system and Plug and Play event context.

The actual provider, channel, and sourcetype depend on the Windows event collection configuration.

### Query 5 — Summarize Candidate Peripheral Discovery

```spl
index=windows EventCode=1
(
    (
        Image="*\\powershell.exe"
        AND (
            CommandLine="*Get-PnpDevice*"
            OR CommandLine="*Win32_DiskDrive*"
            OR CommandLine="*Win32_USBHub*"
            OR CommandLine="*Get-Volume*"
            OR CommandLine="*Get-PhysicalDisk*"
        )
    )
    OR (
        Image="*\\wmic.exe"
        AND CommandLine="*diskdrive*"
    )
)
| stats count values(CommandLine) as commands values(ParentImage) as parent_processes by host User
| sort - count
```

**Purpose:** Summarizes candidate peripheral-device discovery activity by endpoint and user.

### Query assumptions

These examples assume:

- The Splunk index is named `windows`.
- Sysmon process creation events use `EventCode=1`.
- Fields such as `Image`, `CommandLine`, `User`, and `ParentImage` are available.
- Device-related Windows logs are collected where applicable.
- The relevant event providers and channels are configured in the event collection process.

Actual index names, sourcetypes, field extraction, and event normalization must be adapted to the deployment.

These searches identify candidate behavior and do not independently establish malicious intent.

---

## 6. SOC Analyst Investigation Procedure

When peripheral-device discovery activity is identified:

1. Record the event timestamp and affected endpoint.
2. Identify the executable and command-line arguments.
3. Determine which device information is being queried.
4. Identify the executing user.
5. Examine the parent process and execution context.
6. Review available Windows device-related events.
7. Determine whether the device is expected for the endpoint.
8. Correlate discovery activity with removable-media and file-access telemetry.
9. Document findings and map suspicious behavior to T1120.

### Investigation workflow

```mermaid
flowchart TD
    A["T1120 Candidate Event"] --> B["Identify Device Enumeration Command"]
    B --> C["Review Command Line"]
    C --> D["Identify User and Endpoint"]
    D --> E["Inspect Parent Process"]
    E --> F["Review Windows Device Logs"]
    F --> G["Examine Removable Media Context"]
    G --> H["Correlate Related File Activity"]
    H --> I{"Activity Unusual?"}
    I -->|Yes| J["Escalate for Investigation"]
    I -->|No| K["Document Expected Activity"]
    I -->|Unclear| L["Collect Additional Telemetry"]
    J --> M["Map to MITRE T1120"]
    K --> N["Close or Monitor"]
    L --> M
```

---

## 7. Potential False Positives

Peripheral-device discovery is common during legitimate computer operations.

Potential false-positive scenarios include:

- IT support troubleshooting hardware.
- Device inventory applications.
- Endpoint management software.
- USB device management.
- Printer configuration and troubleshooting.
- Hardware diagnostics.
- Authorized security assessments.
- Backup and removable-media management.

### False-positive assessment

Analysts should consider:

- Whether the user is authorized to inspect connected devices.
- Whether the endpoint normally performs hardware inventory.
- Whether the parent process belongs to approved management software.
- Whether the device is recognized and expected.
- Whether the activity is followed by unusual removable-media access.
- Whether subsequent file operations indicate unexpected data collection.

---

## 8. Detection Limitations

- Sysmon Event ID 1 records command execution, not necessarily the complete enumeration results.
- Windows device logs vary according to operating-system version and event configuration.
- Sysmon Event ID 6 records driver loading, not every peripheral discovery operation.
- Some applications enumerate devices through Windows APIs without launching recognizable commands.
- Device enumeration commands are frequently used by legitimate administrators.
- A connected USB device does not automatically indicate malicious behavior.
- Device discovery alone does not establish data collection or exfiltration.

---

## 9. Screenshot and Visual Documentation

Suggested screenshot directory:

`screenshots/discovery/`

### Visual prompt — T1120 Peripheral Device Discovery

> Create a professional cybersecurity SOC documentation infographic for MITRE ATT&CK T1120 — Peripheral Device Discovery. Show a Windows 11 endpoint connected to conceptual peripheral devices including a USB flash drive, external hard drive, printer, and other hardware. Illustrate benign PowerShell enumeration commands such as Get-PnpDevice, Get-Volume, and Get-CimInstance Win32_DiskDrive. Show Sysmon Process Creation telemetry and Windows Plug and Play device events flowing into Splunk SIEM, where a SOC analyst investigates unusual device discovery. Include readable labels "T1120", "Sysmon Event ID 1", "Windows Device Telemetry", and "Splunk Detection". Use a modern dark navy and blue cybersecurity portfolio theme. Clearly display "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Do not invent actual device names, serial numbers, hostnames, usernames, timestamps, or detection results.

### Genuine evidence to capture if the lab is implemented later

- Actual process creation event for a device-enumeration command.
- Actual command-line arguments.
- Actual Windows device-related event, if generated and collected.
- Actual Splunk search results containing collected events.

Illustrative visuals must not be presented as genuine lab evidence.

---

## 10. Validation Status

| Validation Item | Status |
|---|---|
| MITRE technique reference | Documented |
| Windows command examples | Documented |
| Sysmon telemetry requirements | Documented |
| Windows device telemetry references | Documented |
| Splunk detection searches | Illustrative |
| SOC investigation workflow | Documented |
| Actual simulation | Not performed |
| Detection effectiveness | Not validated |
| Genuine screenshots | Not available |

---

## 11. Expected SOC Analyst Learning Outcomes

This technique demonstrates how a SOC analyst can:

- Understand Windows peripheral-device discovery.
- Identify common device-enumeration utilities.
- Analyze Sysmon process creation telemetry.
- Review Windows Plug and Play event information.
- Investigate user and parent-process context.
- Correlate device discovery with removable-media activity.
- Develop Splunk searches for candidate reconnaissance.
- Map suspicious behavior to MITRE ATT&CK T1120.

**Conclusion:** Monitoring peripheral-device discovery can help SOC analysts identify potential reconnaissance involving connected hardware. Combining process execution, Windows device telemetry, and related file activity provides stronger investigative context for T1120.
