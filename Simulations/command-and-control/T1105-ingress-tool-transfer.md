# T1105 — Ingress Tool Transfer

## 1. Technique Overview

| Attribute | Details |
|---|---|
| Technique ID | T1105 |
| Technique Name | Ingress Tool Transfer |
| Tactic | Command and Control |
| Platform | Windows |
| Detection Focus | Unexpected file transfers and related endpoint activity |
| SIEM | Splunk |
| Endpoint Telemetry | Sysmon and Windows Event Logs |

**MITRE ATT&CK Reference:**  
https://attack.mitre.org/techniques/T1105/

### Description

Ingress Tool Transfer describes adversary activity involving the transfer of tools or files into a compromised system.

For SOC analysts, identifying unexpected files and investigating their relationship with network connections and process activity can help reveal potentially suspicious behavior.

This documentation focuses exclusively on defensive monitoring and investigation.

## 2. Detection Objectives

The primary objectives are:

- Identify unusual file creation activity.
- Monitor suspicious process execution.
- Review network connections associated with unexpected activity.
- Correlate file, process, and network telemetry.
- Investigate potentially suspicious downloads.
- Document findings for incident response.

## 3. Relevant Telemetry

| Event Source | Event ID | Purpose |
|---|---:|---|
| Sysmon | 1 | Process creation |
| Sysmon | 3 | Network connection |
| Sysmon | 11 | File creation |
| PowerShell Operational | 4104 | PowerShell script block logging, if enabled |
| Windows Defender | Provider-specific | Antivirus and threat detection events |

**Important telemetry limitations:**

- Event ID 3 does not prove that a file was transferred.
- Event ID 11 records file creation, not the origin of the file.
- Event ID 1 provides process context but does not establish malicious intent.
- Event ID 4104 requires suitable PowerShell logging configuration.
- Events must be correlated using available timestamps, process identifiers, endpoint information, and other contextual fields.

## 4. Detection Architecture

```mermaid
flowchart TD
    A["Windows Endpoint"] --> B["Sysmon"]
    A --> C["Windows Event Logs"]
    B --> D["Splunk Universal Forwarder"]
    C --> D
    D --> E["Splunk SIEM"]
    E --> F["T1105 Detection Searches"]
    F --> G["SOC Analyst Investigation"]
    G --> H["Evidence Documentation"]
    H --> I["Incident Response Recommendations"]
```

## 5. Splunk Detection Queries

These are defensive SPL templates. Adapt the index, source, and field names to the actual log-ingestion configuration.

### 5.1 Identify Network Connections

```spl
index=* source="*Sysmon*"
(EventCode=3 OR EventID=3)
| stats count
    values(Image) AS processes
    values(DestinationIp) AS destination_ips
    values(DestinationPort) AS destination_ports
    by Computer
| sort - count
```

**Detection purpose:** Identify recorded network connections and the associated processes.

### 5.2 Identify Newly Created Files

```spl
index=* source="*Sysmon*"
(EventCode=11 OR EventID=11)
| table _time Computer User Image TargetFilename
| sort - _time
```

**Detection purpose:** Review file creation activity across monitored endpoints.

### 5.3 Investigate Process Execution

```spl
index=* source="*Sysmon*"
(EventCode=1 OR EventID=1)
| table _time Computer User Image ParentImage CommandLine ProcessId
| sort - _time
```

**Detection purpose:** Identify processes associated with potentially unusual endpoint activity.

### 5.4 Correlate Network and File Activity

```spl
index=* source="*Sysmon*"
(EventCode=3 OR EventID=3 OR EventCode=11 OR EventID=11)
| eval event_type=case(
    EventCode=3 OR EventID=3, "Network Connection",
    EventCode=11 OR EventID=11, "File Creation",
    true(), "Other"
)
| table _time Computer event_type Image ProcessId
    DestinationIp DestinationPort TargetFilename
| sort Computer _time
```

**Detection purpose:** Present network and file creation events together for analyst review.

This query is a starting point for investigation, not a validated correlation rule. It does not prove that a particular network connection caused a particular file to be created.

### 5.5 Review PowerShell Script Block Logs

```spl
index=* source="*PowerShell*"
(EventCode=4104 OR EventID=4104)
| table _time Computer User Message
| sort - _time
```

**Detection purpose:** Examine available PowerShell script block records for suspicious file-handling activity.

## 6. SOC Investigation Procedure

### Step 1 — Alert Identification

Review unusual file creation or network activity identified by available monitoring searches.

### Step 2 — Endpoint Investigation

Identify the affected endpoint, logged-in user, and event timestamp.

### Step 3 — Process Analysis

Review the executable name, parent process, command line, and process identifier where available.

### Step 4 — Network Investigation

Examine destination IP addresses, ports, connection timing, and expected business activity.

### Step 5 — File Investigation

Review file names, paths, hashes, signatures, and available security intelligence.

### Step 6 — Correlation

Compare available network, process, and file creation events to establish whether the activity is related.

### Step 7 — Documentation

Record the evidence, investigation timeline, assessment, and recommended response.

## 7. Investigation Workflow

```mermaid
flowchart TD
    A["Start Investigation"] --> B["Review Network or File Event"]
    B --> C["Identify Endpoint and User"]
    C --> D["Examine Related Process"]
    D --> E["Review File Characteristics"]
    E --> F["Correlate Available Telemetry"]
    F --> G{"Suspicious Activity?"}
    G -->|Yes| H["Escalate for Incident Response"]
    G -->|No| I["Document Expected Activity"]
    G -->|Unclear| J["Gather Additional Evidence"]
    J --> F
    H --> K["Record Findings and Recommendations"]
    I --> L["Close Investigation"]
    K --> L
```

## 8. Potential False Positives

Legitimate activities can generate similar telemetry:

- Browser downloads.
- Windows updates.
- Approved software installations.
- Enterprise application deployment.
- Cloud storage synchronization.
- Administrative file transfers.
- Software update services.

Analysts should validate the activity against approved software, user behavior, endpoint ownership, and organizational policies.

## 9. Recommended Defensive Measures

- Monitor unexpected network connections.
- Review newly created executable files.
- Maintain appropriate Sysmon logging.
- Enable relevant PowerShell logging.
- Use endpoint antivirus and application-control capabilities.
- Restrict unauthorized software installation.
- Investigate suspicious file hashes through approved security tools.
- Preserve relevant telemetry during incident response.

## 10. Screenshot Documentation

The following prompts describe illustrative visuals for the GitHub documentation. Generated images must never be represented as actual endpoint evidence.

### Screenshot 1 — Network Connection Events

**Prompt:**

Create a professional Splunk-style SOC dashboard showing a conceptual Sysmon Event ID 3 investigation. Display timestamp, hostname, process image, destination IP, and destination port. Use a realistic dark SIEM interface with readable labels. Add a visible watermark: "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 2 — File Creation Events

**Prompt:**

Create a professional endpoint monitoring interface showing a conceptual Sysmon Event ID 11 file creation investigation. Include timestamp, computer, process image, user, and target filename columns. Clearly label the image "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 3 — Correlated Investigation Timeline

**Prompt:**

Create a cybersecurity SOC investigation timeline with three separate categories: Process Creation, Network Connection, and File Creation. Use a professional dark dashboard design. Show that these are separate telemetry sources requiring analyst correlation. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 4 — Splunk Detection Search

**Prompt:**

Create a realistic Splunk SPL editor interface showing a defensive query for Sysmon Event IDs 1, 3, and 11. Include an illustrative search-results panel with clearly marked sample data. Add the watermark "Illustrative Mockup — Not Actual Lab Evidence".

## 11. Validation Status

| Activity | Status |
|---|---|
| MITRE technique mapping | Documented |
| Detection objectives | Documented |
| Telemetry mapping | Documented |
| Splunk SPL templates | Provided |
| SOC investigation workflow | Documented |
| Actual file-transfer simulation | Not performed |
| Actual detection validation | Not performed |
| Real endpoint screenshots | Not available |

No actual file transfer or successful detection is claimed.

## 12. Conclusion

T1105 — Ingress Tool Transfer demonstrates why SOC analysts should investigate unexpected file creation alongside process and network telemetry.

By using Sysmon, Windows Event Logs, and Splunk, analysts can build a structured investigation process, examine suspicious endpoint activity, and support evidence-based incident response.

This technique strengthens the Command and Control detection component of the MITRE ATT&CK Simulation & Detection Lab.
