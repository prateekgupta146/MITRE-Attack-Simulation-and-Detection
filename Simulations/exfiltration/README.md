# Exfiltration — Detection and Investigation

## 1. Overview

This section focuses on identifying and investigating potentially unauthorized data transfer from Windows endpoints.

Exfiltration refers to the unauthorized transfer of data from a system or network to an external destination.

From a SOC analyst's perspective, monitoring unusual network connections, suspicious processes, and endpoint activity can help identify potential data exfiltration.

This section documents defensive monitoring concepts, Windows telemetry, Splunk detection templates, and SOC investigation workflows.

## 2. MITRE ATT&CK Technique

| Technique ID | Technique Name | Tactic |
|---|---|---|
| T1041 | Exfiltration Over C2 Channel | Exfiltration |

**MITRE ATT&CK Reference:**  
https://attack.mitre.org/techniques/T1041/

## 3. Lab Environment

| Component | Purpose |
|---|---|
| Windows 11 | Endpoint monitoring |
| Sysmon | Endpoint event collection |
| Splunk | SIEM monitoring and investigation |
| Splunk Universal Forwarder | Log forwarding |
| Kali Linux | Controlled security-testing environment |
| MITRE ATT&CK | Technique classification |

No Ubuntu Server is required.

## 4. Technique Description — T1041

### Exfiltration Over C2 Channel

T1041 describes adversary activity involving the use of an existing command-and-control communication channel to transfer collected data outside an environment.

SOC analysts should investigate:

- Unusual outbound network connections.
- Unexpected communication with external destinations.
- Suspicious processes generating network activity.
- Unusual network volume or communication patterns.
- Unexpected data-transfer behavior.
- Connections inconsistent with normal endpoint activity.

**Important:** A network connection alone does not prove that data was exfiltrated. Network and endpoint telemetry must be correlated with additional evidence.

## 5. Detection Objectives

The primary monitoring objectives are:

1. Identify unusual outbound network connections.
2. Review processes associated with network activity.
3. Investigate unexpected destination IP addresses and ports.
4. Monitor unusual communication patterns.
5. Correlate network and endpoint events.
6. Identify potentially unauthorized data transfers.
7. Document findings and support incident response.

## 6. Relevant Telemetry

| Event Source | Event ID | Monitoring Purpose |
|---|---:|---|
| Sysmon | 1 | Process creation |
| Sysmon | 3 | Network connection, if enabled |
| Sysmon | 11 | File creation |
| Windows Firewall | Provider-specific | Network connection and filtering activity |
| EDR | Provider-specific | Endpoint and network behavior |
| Network security tools | Provider-specific | Traffic analysis and transfer patterns |

### Telemetry limitations

- Sysmon Event ID 3 records network connections, not transferred data volume or file contents.
- Sysmon Event ID 1 provides process execution context.
- Sysmon Event ID 11 records file creation, not data transmission.
- Network flow or proxy telemetry may be needed to evaluate traffic volume and transfer behavior.
- Encryption limits visibility into content, so investigation should rely on metadata and other approved telemetry.
- A single event should never be treated as conclusive evidence of exfiltration.

## 7. Detection Architecture

```mermaid
flowchart TD
    A["Windows Endpoint"] --> B["Process Execution"]
    A --> C["Network Connections"]
    A --> D["File Activity"]
    B --> E["Sysmon"]
    C --> E
    D --> E
    E --> F["Splunk Universal Forwarder"]
    F --> G["Splunk SIEM"]
    G --> H["Exfiltration Detection Searches"]
    H --> I["SOC Analyst Investigation"]
    I --> J["Evidence Correlation"]
    J --> K["Incident Response Documentation"]
```

## 8. Splunk Detection Templates

The following SPL examples are defensive investigation templates. Adjust the index, source, and field names to match the actual Splunk environment.

### 8.1 Monitor Outbound Network Connections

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

**Purpose:** Summarizes network connection activity by endpoint.

### 8.2 Review Process-Associated Network Activity

```spl
index=* source="*Sysmon*"
(EventCode=3 OR EventID=3)
| table _time Computer User Image ProcessId
    DestinationIp DestinationPort Protocol
| sort - _time
```

**Purpose:** Provides process and destination context for network investigations.

### 8.3 Identify Unusual Connection Frequency

```spl
index=* source="*Sysmon*"
(EventCode=3 OR EventID=3)
| stats count
    dc(DestinationIp) AS unique_destinations
    values(DestinationPort) AS destination_ports
    by Computer Image
| where count > 20
| sort - count
```

**Purpose:** Identifies high-frequency network connection patterns for further review.

The threshold is illustrative and must be tuned against normal endpoint behavior.

### 8.4 Review File Creation Activity

```spl
index=* source="*Sysmon*"
(EventCode=11 OR EventID=11)
| table _time Computer User Image TargetFilename
| sort - _time
```

**Purpose:** Provides endpoint file activity context during an investigation.

### 8.5 Correlate Process and Network Events

```spl
index=* source="*Sysmon*"
(EventCode=1 OR EventID=1 OR EventCode=3 OR EventID=3)
| eval event_type=case(
    EventCode=1 OR EventID=1, "Process Creation",
    EventCode=3 OR EventID=3, "Network Connection",
    true(), "Other"
)
| table _time Computer event_type User Image
    ParentImage CommandLine ProcessId
    DestinationIp DestinationPort
| sort Computer _time
```

**Purpose:** Brings process and network events together for SOC investigation.

This search does not prove that data was transferred. Analysts must examine the available process, network, and organizational context.

## 9. SOC Investigation Workflow

1. Identify an unusual outbound connection or network alert.
2. Determine the affected endpoint and user.
3. Review the process responsible for the connection.
4. Examine destination IP, port, protocol, and available network metadata.
5. Compare the activity with normal endpoint behavior.
6. Review relevant file and process events.
7. Check available firewall, proxy, and EDR telemetry.
8. Assess whether the activity is authorized, suspicious, or inconclusive.
9. Document findings and recommend appropriate response actions.

## 10. Investigation Flowchart

```mermaid
flowchart TD
    A["Start: Network Activity Review"] --> B["Identify Unusual Outbound Connection"]
    B --> C["Identify Endpoint and User"]
    C --> D["Review Associated Process"]
    D --> E["Investigate Destination and Network Context"]
    E --> F["Correlate Available Endpoint Telemetry"]
    F --> G{"Evidence of Unauthorized Transfer?"}
    G -->|Yes| H["Escalate for Incident Response"]
    G -->|No| I["Document Expected Activity"]
    G -->|Inconclusive| J["Gather Additional Evidence"]
    J --> F
    H --> K["Record Findings and Recommendations"]
    I --> L["Close Investigation"]
    K --> L
```

## 11. Common False Positives

Legitimate applications may produce unusual outbound network activity:

- Windows updates.
- Cloud storage synchronization.
- Browser activity.
- Enterprise backup applications.
- Software update services.
- Remote administration tools.
- Approved file-sharing platforms.
- Business applications communicating with external services.

SOC analysts should evaluate application ownership, destination reputation, business requirements, connection frequency, and historical endpoint behavior.

## 12. Recommended Defensive Measures

- Monitor unusual outbound network activity.
- Maintain appropriate endpoint and network logging.
- Apply outbound network filtering.
- Use EDR and network detection capabilities where available.
- Establish baselines for normal network activity.
- Investigate unusual destinations and processes.
- Apply least-privilege access controls.
- Preserve relevant evidence during incident response.

## 13. Screenshot Documentation

The following prompts are for illustrative visuals only. Generated images must be labelled as mockups and must not be represented as actual network evidence.

### Screenshot 1 — Network Activity Dashboard

**Prompt:**

Create a professional cybersecurity SOC dashboard showing conceptual Windows endpoint outbound network monitoring. Include hostname, process image, destination IP, destination port, protocol, and event timestamp. Use a dark Splunk-style interface. Add the watermark "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 2 — Process and Network Investigation

**Prompt:**

Create a realistic Splunk-style interface displaying conceptual Sysmon Event ID 1 and Event ID 3 records. Show process names, process identifiers, destination IP addresses, ports, and timestamps. Clearly label the data as illustrative. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 3 — Network Activity Analysis

**Prompt:**

Create a professional SOC dashboard showing conceptual network connection frequency analysis by endpoint and process. Include a simple timeline and destination summary. Do not claim that any data was transferred. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 4 — Exfiltration Investigation Workflow

**Prompt:**

Create a professional Blue Team SOC flowchart illustrating unusual outbound connection identification, process investigation, destination analysis, endpoint telemetry correlation, analyst assessment, and incident documentation. Add "Illustrative Mockup — Not Actual Lab Evidence".

## 14. Validation Status

| Activity | Status |
|---|---|
| MITRE ATT&CK mapping | Documented |
| Detection objectives | Documented |
| Sysmon telemetry mapping | Documented |
| Splunk SPL templates | Provided |
| Investigation workflow | Documented |
| Actual data exfiltration simulation | Not performed |
| Actual detection validation | Not performed |
| Real endpoint screenshots | Not available |

No actual data exfiltration or successful detection is claimed.

## 15. Conclusion

T1041 — Exfiltration Over C2 Channel highlights the importance of monitoring unusual outbound network activity and investigating the processes responsible for communication.

By combining Sysmon, Windows logging, network security telemetry, and Splunk-based investigation, SOC analysts can identify potentially suspicious communication patterns and support evidence-based incident response.
