# System Architecture — MITRE ATT&CK Simulation & Detection Lab

## 1. Overview

This document describes the architecture of the MITRE ATT&CK Simulation & Detection Lab.

The architecture represents a Windows endpoint monitoring environment integrated with Splunk Enterprise SIEM. Sysmon provides detailed endpoint telemetry, while Splunk Universal Forwarder is responsible for forwarding relevant logs to the centralized SIEM platform.

Atomic Red Team represents the adversary simulation component, providing controlled test scenarios mapped to selected MITRE ATT&CK techniques.

Kali Linux is included as a supporting security testing environment.

## 2. High-Level Architecture Diagram

```mermaid
flowchart TB

    subgraph TEST["Security Testing Environment"]
        K["Kali Linux VM"]
        AT["Atomic Red Team<br/>ATT&CK Simulations"]
    end

    subgraph ENDPOINT["Windows Endpoint"]
        W["Windows 11"]
        S["Sysmon<br/>Process and System Telemetry"]
        UF["Splunk Universal Forwarder"]
    end

    subgraph SIEM["SIEM and Detection Environment"]
        SP["Splunk Enterprise"]
        IDX["Event Indexing and Storage"]
        SPL["Splunk SPL Detection Queries"]
        AL["Security Event Analysis"]
    end

    subgraph SOC["SOC Investigation"]
        SOC1["SOC Analyst"]
        MITRE["MITRE ATT&CK Mapping"]
        REP["Detection Reports"]
    end

    K --> W
    AT --> W
    W --> S
    S --> UF
    UF --> SP
    SP --> IDX
    IDX --> SPL
    SPL --> AL
    AL --> SOC1
    SOC1 --> MITRE
    SOC1 --> REP

    style SP fill:#dceeff,stroke:#2878b5,color:#123
    style SOC1 fill:#e1f5e8,stroke:#28834a,color:#123
    style MITRE fill:#fff0d9,stroke:#c58a26,color:#123
```

## 3. Architecture Components

### 3.1 Kali Linux

**Purpose:** Supporting security testing environment.

Kali Linux is included as a separate virtual machine for security testing and supporting laboratory activities.

Its role in this architecture is to provide a dedicated testing environment without requiring the installation of a second server operating system.

### 3.2 Windows 11 Endpoint

**Purpose:** Primary endpoint monitoring environment.

Windows 11 represents the endpoint where selected attack simulation scenarios and ordinary system activities can generate security-relevant events.

The endpoint provides the telemetry used for detection and investigation.

### 3.3 Atomic Red Team

**Purpose:** Controlled adversary technique simulation.

Atomic Red Team provides structured tests associated with MITRE ATT&CK techniques.

The project uses its test definitions as a reference for organizing the selected simulation scenarios.

### 3.4 Sysmon

**Purpose:** Endpoint activity monitoring.

Sysmon provides detailed information about selected Windows system activities.

Relevant telemetry may include:

- Process creation.
- Network connections.
- File creation.
- Registry modifications.
- Process access.
- Other configured endpoint activities.

### 3.5 Splunk Universal Forwarder

**Purpose:** Endpoint log forwarding.

Splunk Universal Forwarder is the component responsible for forwarding configured Windows event logs to Splunk Enterprise.

The exact event channels and forwarding configuration depend on the documented laboratory configuration.

### 3.6 Splunk Enterprise

**Purpose:** Centralized security monitoring and analysis.

Splunk Enterprise serves as the SIEM platform for searching, analyzing, and investigating collected endpoint telemetry.

It supports:

- Event searching.
- Log correlation.
- SPL query execution.
- Suspicious activity identification.
- Detection investigation.
- Security reporting.

### 3.7 Splunk SPL

**Purpose:** Security detection logic.

Splunk Search Processing Language is used to develop searches for identifying potentially suspicious endpoint activities.

Detection queries are organized according to the corresponding MITRE ATT&CK techniques.

### 3.8 SOC Analyst

**Purpose:** Security event investigation.

The SOC analyst reviews search results, investigates suspicious activity, evaluates potential indicators, and documents findings.

The investigation process connects endpoint telemetry with MITRE ATT&CK technique classifications.

## 4. Data Flow

The architecture follows the sequence below:

| Step | Component | Activity |
|---|---|---|
| 1 | Atomic Red Team | Provides selected ATT&CK simulation scenarios |
| 2 | Windows 11 | Generates endpoint activity |
| 3 | Sysmon | Records configured endpoint telemetry |
| 4 | Splunk Universal Forwarder | Forwards configured event logs |
| 5 | Splunk Enterprise | Receives and indexes the forwarded events |
| 6 | Splunk SPL | Searches for potentially suspicious activities |
| 7 | SOC Analyst | Reviews and investigates search results |
| 8 | MITRE ATT&CK | Classifies the associated adversary techniques |
| 9 | Detection Reports | Documents findings and recommendations |

## 5. Telemetry and Detection Flow

```mermaid
flowchart TD

    A["Endpoint Activity"]
    B["Sysmon Event Generation"]
    C["Windows Event Log"]
    D["Log Forwarding"]
    E["Splunk Indexing"]
    F["SPL Search"]
    G{"Suspicious Activity Identified?"}
    H["SOC Investigation"]
    I["Document Findings"]
    J["Review Detection Logic"]
    K["No Relevant Activity Found"]

    A --> B --> C --> D --> E --> F --> G
    G -->|Yes| H --> I --> J
    G -->|No| K

    style G fill:#fff0d9,stroke:#c58a26,color:#123
    style H fill:#e1f5e8,stroke:#28834a,color:#123
```

## 6. Architecture Design Considerations

The architecture is designed around the following principles:

- **Centralized monitoring:** Endpoint telemetry is analyzed through a SIEM platform.
- **Endpoint visibility:** Sysmon provides detailed information about configured Windows activities.
- **Structured simulations:** Atomic Red Team organizes test scenarios around ATT&CK techniques.
- **Detection-focused analysis:** SPL queries support security event investigation.
- **Technique mapping:** Detection scenarios are categorized using MITRE ATT&CK.
- **SOC documentation:** Investigation findings and detection limitations are recorded.

## 7. Scope Limitations

This architecture focuses on Windows endpoint monitoring and SIEM-based detection.

It does not include a separate Ubuntu server, Wazuh deployment, Suricata deployment, or ELK-based monitoring environment.

The diagram represents the intended logical architecture. It should not be interpreted as proof that every component or data connection has been deployed or independently validated.

---

**Document:** System Architecture  
**Project:** MITRE ATT&CK Simulation & Detection Lab  
**Primary Focus:** Endpoint Telemetry | SIEM Monitoring | Threat Detection
