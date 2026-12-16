# Laboratory Environment — MITRE ATT&CK Simulation & Detection Lab

## 1. Introduction

This document describes the logical laboratory environment designed for the MITRE ATT&CK Simulation & Detection Lab.

The environment is based on a Windows endpoint monitoring architecture supported by Kali Linux, Sysmon, Splunk Enterprise, Splunk Universal Forwarder, and Atomic Red Team.

The laboratory is designed to explain how endpoint activities can be monitored, forwarded to a SIEM platform, analyzed through SPL queries, and associated with MITRE ATT&CK techniques.

## 2. Environment Overview

The laboratory consists of the following major components:

| Component | Environment | Primary Responsibility |
|---|---|---|
| Endpoint | Windows 11 | Endpoint activity and event generation |
| Security Testing VM | Kali Linux | Supporting security testing |
| Simulation Framework | Atomic Red Team | ATT&CK-aligned simulation scenarios |
| Endpoint Monitoring | Sysmon | Security telemetry collection |
| Log Forwarding | Splunk Universal Forwarder | Event forwarding |
| SIEM | Splunk Enterprise | Centralized event analysis |
| Threat Framework | MITRE ATT&CK | Technique classification |
| Documentation | GitHub | Detection and investigation documentation |

## 3. Logical Environment Architecture

```mermaid
flowchart TB

    subgraph VIRTUAL["Virtualized Security Environment"]
        K["Kali Linux VM"]
    end

    subgraph WINDOWS["Windows Endpoint Environment"]
        W["Windows 11"]
        AT["Atomic Red Team"]
        S["Sysmon"]
        UF["Splunk Universal Forwarder"]
    end

    subgraph MONITORING["SIEM Monitoring Environment"]
        SP["Splunk Enterprise"]
        EV["Windows Event Data"]
        Q["SPL Detection Searches"]
    end

    subgraph ANALYSIS["SOC Analysis"]
        M["MITRE ATT&CK Mapping"]
        R["Investigation Reports"]
    end

    K -. "Supporting testing" .-> W
    AT --> W
    W --> S
    S --> UF
    UF --> SP
    SP --> EV
    EV --> Q
    Q --> M
    M --> R

    style W fill:#e8eaf6,stroke:#3949ab,color:#123
    style SP fill:#dceeff,stroke:#2878b5,color:#123
    style M fill:#fff0d9,stroke:#c58a26,color:#123
```

*The diagram represents the intended logical architecture. It does not assert a specific network topology or verified connectivity.*

## 4. Windows 11 Endpoint

Windows 11 is the primary endpoint environment represented in the project.

### Responsibilities

- Generate operating system and application activities.
- Provide endpoint security event information.
- Support controlled ATT&CK-aligned simulation scenarios.
- Generate process and system activity telemetry.
- Provide information for security investigations.

### Relevant Telemetry

Examples of endpoint activities relevant to this project include:

- Process creation.
- Command-line execution.
- Registry modifications.
- File creation and deletion.
- Network connections.
- Scheduled task activity.
- System configuration discovery.

## 5. Kali Linux Virtual Machine

Kali Linux is included as a supporting security testing environment.

### Responsibilities

- Provide a separate security testing operating system.
- Support authorized laboratory activities.
- Assist with understanding security testing workflows.

Kali Linux is not treated as the primary endpoint telemetry source in this project.

## 6. Atomic Red Team

Atomic Red Team provides structured references for simulating adversary behaviors associated with MITRE ATT&CK.

### Role in the Project

- Organize selected technique scenarios.
- Identify relevant test objectives.
- Understand expected endpoint behaviors.
- Support the development of technique-specific detection documentation.

Simulation scenarios should remain controlled and non-destructive.

## 7. Sysmon Endpoint Monitoring

Sysmon is used as the endpoint telemetry component.

It provides detailed information about selected Windows system activities.

### Relevant Sysmon Events

| Event ID | Event Type | Monitoring Purpose |
|---|---|---|
| 1 | Process Create | Process execution analysis |
| 3 | Network Connect | Network activity monitoring |
| 7 | Image Loaded | Image and module loading |
| 8 | CreateRemoteThread | Process interaction monitoring |
| 10 | Process Access | Process access analysis |
| 11 | File Create | File creation monitoring |
| 12 | Registry Event | Registry object activity |
| 13 | Registry Value Set | Registry modification monitoring |
| 14 | Registry Key/Value Rename | Registry rename monitoring |
| 22 | DNS Query | DNS activity monitoring |

*The events listed are relevant examples. Their availability depends on Sysmon configuration and the activity being investigated.*

## 8. Splunk Universal Forwarder

Splunk Universal Forwarder represents the log collection and forwarding component.

### Responsibilities

- Collect configured Windows event logs.
- Forward selected telemetry to Splunk Enterprise.
- Support centralized event analysis.
- Maintain a structured endpoint-to-SIEM data flow.

The specific inputs, outputs, destination address, and forwarding configuration are environment-dependent.

## 9. Splunk Enterprise SIEM

Splunk Enterprise is the centralized security monitoring platform.

### Responsibilities

- Receive forwarded endpoint telemetry.
- Index and search security events.
- Execute SPL detection queries.
- Analyze potentially suspicious activities.
- Support investigation and reporting.

### Detection Capabilities

The project documents detection concepts related to:

- Suspicious process execution.
- PowerShell and command-line activity.
- Registry modifications.
- Persistence-related activities.
- File system activity.
- Network connections.
- Discovery behaviors.

## 10. Event Processing and Communication Flow

The intended event processing sequence is:

```mermaid
sequenceDiagram
    participant T as Atomic Red Team
    participant W as Windows 11
    participant S as Sysmon
    participant U as Universal Forwarder
    participant SIEM as Splunk Enterprise
    participant A as SOC Analyst

    T->>W: Represent selected technique scenario
    W->>S: Generate endpoint activity
    S->>S: Record configured telemetry
    S->>U: Provide Windows event data
    U->>SIEM: Forward configured events
    SIEM->>SIEM: Index and process events
    A->>SIEM: Execute SPL searches
    SIEM-->>A: Return matching search results
    A->>A: Investigate and document findings
```

*This is a logical event-processing representation, not a claim that the interactions have been executed or validated.*

## 11. Environment Security Considerations

The laboratory design follows these security principles:

1. Use authorized and isolated testing environments.
2. Avoid targeting external systems.
3. Do not execute actual ransomware or destructive operations.
4. Avoid collecting real credentials or sensitive personal information.
5. Use harmless test data for collection and exfiltration-related scenarios.
6. Review simulation risks before documenting any test.
7. Maintain clear separation between expected behavior and verified findings.

## 12. Environment Limitations

The project focuses on Windows endpoint telemetry and Splunk-based detection concepts.

The following components are outside the defined architecture:

- Ubuntu Server.
- Wazuh.
- Suricata.
- Elasticsearch.
- Kibana.

The project does not claim complete enterprise network monitoring or full coverage of all MITRE ATT&CK techniques.

## 13. Summary

The laboratory environment provides a structured foundation for studying endpoint security monitoring and SIEM-based threat detection.

Windows 11 represents the endpoint, Sysmon provides telemetry, Splunk Universal Forwarder represents log forwarding, and Splunk Enterprise supports centralized detection and investigation.

Kali Linux and Atomic Red Team provide supporting security testing and simulation references.

---

**Document:** Laboratory Environment  
**Project:** MITRE ATT&CK Simulation & Detection Lab  
**Architecture:** Windows Endpoint + Sysmon + Splunk SIEM  
**Supporting Tools:** Kali Linux + Atomic Red Team
