# MITRE ATT&CK Simulation & Detection Lab
A hands-on cybersecurity home lab focused on simulating adversary behaviours, monitoring endpoint activities, and developing SIEM-based detections using the MITRE ATT&CK framework.
This project demonstrates a practical Blue Team / SOC Analyst workflow by combining controlled attack simulations, Windows endpoint telemetry, Sysmon log collection, Splunk SIEM monitoring, threat hunting, and security investigation.

The lab is designed around 30 MITRE ATT&CK techniques, with individual detection use cases, SPL queries, event analysis, and investigation documentation.

---

## Project Objectives:
The primary objective of this project is to develop practical SOC Analyst skills through hands-on attack simulation and detection engineering.

Key objectives:
- Simulate selected adversary behaviours aligned with MITRE ATT&CK Enterprise techniques.
- Generate and collect Windows endpoint telemetry using Sysmon.
- Forward endpoint security events to Splunk for centralized monitoring.
- Develop SPL-based detection queries to identify suspicious activities.
- Investigate security events and analyse process execution, command-line activity, and system behaviour.
- Map detected activities to relevant MITRE ATT&CK tactics and techniques.
- Document detection findings, false-positive considerations, and defensive recommendations.
- Develop practical experience in threat hunting, SIEM monitoring, and incident investigation.

---

## Lab Environment:
The project uses a Windows-based endpoint monitoring environment with Kali Linux for controlled security testing.

| Component | Technology | Role |
|---|---|---|
| Host Machine | Windows 11 | Primary lab environment |
| Attacker Machine | Kali Linux | Controlled attack simulation |
| Target Endpoint | Windows 11 | Endpoint monitoring and investigation |
| SIEM Platform | Splunk Enterprise | Security event monitoring and detection |
| Endpoint Monitoring | Sysmon | Windows process and system telemetry |
| Log Collection | Splunk Universal Forwarder, where configured | Endpoint log forwarding |
| Attack Simulation | Atomic Red Team | MITRE ATT&CK-aligned simulations |
| Detection Language | SPL | Security event investigation and detection |
| Virtualization | Oracle VirtualBox | Isolated lab environment |

**Lab Architecture:**
- Virtualization: Oracle VirtualBox.
- Network configuration: Isolated lab networking, configured according to the actual environment.
- Endpoint telemetry: Sysmon.
- Log pipeline: Windows Sysmon → Splunk data collection → Splunk SIEM.
- Attack simulation: Kali Linux and controlled Windows-based Atomic Red Team tests.
- Detection methodology: SPL queries mapped to MITRE ATT&CK.

No Ubuntu Server is required for this project.

### Architecture Overview:
```text
       KALI LINUX
    Attack Simulation
           |
           |
   Controlled Activities
           |
           v
      WINDOWS 11
     Target Endpoint
           |
           v
         SYSMON
   Endpoint Telemetry
           |
           v
   SPLUNK DATA COLLECTION
           |
           v
      SPLUNK SIEM
           |
     +-----+------+
     |            |
     v            v
  SPL QUERIES   THREAT HUNTING
     |            |
     +-----+------+
           |
           v
    SECURITY INVESTIGATION
           |
           v
    MITRE ATT&CK MAPPING
           |
           v
     DETECTION REPORTS
```

*Note: Final network addresses, Splunk deployment location, and forwarding configuration will be documented using the actual lab configuration.*

---

## The 30 MITRE ATT&CK Techniques:
 1. The project covers 30 selected MITRE ATT&CK techniques across eight adversary tactics.
 2. The techniques are grouped by their respective MITRE ATT&CK tactics, while the Run # column preserves the planned simulation sequence.

### 1. Discovery (14) — Understanding the Environment:
The Discovery tactic focuses on identifying system information, users, processes, network configurations, security tools, and other resources within an environment.

| Run # | Simulation Scenario | MITRE ID | Detection Documentation |
|---|---|---|---|
| 1 | Current User Discovery (Whoami) | T1033 | [View](detections/T1033-whoami.md) |
| 2 | System Information Discovery (Systeminfo) | T1082 | [View](detections/T1082-system-info.md) |
| 3 | Process Discovery (Tasklist) | T1057 | [View](detections/T1057-process-discovery.md) |
| 4 | Network Configuration Discovery (Ipconfig) | T1016 | [View](detections/T1016-network-config.md) |
| 5 | Network Connections Discovery (Netstat) | T1049 | [View](detections/T1049-network-connections.md) |
| 6 | Local Account Discovery (Net User) | T1087.001 | [View](detections/T1087-local-account-discovery.md) |
| 7 | Local Group Discovery (Net Localgroup) | T1069.001 | [View](detections/T1069-local-group-discovery.md) |
| 8 | Network Share Discovery (Net Share) | T1135 | [View](detections/T1135-network-share-discovery.md) |
| 9 | File and Directory Discovery (Dir/Tree) | T1083 | [View](detections/T1083-file-directory-discovery.md) |
| 10 | Query Registry | T1012 | [View](detections/T1012-query-registry.md) |
| 20 | System Time Discovery | T1124 | [View](detections/T1124-system-time-discovery.md) |
| 26 | Password Policy Discovery | T1201 | [View](detections/T1201-password-policy.md) |
| 27 | Security Software Discovery | T1518.001 | [View](detections/T1518-001-security-software.md) |
| 28 | Peripheral Device Discovery | T1120 | [View](detections/T1120-peripheral-devices.md) |

### 2. Execution (2) — Executing Commands and Scripts:
The Execution tactic involves running commands, scripts, or other executable content to perform activities within a compromised environment.

| Run # | Simulation Scenario | MITRE ID | Detection Documentation |
|---|---|---|---|
| 11 | PowerShell Execution and Encoded Command Detection | T1059.001 | [View](detections/T1059-001-powershell.md) |
| 12 | Windows Command Shell and Batch Execution | T1059.003 | [View](detections/T1059-003-cmd-shell.md) |

### 3. Persistence (3) — Maintaining Access

The Persistence tactic focuses on identifying activities that allow adversaries to maintain access to a system across restarts or changes in user sessions.

| Run # | Simulation Scenario | MITRE ID | Detection Documentation |
|---|---|---|---|
| 13 | Scheduled Task Creation | T1053.005 | [View](detections/T1053-005-scheduled-task.md) |
| 14 | Registry Run Key Modification | T1547.001 | [View](detections/T1547-001-registry-run-key.md) |
| 29 | Background Intelligent Transfer Service (BITS) Activity | T1197 | [View](detections/T1197-bits-jobs.md) |

### 4. Defense Evasion (4) — Identifying Evasive Activities

The Defense Evasion tactic focuses on behaviours that may attempt to hide malicious activities, modify system configurations, or interfere with security monitoring.

| Run # | Simulation Scenario | MITRE ID | Detection Documentation |
|---|---|---|---|
| 16 | Rundll32 Execution Monitoring | T1218.011 | [View](detections/T1218-011-rundll32.md) |
| 17 | File Deletion Activity | T1070.004 | [View](detections/T1070-004-file-deletion.md) |
| 18 | Command History Clearing Activity | T1070.003 | [View](detections/T1070-003-clear-history.md) |
| 19 | Registry Modification Monitoring | T1112 | [View](detections/T1112-modify-registry.md) |

### 5. Command and Control (1) — External Communication

The Command and Control tactic focuses on identifying communication and tool-transfer behaviours that may be used to interact with external infrastructure.

| Run # | Simulation Scenario | MITRE ID | Detection Documentation |
|---|---|---|---|
| 15 | Ingress Tool Transfer | T1105 | [View](detections/T1105-ingress-tool-transfer.md) |

### 6. Collection (3) — Gathering Information

The Collection tactic focuses on identifying activities that gather information from local systems before potential exfiltration.

| Run # | Simulation Scenario | MITRE ID | Detection Documentation |
|---|---|---|---|
| 21 | Screen Capture Activity | T1113 | [View](detections/T1113-screen-capture.md) |
| 22 | Clipboard Data Collection | T1115 | [View](detections/T1115-clipboard-data.md) |
| 23 | Data Archiving Activity | T1560.001 | [View](detections/T1560-001-archive-data.md) |

### 7. Exfiltration (1) — Data Transfer Monitoring

The Exfiltration tactic focuses on identifying suspicious data-transfer activities that may indicate unauthorized information movement.

| Run # | Simulation Scenario | MITRE ID | Detection Documentation |
|---|---|---|---|
| 24 | Exfiltration Over Command and Control Channel | T1041 | [View](detections/T1041-exfiltration-c2.md) |

### 8. Impact (2) — Identifying Disruptive Activities

The Impact tactic focuses on identifying activities that may affect system availability, data integrity, or normal business operations.

| Run # | Simulation Scenario | MITRE ID | Detection Documentation |
|---|---|---|---|
| 25 | Ransomware Behaviour and File Encryption Simulation | T1486 | [View](detections/T1486-ransomware-encryption.md) |
| 30 | System Shutdown Activity | T1529 | [View](detections/T1529-system-shutdown.md) |

**Coverage Summary:**

| MITRE ATT&CK Tactic | Planned Techniques |
|---|---:|
| Discovery | 14 |
| Execution | 2 |
| Persistence | 3 |
| Defense Evasion | 4 |
| Command and Control | 1 |
| Collection | 3 |
| Exfiltration | 1 |
| Impact | 2 |
| **Total** | **30** |

**Additional coverage planned:** Credential Access and Lateral Movement will be considered as future project extensions.

---

## Detection Engineering and Investigation:
Each technique will have an individual detection write-up containing the following information:

- **Technique Overview:** Description of the ATT&CK technique and its security relevance.
- **Simulation Methodology:** Controlled test scenario and the corresponding Atomic Red Team reference, where applicable.
- **Telemetry Collection:** Relevant Windows Security and Sysmon events.
- **Splunk Investigation:** SPL queries used to search and identify the generated events.
- **Detection Analysis:** Examination of process names, command-line arguments, parent processes, timestamps, and other relevant event attributes.
- **MITRE Mapping:** Mapping of observed activities to their corresponding ATT&CK tactic and technique.
- **False Positive Analysis:** Identification of legitimate administrative activities that could produce similar events.
- **Detection Improvements:** Recommendations for refining detection logic and reducing false positives.
- **Evidence:** Screenshots of the simulation, collected events, and verified Splunk results.

Only successfully reproduced and verified detections will be marked as completed.

---

## Tools and Technologies:
| Technology | Purpose |
|---|---|
| Splunk Enterprise | SIEM monitoring, event analysis, and detection engineering |
| Sysmon | Windows endpoint telemetry and process monitoring |
| Atomic Red Team | Controlled MITRE ATT&CK technique simulations |
| Kali Linux | Security testing and simulation environment |
| Windows 11 | Target endpoint and event generation |
| Splunk Universal Forwarder | Endpoint log forwarding, where configured |
| SPL | Search Processing Language for security investigations |
| MITRE ATT&CK | Adversary behaviour classification and technique mapping |
| Oracle VirtualBox | Virtualized lab environment |

---

## Project Repository Structure

```text
MITRE-ATTACK-Simulation-and-Detection/
│
├── README.md
│
├── documentation/
│   ├── project-overview.md
│   ├── lab-architecture.md
│   └── installation-and-configuration.md
│
├── detections/
│   ├── README.md
│   ├── whoami.md
│   ├── system-info.md
│   ├── process-discovery.md
│   ├── network-config.md
│   └── ...
│
├── detection-rules/
│   ├── process-discovery.spl
│   ├── system-discovery.spl
│   ├── powershell-detection.spl
│   └── scheduled-task-detection.spl
│
├── screenshots/
│   ├── 01-lab-setup/
│   ├── 02-attack-simulation/
│   ├── 03-sysmon-events/
│   └── 04-splunk-detection/
│
├── reports/
│   ├── incident-investigation-report.md
│   ├── mitre-technique-mapping.md
│   └── final-project-report.md
│
└── findings/
    ├── detection-findings.md
    └── false-positive-analysis.md
```

---

## Security Considerations:
All simulations are intended for a controlled and isolated lab environment.
- Attack simulations will be performed only on authorized lab machines.
- Destructive activities will use harmless substitutes or non-destructive simulations.
- No real ransomware deployment or unauthorized data exfiltration will be performed.
- Security configurations will not be weakened on production systems.
- Evidence will be collected from the controlled test environment.
- Sensitive system information, credentials, and personal data will not be published.

---

## Project Outcomes:
The completed project is intended to demonstrate practical knowledge and experience in:
- Security Information and Event Management (SIEM).
- Windows endpoint monitoring and Sysmon event analysis.
- MITRE ATT&CK framework and adversary behaviour mapping.
- Atomic Red Team-based attack simulation.
- SPL-based detection engineering.
- Threat hunting and suspicious activity investigation.
- Security event analysis and incident documentation.
- False-positive analysis and detection improvement.

---

## Future Enhancements:
- Expand detection coverage to Credential Access and Lateral Movement.
- Develop additional custom Splunk detection rules.
- Improve alert correlation and investigation workflows.
- Extend detection coverage across additional Windows security event sources.
- Develop more comprehensive MITRE ATT&CK coverage reporting.
- Explore automated incident response workflows.

---

## Author
**Cybersecurity | SOC Analyst | Blue Team Operations**

This project is part of a practical cybersecurity portfolio focused on security monitoring, threat detection, endpoint investigation, and continuous development of Blue Team capabilities.

**Project Focus:** MITRE ATT&CK Simulation, SIEM Detection Engineering, Threat Hunting, and Incident Investigation.
