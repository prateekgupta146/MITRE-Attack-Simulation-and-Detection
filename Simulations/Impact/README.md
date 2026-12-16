# Impact — MITRE ATT&CK Simulation & Detection Lab

## 1. Overview

The Impact tactic focuses on adversary activities intended to disrupt, damage, or negatively affect systems, services, and organizational operations.

In this project, the Impact section documents two MITRE ATT&CK techniques:

| Technique ID | Technique Name | Detection Focus |
|---|---|---|
| T1486 | Data Encrypted for Impact | Suspicious file modification and potential ransomware behavior |
| T1529 | System Shutdown/Reboot | Unexpected system shutdown or restart activity |

**MITRE ATT&CK Reference:**  
https://attack.mitre.org/tactics/TA0040/

## 2. Detection Objectives

The SOC monitoring objectives include:

- Identify unusual file modification patterns.
- Investigate processes associated with suspicious file activity.
- Monitor unexpected system shutdown and restart events.
- Correlate endpoint events with Windows System logs.
- Identify potentially disruptive behavior.
- Document findings and recommend defensive actions.

## 3. Techniques Covered

### T1486 — Data Encrypted for Impact

This technique describes adversary activity involving encryption of data to disrupt access to files and systems.

**Monitoring focus:**
- Unusual file modification activity.
- Unexpected file extension changes.
- Processes associated with large-scale file operations.
- Suspicious changes across multiple directories.
- Endpoint alerts indicating possible ransomware behavior.

### T1529 — System Shutdown/Reboot

This technique describes adversary activity involving system shutdown or reboot to disrupt system availability.

**Monitoring focus:**
- Unexpected shutdown or restart events.
- Relevant Windows System event logs.
- Associated user and process context where available.
- Unplanned endpoint availability interruptions.
- Correlation with preceding suspicious activity.

## 4. Telemetry Sources

| Source | Event / Data | Purpose |
|---|---|---|
| Sysmon | Event ID 1 | Process creation |
| Sysmon | Event ID 11 | File creation |
| Sysmon | Event ID 23 or 26, if configured | File deletion activity |
| Windows System Log | Event ID 1074 | User or process initiated shutdown/restart |
| Windows System Log | Event ID 6006 | Event Log service stopped |
| Windows System Log | Event ID 6008 | Unexpected shutdown |
| Windows System Log | Event ID 41 | Unexpected kernel power event |
| EDR | Provider-specific | Suspicious file and process behavior |

**Important:** These events provide investigation context, not automatic proof of malicious activity. Sysmon Event ID 11 records file creation and does not independently detect encryption. File modification and ransomware detection may require EDR, file-integrity monitoring, or additional telemetry.

## 5. Impact Detection Architecture

```mermaid id="k8m4pt"
flowchart TD
    A["Windows Endpoint"] --> B["File Activity"]
    A --> C["System Shutdown or Restart"]
    A --> D["Process Execution"]
    B --> E["Endpoint Telemetry"]
    C --> F["Windows System Events"]
    D --> G["Sysmon Event ID 1"]
    E --> H["Splunk Universal Forwarder"]
    F --> H
    G --> H
    H --> I["Splunk SIEM"]
    I --> J["Impact Detection Searches"]
    J --> K["SOC Analyst Investigation"]
    K --> L["Evidence Correlation"]
    L --> M["Incident Documentation"]
```

## 6. Splunk Monitoring Approach

The individual technique documentation provides defensive SPL templates for:

- Suspicious file activity and potential ransomware indicators.
- Process execution associated with unusual file operations.
- Unexpected shutdown and restart events.
- Correlation of endpoint and Windows System telemetry.

All searches are illustrative templates. Actual field names, indexes, source types, and event availability depend on the configured Splunk data inputs.

## 7. SOC Investigation Workflow

1. Identify a suspicious file activity alert or unexpected system restart.
2. Record the affected endpoint and event timestamp.
3. Examine relevant process and user context.
4. Review associated Sysmon and Windows System events.
5. Correlate activity with EDR and other available telemetry.
6. Determine whether the behavior is authorized, suspicious, or inconclusive.
7. Escalate suspected incidents according to the response process.
8. Document evidence and recommended defensive measures.

## 8. Investigation Flowchart

```mermaid id="q5n7vx"
flowchart TD
    A["Impact Alert"] --> B["Identify Affected Endpoint"]
    B --> C["Determine Activity Type"]
    C --> D{"File Activity or System Disruption?"}
    D -->|File Activity| E["Review File and Process Telemetry"]
    D -->|Shutdown or Restart| F["Review Windows System Events"]
    E --> G["Correlate Endpoint Evidence"]
    F --> G
    G --> H{"Suspicious Behavior Identified?"}
    H -->|Yes| I["Escalate for Incident Response"]
    H -->|No| J["Document Expected Activity"]
    H -->|Inconclusive| K["Collect Additional Evidence"]
    K --> G
    I --> L["Document Investigation"]
    J --> L
```

## 9. Potential False Positives

### T1486
- Legitimate file encryption.
- Backup and synchronization operations.
- Software updates.
- Bulk file conversion.
- Authorized administrative activity.

### T1529
- Scheduled maintenance.
- Authorized administrator restart.
- Windows updates.
- Power interruptions.
- Hardware failures.
- Planned system maintenance.

## 10. Defensive Recommendations

- Maintain reliable endpoint and Windows event logging.
- Deploy endpoint protection and ransomware behavior monitoring.
- Maintain regular offline or immutable backups.
- Apply least-privilege access controls.
- Monitor unexpected file modification patterns.
- Review shutdown and restart events.
- Establish incident response and recovery procedures.
- Test backup restoration processes periodically.

## 11. Screenshot Documentation

The following prompts are intended for illustrative visuals, not actual lab evidence.

### Screenshot 1 — File Activity Monitoring

**Prompt:**

Create a professional Splunk-style SOC dashboard displaying conceptual Windows endpoint file activity monitoring. Include hostname, timestamp, process name, file path, and activity classification. Do not claim ransomware was detected. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 2 — Potential Ransomware Investigation

**Prompt:**

Create a realistic cybersecurity investigation dashboard showing conceptual indicators of unusual file modification behavior across multiple directories. Include process context, endpoint identity, event timeline, and analyst investigation status. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 3 — Windows Shutdown Monitoring

**Prompt:**

Create a Splunk-style dashboard showing conceptual Windows System events for shutdown and restart monitoring, including Event IDs 1074, 6006, 6008, and 41. Clearly distinguish expected and unexpected activity without asserting maliciousness. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 4 — Impact Investigation Workflow

**Prompt:**

Create a professional Blue Team SOC flowchart showing suspicious file activity and unexpected shutdown investigation, telemetry correlation, analyst assessment, incident escalation, and documentation. Add "Illustrative Mockup — Not Actual Lab Evidence".

## 12. Validation Status

| Activity | Status |
|---|---|
| MITRE ATT&CK mapping | Documented |
| T1486 detection approach | Documented |
| T1529 detection approach | Documented |
| Telemetry mapping | Documented |
| Splunk detection approach | Documented |
| Investigation workflows | Documented |
| Actual impact simulation | Not performed |
| Actual detection validation | Not performed |
| Real endpoint screenshots | Not available |

## 13. Conclusion

The Impact section documents defensive monitoring approaches for identifying potentially disruptive endpoint activity.

By correlating Sysmon telemetry, Windows System events, and endpoint security data in Splunk, SOC analysts can investigate suspicious file activity and unexpected system shutdowns.

This section completes the documentation framework for the Impact tactic in the MITRE ATT&CK Simulation & Detection Lab.
