# T1529 — System Shutdown/Reboot

## 1. Technique Overview

| Attribute | Details |
|---|---|
| Technique ID | T1529 |
| Technique Name | System Shutdown/Reboot |
| MITRE Tactic | Impact |
| Platform | Windows |
| Monitoring Focus | Unexpected system shutdown and restart activity |
| SIEM | Splunk |
| Endpoint Telemetry | Windows System Logs, Sysmon, and EDR |

**MITRE ATT&CK Reference:**  
https://attack.mitre.org/techniques/T1529/

### Description

T1529 describes adversary activity involving system shutdown or reboot to disrupt the availability of systems and services.

Unexpected shutdowns and restarts may affect business operations, interrupt services, and complicate incident response activities.

From a SOC analyst's perspective, the objective is to monitor shutdown and restart events, investigate their context, and identify potentially unauthorized or suspicious activity.

**Important:** A shutdown or reboot event is not automatically malicious. Authorized maintenance, Windows updates, hardware problems, and power interruptions can produce similar events.

## 2. Detection Objectives

The primary monitoring objectives are:

- Identify unexpected system shutdowns and restarts.
- Monitor relevant Windows System events.
- Identify the user or process associated with shutdown activity where available.
- Correlate shutdown events with preceding process activity.
- Investigate repeated or unusual restart patterns.
- Identify potential disruption of endpoint availability.
- Document investigation findings and recommendations.

## 3. Relevant Telemetry

| Event Source | Event ID | Monitoring Purpose |
|---|---:|---|
| Windows System Log | 1074 | User or process initiated shutdown/restart |
| Windows System Log | 6006 | Event Log service stopped normally |
| Windows System Log | 6008 | Previous shutdown was unexpected |
| Windows System Log | 41 | Unexpected kernel power event |
| Sysmon | 1 | Process creation context |
| EDR | Provider-specific | Endpoint activity and security alerts |

### Event interpretation

- **1074:** Provides information about a planned shutdown or restart request, including process and user context where recorded.
- **6006:** Indicates that the Event Log service stopped; it commonly accompanies an orderly shutdown.
- **6008:** Indicates that the previous shutdown was unexpected.
- **41:** Indicates that Windows restarted without a clean shutdown.

These events should be correlated rather than treated as independent proof of malicious activity.

## 4. Detection Architecture

```mermaid id="d6p8rx"
flowchart TD
    A["Windows Endpoint"] --> B["Shutdown or Restart Activity"]
    B --> C["Windows System Event Logs"]
    C --> D["Event ID 1074"]
    C --> E["Event ID 6006"]
    C --> F["Event ID 6008"]
    C --> G["Event ID 41"]
    H["Sysmon Process Events"] --> I["Splunk Universal Forwarder"]
    D --> I
    E --> I
    F --> I
    G --> I
    I --> J["Splunk SIEM"]
    J --> K["Shutdown/Reboot Monitoring"]
    K --> L["SOC Analyst Investigation"]
    L --> M["Evidence Correlation"]
    M --> N["Incident Documentation"]
```

## 5. Splunk Detection Queries

The following searches are defensive monitoring templates. Adapt the index, sourcetype, and field names to the actual Splunk environment.

### 5.1 Identify Shutdown and Restart Events

```spl id="p4w7zn"
index=* (EventCode=1074 OR EventID=1074)
| table _time Computer User
    EventCode EventID Message
| sort - _time
```

**Purpose:** Review recorded shutdown and restart requests.

### 5.2 Identify Unexpected Shutdown Events

```spl id="k8m2vf"
index=* (EventCode=6008 OR EventID=6008)
| table _time Computer EventCode EventID Message
| sort - _time
```

**Purpose:** Identify events indicating that the previous shutdown was unexpected.

### 5.3 Identify Kernel Power Events

```spl id="t5q9jc"
index=* (EventCode=41 OR EventID=41)
| table _time Computer EventCode EventID Message
| sort - _time
```

**Purpose:** Review unexpected kernel power events and investigate possible system availability issues.

### 5.4 Review Event Log Service Shutdown

```spl id="v3n6xb"
index=* (EventCode=6006 OR EventID=6006)
| table _time Computer EventCode EventID Message
| sort - _time
```

**Purpose:** Review normal Event Log service shutdown events as part of the system shutdown timeline.

### 5.5 Review Shutdown Activity by Endpoint

```spl id="m7x2qd"
index=* (EventCode=1074 OR EventID=1074 OR EventCode=6008 OR EventID=6008 OR EventCode=41 OR EventID=41)
| eval shutdown_event=coalesce(EventCode, EventID)
| stats count values(shutdown_event) AS event_types
    values(User) AS associated_users
    by Computer
| sort - count
```

**Purpose:** Summarize shutdown-related events by endpoint for further investigation.

### 5.6 Review Process Creation Context

```spl id="c9j4wk"
index=* source="*Sysmon*"
(EventCode=1 OR EventID=1)
| table _time Computer User Image
    ParentImage CommandLine ProcessId
| sort - _time
```

**Purpose:** Review process execution records that may provide context for a shutdown investigation.

**Detection caveat:** Process creation records do not independently prove that a process initiated a shutdown. Correlate them with Windows System event details and available endpoint telemetry.

## 6. SOC Investigation Workflow

### Step 1 — Identify the Event

Review Windows System logs for shutdown or restart-related events.

### Step 2 — Identify the Affected Endpoint

Record the hostname, event timestamp, and system availability impact.

### Step 3 — Examine Event Details

Review the event message, event ID, recorded user, and associated process information where available.

### Step 4 — Correlate Process Activity

Examine relevant Sysmon process creation events and other available endpoint telemetry.

### Step 5 — Check Operational Context

Determine whether the activity matches scheduled maintenance, Windows updates, or approved administrative work.

### Step 6 — Assess Potential Disruption

Investigate repeated, unexplained, or unusual shutdown and restart activity.

### Step 7 — Escalate When Necessary

Follow the organization's incident response process if unauthorized activity is suspected.

### Step 8 — Document Findings

Record the timeline, supporting events, affected endpoint, investigation outcome, and recommendations.

## 7. Investigation Flowchart

```mermaid id="r2v6kp"
flowchart TD
    A["Start: Shutdown or Restart Event"] --> B["Identify Affected Endpoint"]
    B --> C["Review Windows System Event"]
    C --> D["Examine User and Process Context"]
    D --> E["Correlate Sysmon and EDR Telemetry"]
    E --> F{"Authorized Activity?"}
    F -->|Yes| G["Document Expected Maintenance"]
    F -->|No| H["Investigate Potential Disruption"]
    F -->|Unknown| I["Collect Additional Evidence"]
    I --> E
    H --> J["Escalate for Incident Response"]
    G --> K["Complete Investigation"]
    J --> K
```

## 8. Potential False Positives

Legitimate activities may generate shutdown and restart events:

- Scheduled Windows updates.
- Authorized administrator maintenance.
- Planned system restarts.
- Hardware failures.
- Power interruptions.
- Battery depletion.
- Operating system crashes.
- Approved software installation.

Analysts should evaluate event messages, user context, maintenance schedules, and historical endpoint behavior before determining whether an event is suspicious.

## 9. Defensive Recommendations

- Forward Windows System logs to Splunk.
- Monitor unexpected shutdown and restart events.
- Establish normal endpoint restart baselines.
- Restrict unauthorized administrative access.
- Review unexpected power-related events.
- Correlate system events with endpoint security telemetry.
- Maintain endpoint availability monitoring.
- Document planned maintenance windows.
- Escalate repeated unexplained system disruptions.

## 10. Screenshot Documentation

The following prompts are for illustrative visuals only. They must not be represented as actual Windows or Splunk test evidence.

### Screenshot 1 — Windows Event Viewer

**Prompt:**

Create a realistic Windows Event Viewer-style interface showing conceptual System log entries for Event IDs 1074, 6006, 6008, and 41. Include timestamps, event levels, sources, and event IDs. Do not fabricate claims of an actual incident. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 2 — Splunk Shutdown Monitoring

**Prompt:**

Create a professional Splunk-style SOC dashboard showing conceptual Windows shutdown and restart monitoring. Include event ID, hostname, timestamp, user, and event description. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 3 — Endpoint Investigation

**Prompt:**

Create a cybersecurity SOC investigation interface showing a conceptual timeline of Windows shutdown and restart events correlated with process execution records. Include endpoint identity, user context, and analyst investigation notes. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 4 — Final SOC Investigation Workflow

**Prompt:**

Create a professional Blue Team SOC flowchart showing Windows shutdown event identification, endpoint investigation, process correlation, authorization assessment, incident escalation, and documentation. Add "Illustrative Mockup — Not Actual Lab Evidence".

## 11. Validation Status

| Activity | Status |
|---|---|
| MITRE ATT&CK mapping | Documented |
| Detection objectives | Documented |
| Windows event mapping | Documented |
| Splunk SPL templates | Provided |
| Investigation workflow | Documented |
| Actual shutdown/reboot simulation | Not performed |
| Actual detection validation | Not performed |
| Real endpoint screenshots | Not available |

No unauthorized shutdown or reboot activity is claimed to have been performed or detected.

## 12. Conclusion

T1529 — System Shutdown/Reboot highlights the importance of monitoring system availability and investigating unexpected shutdown or restart activity.

By correlating Windows System logs, Sysmon process events, and endpoint security telemetry in Splunk, SOC analysts can investigate potential system disruption and support evidence-based incident response.

This completes the Impact section and the MITRE ATT&CK Simulation & Detection Lab documentation.
