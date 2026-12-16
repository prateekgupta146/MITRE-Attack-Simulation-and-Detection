# T1115 — Clipboard Data Detection

## 1. Technique Overview

| Attribute | Details |
|---|---|
| Technique ID | T1115 |
| Technique Name | Clipboard Data |
| MITRE Tactic | Collection |
| Platform | Windows |
| Monitoring Focus | Suspicious clipboard access |
| SIEM | Splunk |
| Endpoint Telemetry | Sysmon, Windows Event Logs, and application-specific monitoring |

**MITRE ATT&CK Reference:**  
https://attack.mitre.org/techniques/T1115/

### Description

Clipboard Data describes adversary activity involving the collection of information stored in a system clipboard.

The clipboard may temporarily contain copied text, credentials, account information, documents, and other sensitive data.

From a SOC analyst's perspective, monitoring unusual application behavior and suspicious processes associated with clipboard operations can help identify potentially unauthorized information collection.

**Important:** Standard Sysmon process creation events do not record clipboard contents or independently prove clipboard access. Application-specific telemetry or EDR capabilities may be required.

## 2. Detection Objectives

The primary monitoring objectives are:

- Identify unusual applications associated with clipboard operations.
- Review suspicious process execution and parent-process relationships.
- Investigate unexpected scripting activity.
- Correlate application behavior with other endpoint events.
- Identify potential unauthorized information collection.
- Document findings and recommend defensive actions.

## 3. Relevant Telemetry

| Event Source | Event ID | Monitoring Purpose |
|---|---:|---|
| Sysmon | 1 | Process creation |
| Sysmon | 7 | Image loading, if configured |
| Sysmon | 11 | File creation |
| PowerShell Operational | 4104 | Script block logging, if enabled |
| EDR | Provider-specific | Application behavior and supported clipboard monitoring |

### Telemetry limitations

- Sysmon Event ID 1 records process creation, not clipboard access.
- Sysmon Event ID 7 records image loading when configured, not clipboard contents.
- Sysmon Event ID 11 records file creation, not clipboard activity.
- PowerShell Event ID 4104 may provide script execution context but does not automatically prove clipboard data was collected.
- Clipboard monitoring requires suitable application-specific or endpoint monitoring capabilities.
- Sensitive clipboard contents should not be collected or exposed unnecessarily during an investigation.

## 4. Detection Architecture

```mermaid id="4nq7pz"
flowchart TD
    A["Windows Endpoint"] --> B["Application Activity"]
    A --> C["Process Execution"]
    A --> D["PowerShell Logging"]
    B --> E["EDR or Application-Specific Monitoring"]
    C --> F["Sysmon"]
    D --> G["Windows Event Logging"]
    E --> H["Splunk SIEM"]
    F --> H
    G --> H
    H --> I["SOC Analyst Investigation"]
    I --> J["Evidence Correlation"]
    J --> K["Incident Documentation"]
```

## 5. Splunk Detection Queries

The following SPL searches are defensive investigation templates. They require appropriate telemetry to be collected and indexed.

### 5.1 Review Process Creation Events

```spl id="8c8zdo"
index=* source="*Sysmon*"
(EventCode=1 OR EventID=1)
| table _time Computer User Image ParentImage CommandLine ProcessId
| sort - _time
```

**Purpose:** Review process execution that may provide context for suspicious clipboard-related activity.

### 5.2 Review PowerShell Script Block Logging

```spl id="7fzx2u"
index=* source="*PowerShell*"
(EventCode=4104 OR EventID=4104)
| table _time Computer User Message
| sort - _time
```

**Purpose:** Examine available PowerShell script block events for potentially suspicious application behavior.

### 5.3 Review Unusual Process Execution

```spl id="k8q3cm"
index=* source="*Sysmon*"
(EventCode=1 OR EventID=1)
| eval process_name=lower(Image)
| where match(process_name,
    "(powershell|pwsh|wscript|cscript|python|mshta)")
| table _time Computer User Image ParentImage CommandLine
| sort - _time
```

**Purpose:** Review selected scripting and execution processes for further investigation.

**Limitation:** These applications have legitimate uses. Their execution alone does not indicate clipboard collection.

### 5.4 Review Image Loading Events

```spl id="b2q7vx"
index=* source="*Sysmon*"
(EventCode=7 OR EventID=7)
| table _time Computer Image Loaded
    Signed SignatureStatus ProcessId
| sort - _time
```

**Purpose:** Review available image-loading telemetry for contextual analysis.

Event ID 7 requires appropriate Sysmon configuration and can generate substantial event volume.

### 5.5 Combine Available Process and Script Events

```spl id="g3d5qw"
index=*
(
    (source="*Sysmon*" AND (EventCode=1 OR EventID=1))
    OR
    (source="*PowerShell*" AND (EventCode=4104 OR EventID=4104))
)
| eval event_type=case(
    EventCode=1 OR EventID=1, "Process Creation",
    EventCode=4104 OR EventID=4104, "PowerShell Script Block",
    true(), "Other"
)
| table _time Computer event_type User Image CommandLine Message ProcessId
| sort Computer _time
```

**Purpose:** Present available process and PowerShell events together for analyst investigation.

This query does not directly detect clipboard access. It provides supporting telemetry that must be correlated with suitable application-specific evidence.

## 6. SOC Investigation Workflow

### Step 1 — Identify Suspicious Activity

Review endpoint alerts or unusual application behavior associated with potential clipboard access.

### Step 2 — Identify the Endpoint

Record the affected computer, user, and relevant timestamp.

### Step 3 — Examine Process Context

Review process image, parent process, command line, and available process identifiers.

### Step 4 — Review Script Activity

Examine relevant PowerShell script block events when logging is enabled.

### Step 5 — Check Application-Specific Telemetry

Use approved EDR or application monitoring capabilities to investigate whether clipboard access occurred.

### Step 6 — Correlate Events

Compare process activity, application telemetry, and other relevant endpoint events.

### Step 7 — Protect Sensitive Information

Avoid collecting or displaying actual clipboard contents unless explicitly necessary and authorized.

### Step 8 — Document Findings

Record the available evidence, assessment, potential impact, and recommended response.

## 7. Investigation Flowchart

```mermaid id="p7v9cx"
flowchart TD
    A["Start: Clipboard Activity Investigation"] --> B["Identify Suspicious Application"]
    B --> C["Review Endpoint and User"]
    C --> D["Examine Process Execution"]
    D --> E["Review Script and Application Logs"]
    E --> F["Check Supported Clipboard Telemetry"]
    F --> G{"Evidence of Unauthorized Access?"}
    G -->|Yes| H["Escalate for Incident Response"]
    G -->|No| I["Document Expected Activity"]
    G -->|Inconclusive| J["Gather Additional Evidence"]
    J --> F
    H --> K["Record Findings and Recommendations"]
    I --> L["Close Investigation"]
    K --> L
```

## 8. Potential False Positives

Legitimate applications may access the clipboard as part of normal operation:

- Clipboard managers.
- Password managers.
- Office applications.
- Remote desktop software.
- Browser applications.
- Text editors.
- Productivity and collaboration tools.
- Accessibility utilities.

Analysts should consider application ownership, user context, expected business activity, and organizational policy.

## 9. Recommended Defensive Measures

- Use approved EDR capabilities where available.
- Monitor unusual application execution.
- Apply least-privilege access controls.
- Restrict unauthorized software installation.
- Maintain relevant endpoint logging.
- Review suspicious scripting activity.
- Protect sensitive information during investigations.
- Document unusual application behavior.
- Follow organizational privacy and evidence-handling requirements.

## 10. Screenshot Documentation

The following prompts are for illustrative visuals only. They must be clearly labelled as mockups, not actual endpoint evidence.

### Screenshot 1 — Clipboard Monitoring Dashboard

**Prompt:**

Create a professional cybersecurity SOC dashboard showing conceptual clipboard-related application monitoring on a Windows endpoint. Include application name, hostname, user, timestamp, and investigation status. Do not display real clipboard contents or credentials. Add the watermark "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 2 — Sysmon Process Investigation

**Prompt:**

Create a realistic Splunk-style interface displaying conceptual Sysmon Event ID 1 process creation records. Include timestamp, computer, user, image, parent image, command line, and process ID. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 3 — PowerShell Event Investigation

**Prompt:**

Create a professional Splunk dashboard showing conceptual PowerShell Event ID 4104 script block logging records. Include timestamps, endpoint names, users, and sanitized illustrative message excerpts. Do not display sensitive information. Add "Illustrative Mockup — Not Actual Lab Evidence".

### Screenshot 4 — SOC Investigation Workflow

**Prompt:**

Create a professional Blue Team SOC flowchart showing suspicious application identification, process review, script activity analysis, application-specific clipboard telemetry, evidence correlation, and incident documentation. Add "Illustrative Mockup — Not Actual Lab Evidence".

## 11. Validation Status

| Activity | Status |
|---|---|
| MITRE ATT&CK mapping | Documented |
| Detection objectives | Documented |
| Sysmon telemetry mapping | Documented |
| PowerShell logging mapping | Documented |
| Splunk SPL templates | Provided |
| SOC investigation workflow | Documented |
| Actual clipboard access simulation | Not performed |
| Actual clipboard detection validation | Not performed |
| Real endpoint screenshots | Not available |

No actual clipboard collection or successful detection is claimed.

## 12. Conclusion

T1115 — Clipboard Data highlights the importance of protecting sensitive information temporarily stored in endpoint clipboards.

By combining process monitoring, script logging, application-specific telemetry, and Splunk-based investigation, SOC analysts can investigate potentially unauthorized clipboard access while maintaining appropriate privacy and evidence-handling practices.
