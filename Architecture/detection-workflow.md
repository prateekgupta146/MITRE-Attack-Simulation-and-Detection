# SOC Detection and Investigation Workflow

## 1. Introduction

This document describes the detection and investigation methodology used in the MITRE ATT&CK Simulation & Detection Lab.

The workflow focuses on identifying suspicious endpoint activities, analyzing Sysmon telemetry, developing Splunk SPL detection queries, and mapping potential adversary behavior to the MITRE ATT&CK framework.

The objective is to establish a structured approach to security monitoring and investigation from a SOC analyst perspective.

## 2. Detection Lifecycle

The project follows a nine-stage detection lifecycle:

```mermaid
flowchart TD
    A["1. Select MITRE ATT&CK Technique"]
    B["2. Define Simulation Scenario"]
    C["3. Identify Expected Endpoint Activity"]
    D["4. Identify Relevant Sysmon Telemetry"]
    E["5. Develop Splunk SPL Detection Query"]
    F["6. Analyze Search Results"]
    G["7. Investigate Suspicious Activity"]
    H["8. Map Findings to MITRE ATT&CK"]
    I["9. Document Findings and Recommendations"]

    A --> B --> C --> D --> E --> F --> G --> H --> I

    style A fill:#e8eaf6,stroke:#3949ab,color:#123
    style E fill:#dceeff,stroke:#2878b5,color:#123
    style G fill:#e1f5e8,stroke:#28834a,color:#123
    style I fill:#fff0d9,stroke:#c58a26,color:#123
```

## 3. Workflow Stages

### Stage 1: MITRE ATT&CK Technique Selection

Select a technique from the 30 techniques included in the project.

Record:

- Technique ID.
- Technique name.
- Associated tactic.
- Technique description.
- Expected adversary behavior.

### Stage 2: Simulation Scenario Definition

Define a controlled test scenario corresponding to the selected technique.

The scenario should explain:

- What behavior is being represented.
- Why the behavior is relevant to security monitoring.
- Which endpoint activities may be generated.
- What telemetry may be useful for detection.

### Stage 3: Endpoint Activity Identification

Identify the Windows activities associated with the scenario.

Examples include:

- Process execution.
- PowerShell activity.
- Command-line execution.
- Registry modifications.
- Scheduled task creation.
- Network connection activity.
- File operations.

### Stage 4: Sysmon Telemetry Identification

Identify the Sysmon event categories and fields that may provide evidence of the activity.

| Sysmon Event ID | Event Category | Detection Relevance |
|---|---|---|
| 1 | Process Create | Process execution and command-line analysis |
| 3 | Network Connect | Network connection monitoring |
| 7 | Image Loaded | DLL and module loading analysis |
| 8 | CreateRemoteThread | Potential process injection activity |
| 10 | Process Access | Process access monitoring |
| 11 | File Create | File creation activity |
| 12 | Registry Event | Registry object creation or deletion |
| 13 | Registry Value Set | Registry value modification |
| 14 | Registry Key/Value Rename | Registry rename activity |
| 22 | DNS Query | DNS activity monitoring |

**Note:** Event availability depends on Sysmon configuration and the activity being investigated. Not every technique produces every event category.

### Stage 5: Splunk SPL Detection Development

Develop a Splunk SPL search based on the selected technique and expected telemetry.

A detection query should consider:

- Relevant event identifiers.
- Process names.
- Command-line arguments.
- Parent process information.
- User account context.
- Registry paths.
- Network indicators.
- Time-based conditions.

The query should be designed to identify suspicious behavior while considering legitimate administrative activity.

### Stage 6: Search Result Analysis

Review the results returned by Splunk.

The analysis should consider:

- Event timestamps.
- Host information.
- User accounts.
- Process names.
- Parent-child process relationships.
- Command-line arguments.
- Relevant file paths.
- Network destinations.

The objective is to distinguish potentially suspicious activity from normal system behavior.

### Stage 7: SOC Investigation

Investigate relevant events using available endpoint and SIEM telemetry.

The investigation should answer:

1. What activity occurred?
2. Which endpoint was involved?
3. Which process or account was associated with the activity?
4. When did the event occur?
5. Does the behavior match a known ATT&CK technique?
6. Is additional investigation required?

### Stage 8: MITRE ATT&CK Mapping

Map the observed behavior to the appropriate MITRE ATT&CK technique.

Record:

- ATT&CK tactic.
- Technique ID.
- Technique name.
- Relevant telemetry.
- Detection logic.
- Investigation observations.

### Stage 9: Findings and Recommendations

Document the investigation outcome in a structured format.

The report should include:

- Technique information.
- Detection objective.
- Relevant telemetry.
- Detection query.
- Investigation explanation.
- Potential indicators.
- False-positive considerations.
- Detection limitations.
- Recommended security controls.

## 4. Investigation Decision Workflow

```mermaid
flowchart TD
    A["Splunk Search Results"]
    B{"Relevant Events Found?"}
    C["Review Event Details"]
    D{"Suspicious Behavior?"}
    E["Document No Relevant Detection"]
    F["Perform SOC Investigation"]
    G["Map to ATT&CK Technique"]
    H["Record Findings"]
    I["Provide Security Recommendations"]

    A --> B
    B -->|No| E
    B -->|Yes| C
    C --> D
    D -->|No| E
    D -->|Yes| F
    F --> G --> H --> I

    style B fill:#fff0d9,stroke:#c58a26,color:#123
    style D fill:#fff0d9,stroke:#c58a26,color:#123
    style F fill:#e1f5e8,stroke:#28834a,color:#123
```

## 5. Detection Documentation Template

Each technique-specific detection document should follow this structure:

| Field | Description |
|---|---|
| Technique ID | MITRE ATT&CK technique identifier |
| Technique Name | Official technique name |
| Tactic | Associated ATT&CK tactic |
| Objective | Purpose of the detection |
| Simulation Scenario | Description of the test scenario |
| Expected Activity | Expected endpoint behavior |
| Sysmon Events | Relevant event identifiers |
| Detection Query | Splunk SPL search |
| Investigation | SOC analyst investigation procedure |
| Potential Indicators | Relevant suspicious activity indicators |
| False Positives | Possible legitimate explanations |
| Recommendations | Suggested security improvements |
| Validation Status | Not tested, illustrative, or validated with evidence |

## 6. Detection Validation Status

The project uses the following documentation statuses:

- **Not Tested:** No independent validation has been performed.
- **Illustrative:** The scenario or detection query is provided as an example but has not been independently validated.
- **Validated:** Supporting telemetry and detection results have been independently verified and documented.

A detection must not be described as validated without supporting evidence.

## 7. SOC Investigation Reporting Principles

The following principles guide investigation documentation:

1. Maintain an objective and evidence-based approach.
2. Record relevant event details and timestamps.
3. Avoid classifying activity as malicious without sufficient evidence.
4. Consider legitimate administrative and system activities.
5. Map findings to ATT&CK only when supported by observed behavior.
6. Document detection limitations and possible false positives.
7. Recommend appropriate defensive improvements.

## 8. Expected Outcomes

The workflow provides a consistent structure for:

- Understanding adversary behavior.
- Identifying useful endpoint telemetry.
- Developing SIEM detection searches.
- Investigating suspicious security events.
- Mapping activity to MITRE ATT&CK.
- Producing structured SOC investigation reports.

---

**Document:** SOC Detection and Investigation Workflow  
**Project:** MITRE ATT&CK Simulation & Detection Lab  
**Focus:** Threat Detection | SIEM Investigation | MITRE ATT&CK Mapping
