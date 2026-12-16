# Practical Implementation — MITRE ATT&CK Simulation & Detection Lab

## 1. Overview

This section documents the practical implementation of the MITRE ATT&CK Simulation & Detection Lab.

The objective is to demonstrate how endpoint activities can be simulated in a controlled Windows environment, collected through Sysmon, monitored using Splunk, and investigated from a Security Operations Center (SOC) perspective.

The practical implementation focuses on validating the complete detection workflow rather than relying exclusively on theoretical documentation.

## 2. Lab Environment

| Component | Purpose |
|---|---|
| Windows 11 | Target endpoint for controlled simulations |
| Kali Linux | Security testing environment |
| Sysmon | Endpoint activity monitoring |
| Splunk Enterprise | SIEM monitoring and investigation |
| Splunk Universal Forwarder | Windows event forwarding |
| MITRE ATT&CK | Adversary behavior classification |

**Operating system constraint:** This project does not require Ubuntu Server.

## 3. Implementation Phases

| Phase | Description |
|---|---|
| 01 — Lab Readiness | Verify the endpoint, monitoring tools, and connectivity |
| 02 — Telemetry Collection | Validate Windows and Sysmon event ingestion |
| 03 — Attack Simulation | Perform controlled, non-destructive ATT&CK simulations |
| 04 — Detection Engineering | Develop and test Splunk SPL detection queries |
| 05 — SOC Investigation | Analyze events, investigate suspicious activity, and document findings |
| 06 — Validation & Findings | Record results, limitations, and genuine evidence |

## 4. Evidence and Documentation Standards

Every practical activity should include:

- Objective of the activity.
- Relevant MITRE ATT&CK technique ID.
- Tools and environment used.
- Simulation procedure.
- Expected telemetry.
- Actual observed telemetry.
- Splunk detection query, where applicable.
- Investigation findings.
- Genuine screenshots captured from the lab environment.

**Evidence integrity:** Illustrative diagrams and mockups must never be presented as actual test results. Practical screenshots must come from the real lab environment.

## 5. Current Implementation Status

| Phase | Status |
|---|---|
| Lab Readiness | In Progress |
| Telemetry Collection | Pending Validation |
| Attack Simulation | Pending |
| Detection Engineering | Pending |
| SOC Investigation | Pending |
| Validation & Findings | Pending |

Statuses will be updated only after the corresponding activities have been performed and validated.

## 6. Project Outcome

The intended outcome is a practical SOC-oriented security monitoring lab demonstrating:

- Endpoint telemetry collection.
- MITRE ATT&CK technique mapping.
- SIEM-based threat detection.
- SPL detection engineering.
- Security event investigation.
- Evidence-based reporting.

---

**Project:** MITRE ATT&CK Simulation & Detection Lab  
**Focus:** Blue Team Operations | SOC Monitoring | Threat Detection | SIEM Investigation
