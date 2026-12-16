# T1201 — Password Policy Discovery

## 1. Technique Overview

| Attribute | Details |
|---|---|
| MITRE ATT&CK ID | T1201 |
| Technique Name | Password Policy Discovery |
| Tactic | Discovery |
| Platform | Windows |
| Primary Telemetry | Sysmon Process Creation and Windows Security Logs |
| SIEM | Splunk Enterprise |
| Reference | https://attack.mitre.org/techniques/T1201/ |

### Description

Password Policy Discovery involves obtaining information about an organization's password requirements and account policies.

An adversary may inspect password length requirements, complexity rules, account lockout thresholds, and password expiration settings.

This information can help an adversary understand the target environment's authentication controls.

From a SOC analyst perspective, monitoring password-policy discovery commands can help identify reconnaissance activity involving account security configuration.

---

## 2. Detection Objective

The objective is to identify commands and processes used to inspect Windows password policies.

The detection approach focuses on:

- Identifying password-policy enumeration utilities.
- Monitoring process creation and command-line arguments.
- Reviewing PowerShell execution telemetry where available.
- Identifying the executing user and parent process.
- Examining relevant domain or local security policy context.
- Correlating policy discovery with other account reconnaissance activity.
- Mapping candidate behavior to MITRE ATT&CK T1201.

---

## 3. Illustrative Windows Commands

The following are legitimate administrative commands that can retrieve password-policy information.

| Command | Purpose |
|---|---|
| `net accounts` | Displays local or domain account policy information, depending on context. |
| `net accounts /domain` | Displays domain account policy information when applicable and authorized. |
| `Get-LocalUser` | Retrieves local user account information. It is not itself a complete password-policy query. |
| `secedit /export` | Exports local security policy configuration to a file. |

### Example commands

```cmd
:: Display local account policy information
net accounts

:: Display domain account policy information
net accounts /domain
```

PowerShell example:

```powershell
# Display local account information
Get-LocalUser |
    Select-Object Name, Enabled, PasswordRequired, PasswordExpires
```

The PowerShell example provides account-property context; it should not be interpreted as a complete password-policy assessment.

These are benign documentation examples. They are not claims of executed simulation activity.

---

## 4. Telemetry Collection

### Sysmon Event ID 1 — Process Creation

Sysmon Event ID 1 can capture execution of password-policy discovery utilities.

Relevant processes include:

- `net.exe`
- `net1.exe`
- `secedit.exe`
- `powershell.exe`

| Field | Investigation Purpose |
|---|---|
| Image | Executable path |
| CommandLine | Executed command and arguments |
| User | Executing account |
| ParentImage | Parent process |
| ProcessId | Process identifier |
| Computer | Reporting endpoint |
| UtcTime | Event timestamp |

### Windows Security Logs

Windows Security logs can provide additional account and policy context depending on the configured audit policy.

Relevant security events may include:

| Event ID | Description | Investigation Relevance |
|---|---|---|
| 4739 | Domain Policy was changed | Identifies domain policy changes, not ordinary policy queries |
| 4719 | System audit policy was changed | Provides context about audit-policy modifications |
| 4624 | An account was successfully logged on | Helps establish the account and logon context |
| 4625 | An account failed to log on | May provide authentication context during related investigations |

**Important:** These events do not directly record every password-policy discovery command. In particular, Event ID 4739 concerns a domain policy change, not a policy read.

### Additional telemetry considerations

- PowerShell Script Block Logging can capture script content through Event ID 4104 when configured.
- Group Policy and security configuration records may provide supporting context.
- Domain controller telemetry may be required to investigate domain-level policy activity.
- Sysmon Event ID 1 is useful for identifying the command execution itself.

---

## 5. Splunk Detection Searches

The following SPL searches are illustrative detection templates.

### Query 1 — Detect Net Accounts Execution

```spl
index=windows EventCode=1
(
    (Image="*\\net.exe" CommandLine="*accounts*")
    OR (Image="*\\net1.exe" CommandLine="*accounts*")
)
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies command execution involving `net accounts`.

### Query 2 — Detect Domain Password Policy Queries

```spl
index=windows EventCode=1
(
    (Image="*\\net.exe" CommandLine="*/domain*")
    OR (Image="*\\net1.exe" CommandLine="*/domain*")
)
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Surfaces domain-related net commands for analyst review.

This query is intentionally broad. The `/domain` argument alone does not establish password-policy discovery; review the complete command line for `accounts`.

### Query 3 — Detect Security Policy Export Activity

```spl
index=windows EventCode=1
Image="*\\secedit.exe"
CommandLine="*/export*"
| table _time host User Image CommandLine ParentImage ProcessId
| sort - _time
```

**Purpose:** Identifies execution of the security policy export utility.

### Query 4 — Review Domain Policy Change Events

```spl
index=windows EventCode=4739
| table _time host SubjectUserName SubjectDomainName
| sort - _time
```

**Purpose:** Reviews domain password or account policy change context.

This is a policy-change investigation query, not a direct detection of policy discovery.

### Query 5 — Summarize Candidate Password Policy Discovery

```spl
index=windows EventCode=1
(
    (Image="*\\net.exe" CommandLine="*accounts*")
    OR (Image="*\\net1.exe" CommandLine="*accounts*")
    OR (Image="*\\secedit.exe" CommandLine="*/export*")
)
| stats count values(CommandLine) as commands values(ParentImage) as parent_processes by host User
| sort - count
```

**Purpose:** Summarizes candidate password-policy discovery activity by endpoint and user.

### Query assumptions

These examples assume:

- The Splunk index is named `windows`.
- Sysmon process creation events use `EventCode=1`.
- Windows Security Event 4739 is collected where relevant.
- Fields such as `Image`, `CommandLine`, `User`, and `ParentImage` are available.

Actual index names, sourcetypes, and field extraction must be adapted to the deployment.

These searches identify candidate behavior and do not independently establish malicious intent.

---

## 6. SOC Analyst Investigation Procedure

When password-policy discovery activity is identified:

1. Record the event timestamp and affected endpoint.
2. Identify the process and complete command line.
3. Determine whether the command queries local or domain policy.
4. Identify the executing user.
5. Examine the parent process and execution context.
6. Determine whether the user has an administrative or support role.
7. Review related account-discovery activity.
8. Check relevant policy-change and authentication telemetry where available.
9. Document findings and map suspicious behavior to T1201.

### Investigation workflow

```mermaid
flowchart TD
    A["T1201 Candidate Event"] --> B["Identify Policy Discovery Command"]
    B --> C["Review Complete Command Line"]
    C --> D["Determine Local or Domain Context"]
    D --> E["Identify User and Endpoint"]
    E --> F["Inspect Parent Process"]
    F --> G["Review Related Account Activity"]
    G --> H["Check Available Security Policy Context"]
    H --> I{"Activity Unusual?"}
    I -->|Yes| J["Escalate for Investigation"]
    I -->|No| K["Document Expected Activity"]
    I -->|Unclear| L["Collect Additional Telemetry"]
    J --> M["Map to MITRE T1201"]
    K --> N["Close or Monitor"]
    L --> M
```

---

## 7. Potential False Positives

Password-policy discovery is common during authorized administration and security management.

Potential false-positive scenarios include:

- IT administrators reviewing account policies.
- Domain administrators performing configuration checks.
- Security compliance assessments.
- Identity and access management reviews.
- Authorized vulnerability assessments.
- Group Policy troubleshooting.
- Automated configuration inventory.
- Help-desk investigations.

### False-positive assessment

Analysts should consider:

- Whether the user is authorized to inspect account policies.
- Whether the command is expected on the endpoint.
- Whether the parent process belongs to approved administrative tooling.
- Whether the activity occurs during a scheduled audit.
- Whether related account discovery or authentication activity is unusual.

---

## 8. Detection Limitations

- Sysmon Event ID 1 records command execution but does not prove the command succeeded.
- Policy-query commands may be executed through alternate tools or APIs.
- Windows Security Event 4739 records policy changes, not routine policy reads.
- PowerShell script visibility depends on logging configuration.
- Domain policy investigations may require domain controller telemetry.
- Legitimate administrators frequently inspect password policies.
- A single policy-discovery event does not demonstrate malicious intent.

---

## 9. Screenshot and Visual Documentation

Suggested screenshot directory:

`screenshots/discovery/`

### Visual prompt — T1201 Password Policy Discovery

> Create a professional cybersecurity SOC documentation infographic for MITRE ATT&CK T1201 — Password Policy Discovery. Show a Windows 11 endpoint, a password-policy configuration panel displaying conceptual categories such as minimum password length, complexity requirements, expiration settings, and account lockout policy. Illustrate benign Windows commands such as net accounts and secedit /export, Sysmon Process Creation telemetry, Windows Security logs, Splunk SIEM analysis, and a SOC analyst investigating account-policy reconnaissance. Include readable labels "T1201", "Sysmon Event ID 1", "Windows Security Event 4739 — Policy Change Context", and "Splunk Detection". Use a modern dark navy and blue cybersecurity portfolio theme. Clearly display "ILLUSTRATIVE MOCKUP — NOT LIVE TELEMETRY". Do not invent actual organizational policies, hostnames, user accounts, timestamps, or detection results.

### Genuine evidence to capture if the lab is implemented later

- Actual process creation event for `net accounts` or another relevant utility.
- Actual command-line arguments.
- Actual PowerShell or security-policy telemetry, if configured and collected.
- Actual Splunk search results containing collected events.

Illustrative visuals must not be presented as genuine lab evidence.

---

## 10. Validation Status

| Validation Item | Status |
|---|---|
| MITRE technique reference | Documented |
| Windows command examples | Documented |
| Sysmon telemetry requirements | Documented |
| Windows Security event references | Documented |
| Splunk detection searches | Illustrative |
| SOC investigation workflow | Documented |
| Actual simulation | Not performed |
| Detection effectiveness | Not validated |
| Genuine screenshots | Not available |

---

## 11. Expected SOC Analyst Learning Outcomes

This technique demonstrates how a SOC analyst can:

- Understand Windows password-policy configuration.
- Identify commands used for policy discovery.
- Analyze Sysmon process creation telemetry.
- Review command-line arguments.
- Distinguish policy queries from policy changes.
- Investigate user and parent-process context.
- Correlate account-discovery and policy-related activity.
- Develop Splunk searches for candidate reconnaissance.
- Map suspicious behavior to MITRE ATT&CK T1201.

**Conclusion:** Monitoring password-policy discovery commands can help SOC analysts identify potential reconnaissance involving authentication controls. Process execution telemetry, account context, and available policy logs provide a useful foundation for investigating T1201.
