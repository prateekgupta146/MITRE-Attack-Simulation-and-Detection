# Network Topology

## Overview:
The documented lab architecture uses an isolated VirtualBox Host-Only network to represent communication between the security testing environment and the monitored Windows endpoint.

| Component | Operating System | Assigned Role |
|---|---|---|
| SIEM / Testing Machine | Kali Linux | Security testing and Splunk SIEM |
| Target Endpoint | Windows 11 | Endpoint monitoring and telemetry generation |

### Network Configuration:
- Virtualization platform: Oracle VirtualBox
- Network mode: Host-Only Network
- Network segment: 192.168.56.0/24
- Kali Linux: 192.168.56.101 (reference address)
- Windows 11: 192.168.56.102 (reference address)

**Important:** These addresses are reference values from the project architecture, not verified configuration values.

### Communication Flow:
1. The security testing environment represents the source of controlled test activity.
2. The Windows endpoint represents the monitored system.
3. Sysmon and Windows logging provide endpoint telemetry.
4. The Universal Forwarder represents the log transportation component.
5. Splunk provides centralized searching and detection analysis.

### Security Considerations:
- Keep testing within an isolated lab environment.
- Do not conduct simulations against external systems.
- Avoid using real malware or destructive payloads.
- Use harmless substitutes for destructive attack scenarios.
- Do not expose SIEM management interfaces to untrusted networks.
