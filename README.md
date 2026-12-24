# Windows Endpoint Network Connection Investigation

## Overview

This lab focuses on investigating network activity from a Windows endpoint using native PowerShell networking cmdlets, `netstat`, process information, DNS cache data, Windows Firewall configuration, and Sysmon telemetry.

The objective was to understand how endpoint network connections can be identified, mapped to processes, and evaluated in the context of normal system and application activity.

The investigation included TCP connection enumeration, listening-port analysis, UDP endpoint collection, DNS review, process correlation, Sysmon Event ID 3 and 22 analysis, and controlled DNS and TCP connectivity tests.

## Lab Environment

| Component | Details |
|---|---|
| Hostname | `DESKTOP-9MMM37V` |
| Operating System | Windows 10 Pro |
| OS Build | 26300 |
| Architecture | 64-bit |
| PowerShell | 7.7.1 |
| Investigation Date | 24 December 2026 |
| Workspace | `C:\EPP-EDR-Labs\Step03-Lab05` |

## Investigation Scope

The investigation covered:

- Collection of host, network interface, IP address, DNS server, and routing information.
- Enumeration of active TCP connections and UDP endpoints.
- Identification of TCP listening ports and associated processes.
- Correlation of TCP connections with process IDs, executable paths, command lines, and parent process IDs.
- Review of the Windows DNS client cache.
- Collection of Sysmon Event IDs 1, 3, and 22.
- Controlled DNS resolution and TCP connectivity testing against `example.com`.
- Review of Windows Firewall profiles and enabled inbound/outbound rules.
- Evidence inventory generation and SHA256 hash validation.

## Investigation Workflow

### 1. Baseline Collection

Collected system information, current user, PowerShell version, security service status, IP configuration, DNS server configuration, IP addresses, and routing table.

### 2. Network Connection Enumeration

Used `Get-NetTCPConnection`, `Get-NetUDPEndpoint`, and `netstat -ano` to collect endpoint network state.

### 3. Listening Port Analysis

Enumerated TCP listeners and UDP endpoints, then associated TCP listening ports with process names, PIDs, and executable paths where available.

### 4. Process-to-Network Correlation

Mapped TCP connection ownership to process information using `Win32_Process`, including executable path, command line, and parent PID.

### 5. DNS Investigation

Reviewed the DNS client cache and collected Sysmon DNS query events.

### 6. Sysmon Telemetry Review

Reviewed the following event types:

| Event ID | Purpose |
|---|---|
| 1 | Process creation |
| 3 | Network connection |
| 22 | DNS query |

The Sysmon Operational channel was confirmed enabled. Event availability remains dependent on the active Sysmon configuration and collection window.

### 7. Controlled Connectivity Tests

Two benign tests were performed against `example.com`:

- DNS resolution using `Resolve-DnsName`.
- TCP connectivity testing to port 443 using `Test-NetConnection`.

The DNS test generated a matching Sysmon Event ID 22. The TCP test succeeded, but the dedicated Sysmon TCP test export was empty.

### 8. Firewall Review and Evidence Integrity

Collected Windows Firewall profile information and enabled inbound/outbound rules. Generated an evidence inventory and SHA256 manifest for collected evidence files.

## Key Findings

### Network Connections

The endpoint showed multiple established HTTPS connections associated with applications including Chrome, Microsoft Copilot, OneDrive, Microsoft Teams, Zoho Mail, and McAfee.

A local loopback connection was observed between Elastic Agent and its OpenTelemetry Collector.

The Wazuh Agent connection to `192.168.174.128:1514` was observed in `SynSent` state during the captured snapshot. This is a point-in-time observation and does not establish the overall health or availability of the Wazuh manager.

### Listening Ports

Observed listeners included Windows RPC-related ports, SMB-related ports, VMware authentication services, Elastic Agent local endpoints, and other system/application services.

A listening port identifies a process accepting connections on a local endpoint; it does not by itself establish exposure, exploitation, or malicious activity.

### DNS Activity

The DNS client cache contained Microsoft-related entries and local hostname/reverse-lookup records.

The controlled `example.com` DNS query resolved successfully and generated Sysmon Event ID 22 with `QueryStatus: 0`.

### Sysmon Network and DNS Telemetry

Sysmon Event ID 3 and Event ID 22 records provided visibility into network and DNS activity.

Periodic DNS and network activity associated with Zoho Mail - Desktop.exe was observed. DNS failures were also recorded for multiple applications during the investigation window.

### Separate Process Investigation Lead

Sysmon Event ID 1 records showed recurring PowerShell execution launched by `WmiPrvSE.exe` under `NT AUTHORITY\SYSTEM`, approximately every five seconds.

The command referenced:

`C:\WMIPermanentEventLab\Payload\wmi-payload.ps1`

This activity is a significant investigation lead because of its recurring execution pattern and WMI parent process. However, the script contents, WMI subscription configuration, authorization, and purpose were not validated in this network investigation. It must not be classified as confirmed malicious based only on the observed process telemetry.

## Controlled Test Results

| Test | Result | Sysmon Validation |
|---|---|---|
| DNS resolution for `example.com` | Successful | Event ID 22 captured |
| TCP connection to `example.com:443` | Successful | Dedicated Event ID 3 export empty |
| ICMP ping | Unsuccessful | TCP connectivity still succeeded |

The failed ping did not indicate a failed TCP connection. `Test-NetConnection` reported `TcpTestSucceeded: True`.

## Evidence Structure

```text
Step03-Lab05/
├── evidence/
│   ├── baseline/
│   ├── controlled-test/
│   ├── dns/
│   ├── event-logs/
│   ├── listening-ports/
│   ├── network-connections/
│   └── process-correlation/
├── analysis/
├── logs/
└── reports/
```

## Tools and Commands

- PowerShell 7.7.1
- `Get-NetTCPConnection`
- `Get-NetUDPEndpoint`
- `Get-NetIPConfiguration`
- `Get-NetIPAddress`
- `Get-DnsClientServerAddress`
- `Get-NetRoute`
- `Get-DnsClientCache`
- `Resolve-DnsName`
- `Test-NetConnection`
- `Get-CimInstance Win32_Process`
- `Get-NetFirewallProfile`
- `Get-NetFirewallRule`
- `Get-WinEvent`
- `netstat -ano`
- `wevtutil`
- Sysmon

## Important Investigation Lessons

- A network connection should be correlated with its owning process before drawing conclusions.
- Process name alone is insufficient; executable path, command line, user context, and parent process provide additional context.
- A listening port is not automatically an exposed or vulnerable service.
- UDP endpoints are not equivalent to established TCP connections. UDP is connectionless.
- DNS cache entries and DNS query events represent different evidence sources.
- A successful connectivity test does not guarantee that a corresponding Sysmon event was captured.
- A failed ICMP ping does not prove that TCP connectivity is unavailable.
- A blank event export means no matching records were returned by that query; it does not prove that the activity never occurred.
- Recurring process execution should be investigated using script content, persistence configuration, and authorization context before assigning a verdict.

## Evidence Handling

The investigation generated an evidence inventory and SHA256 manifest covering 31 evidence artifacts.

Before publishing this repository, review and sanitize internal IP addresses, usernames, host-specific paths, process command lines, and any other environment-specific information that should not be publicly disclosed.

## Conclusion

This investigation demonstrated how endpoint network visibility can be built by combining connection snapshots, listening-port enumeration, DNS information, process correlation, firewall configuration, and Sysmon telemetry.

The main takeaway is that network investigation is not simply about identifying remote IP addresses or ports. It requires correlating network state with the responsible process, understanding expected application behavior, validating telemetry coverage, and clearly separating observed facts from assumptions.
