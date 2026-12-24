# Windows-Endpoint-Network-Connection-Investigation
## Overview
### Introduction

Endpoint network investigation is the process of identifying how a system communicates with other devices, services, and external destinations.

For a SOC analyst, network activity becomes more useful when it can be connected to the process responsible for the communication. An IP address or port alone rarely provides enough context to determine whether activity is expected or suspicious.

A useful investigation combines network connection state, process ownership, DNS activity, listening ports, firewall configuration, and endpoint telemetry.

### 1. TCP Connections

TCP is a connection-oriented protocol. Windows exposes active TCP connection information through `Get-NetTCPConnection`.

Important fields include:

- Local address and port.
- Remote address and port.
- Connection state.
- Owning process ID.

Common TCP states include:

- `Established` – a TCP session is established.
- `Listen` – a process is waiting for incoming connections.
- `SynSent` – a connection attempt has been initiated.
- `TimeWait` – a connection has entered a normal TCP closing state.

A connection state is a point-in-time observation. Repeated collection may be necessary to understand whether a connection is persistent or transient.

### 2. Listening Ports

A listening port identifies a local endpoint waiting for incoming communication.

The process that owns the listener should be identified and reviewed. The executable path and service context can help determine whether the listener is expected.

A listener bound to `127.0.0.1` is different from one bound to `0.0.0.0` or a specific network interface. However, binding address alone does not establish actual external reachability.

Firewall policy, routing, network segmentation, and other controls must also be considered.

### 3. UDP Endpoints

UDP is connectionless. Unlike TCP, it does not establish a session using a handshake.

`Get-NetUDPEndpoint` provides local UDP endpoint information, including the local address, port, and owning process ID.

UDP endpoint data should not be described as established TCP-style connections.

Common UDP uses include DNS, NTP, NetBIOS, mDNS, LLMNR, and QUIC.

### 4. Process-to-Network Correlation

Process correlation helps answer:

- Which process owns the connection?
- Where is the executable located?
- What command line was used?
- Which parent process launched it?
- Is the process running under an expected user or service account?

The PID from network connection data can be correlated with process information from `Win32_Process`.

Process names should not be used as the only basis for a verdict. Executable path, command line, parent process, user context, signature, and expected application behavior provide additional evidence.

### 5. DNS Investigation

DNS translates hostnames into IP addresses and is an important source of endpoint activity.

Two useful evidence sources are:

**DNS client cache:** Shows locally cached DNS information available at collection time.

**Sysmon Event ID 22:** Records DNS query activity when the relevant Sysmon telemetry is enabled and captured.

A DNS query result should be evaluated with its process, query name, timestamp, query status, and returned addresses.

A failed DNS query does not automatically indicate malicious activity. Timeouts and network errors may occur during normal connectivity issues.

### 6. Sysmon Network Telemetry

The following Sysmon event IDs are relevant:

| Event ID | Description | Investigation Use |
|---|---|---|
| 1 | Process creation | Identify process execution and command lines |
| 3 | Network connection | Review process-associated network connections |
| 22 | DNS query | Identify DNS queries and their originating processes |

Telemetry depends on the active Sysmon configuration. A missing event may indicate that the event was not configured, generated, retained, or matched by the query. It should not automatically be interpreted as proof that the activity did not occur.

### 7. Firewall Configuration

Windows Firewall profiles and rules provide information about the endpoint's configured network access controls.

Reviewing firewall configuration helps an investigator understand the policy context of a connection.

However, an exported rule list does not prove that a particular connection was allowed or blocked. The applicable profile, rule filters, protocol, addresses, ports, and relevant logging must be considered.

### 8. Controlled Connectivity Validation

Controlled tests help validate whether the endpoint can resolve a hostname or connect to a specific destination port.

For example:

- `Resolve-DnsName` validates DNS resolution.
- `Test-NetConnection` tests network connectivity to a destination and port.

ICMP ping and TCP connectivity are separate tests. A failed ping does not necessarily mean that a TCP connection will fail.

A controlled test is more useful when its timestamp, destination, result, and corresponding endpoint telemetry are collected together.

### 9. Evidence Integrity

Network investigations often produce multiple CSV and text artifacts.

An evidence inventory records the collected files and their metadata. A SHA256 manifest helps identify whether the files have changed after collection.

Hashing supports evidence integrity, but it does not independently prove that the original collection was complete or accurate.

### Conclusion

Effective endpoint network investigation requires more than identifying remote addresses and port numbers. The analyst must correlate network activity with process context, understand protocol behavior, validate telemetry coverage, and distinguish confirmed observations from assumptions.

The goal is not to label every unfamiliar connection as malicious. It is to build a defensible explanation from multiple sources of evidence.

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

## Lab Objectives

### Primary Objective

Develop practical skills to investigate Windows endpoint network activity and determine how network connections, listening ports, DNS queries, and process execution can be correlated during a SOC investigation.

### Learning Objectives

By completing this lab, the learner should be able to:

1. **Establish endpoint network context**
   - Collect IP configuration, DNS server settings, interface information, and routing details.
   - Understand how the endpoint is connected to its local network.

2. **Identify active TCP connections**
   - Enumerate TCP connections and interpret their local/remote endpoints.
   - Understand common TCP states and their investigative significance.

3. **Investigate listening ports**
   - Identify TCP listeners and their owning processes.
   - Review process paths and distinguish local bindings from broader interface bindings.

4. **Examine UDP endpoints**
   - Collect local UDP endpoint information.
   - Understand why UDP endpoint records differ from TCP connection states.

5. **Correlate network activity with processes**
   - Map owning PIDs to process names and executable paths.
   - Review command lines and parent process IDs to establish execution context.

6. **Investigate DNS activity**
   - Review the Windows DNS client cache.
   - Identify DNS queries and evaluate their status and returned records.

7. **Analyze Sysmon network telemetry**
   - Understand the investigative value of Event IDs 1, 3, and 22.
   - Validate whether controlled activity is represented in endpoint telemetry.

8. **Review firewall configuration**
   - Collect firewall profiles and enabled inbound/outbound rules.
   - Understand the limitations of using configuration exports as proof of connection outcomes.

9. **Perform controlled connectivity validation**
   - Test DNS resolution and TCP connectivity using benign commands.
   - Distinguish ICMP reachability from TCP connectivity.

10. **Preserve investigation evidence**
    - Maintain an organized evidence structure.
    - Generate an evidence inventory and SHA256 manifest.
    - Document collection limitations and unresolved questions.

### Expected Learning Outcome

The learner should be able to explain how a SOC analyst investigates an endpoint network connection, identifies its owning process, reviews related DNS and Sysmon telemetry, and evaluates whether the observed activity is expected, suspicious, or still requires further investigation.

The learner should also be able to document findings without treating an unfamiliar IP address, open port, failed query, or missing event as proof of compromise.


## Lab Scenario

### Scenario

You are working as a Level 1 SOC Analyst responsible for reviewing endpoint activity on a Windows workstation.

An endpoint may communicate with internal infrastructure, cloud services, security agents, collaboration applications, and external destinations as part of normal operation. However, unexpected network activity can also be associated with unauthorized tools, suspicious processes, command-and-control communication, or attempts to access internal services.

Your task is to perform a structured investigation of the workstation's network activity and establish which processes are responsible for the observed connections.

### Investigation Context

The workstation is operating normally from the user's perspective. No confirmed security incident has been provided.

You are expected to collect evidence before forming conclusions.

The investigation should answer the following questions:

- Which TCP connections are active on the endpoint?
- Which local ports are listening for incoming connections?
- Which processes own the observed network connections?
- Are there UDP endpoints that require additional context?
- What DNS records are present in the client cache?
- Which DNS queries and network connections are recorded by Sysmon?
- Do the observed connections align with identifiable applications or system components?
- What does the Windows Firewall configuration show?
- Can controlled DNS and TCP tests be validated through endpoint telemetry?

### Investigation Tasks

#### Task 1 – Establish the Endpoint Baseline

Collect operating system, user, PowerShell, network interface, IP address, DNS server, and routing information.

Record the investigation start time and the status of relevant endpoint security services.

#### Task 2 – Review Network Activity

Enumerate active TCP connections, UDP endpoints, and listening ports.

Identify the process associated with each relevant endpoint and collect additional process context where available.

#### Task 3 – Analyze DNS and Sysmon Evidence

Review the DNS client cache and Sysmon Event IDs 1, 3, and 22.

Correlate network and DNS records with process names, PIDs, timestamps, and destination information.

#### Task 4 – Validate Controlled Activity

Perform a benign DNS resolution test and a TCP connectivity test against `example.com`.

Record the test windows and compare the results with the corresponding Sysmon telemetry.

#### Task 5 – Review Firewall Configuration

Collect firewall profiles and enabled inbound and outbound rules.

Use the configuration as supporting context rather than assuming that a rule export proves the outcome of a specific connection.

#### Task 6 – Preserve Evidence

Export the investigation artifacts, create an evidence inventory, and generate SHA256 hashes.

Document missing telemetry, incomplete correlations, and any observations that require further investigation.

### Expected Analyst Approach

The analyst should use a process of evidence correlation rather than relying on individual indicators.

For example, an established connection on port 443 is not automatically suspicious. Its owning process, executable path, command line, destination, DNS context, and expected application behavior should be reviewed.

Similarly, a listening port does not automatically mean that a service is exposed to the internet. Its binding address and applicable network controls must be considered.

### Reporting Requirement

The final investigation report should separate:

- **Confirmed observations:** Directly supported by collected evidence.
- **Potential concerns:** Activity that deserves further validation.
- **Unknowns:** Questions that could not be answered with the available evidence.
- **Limitations:** Missing events, incomplete process information, or collection constraints.

### Scenario Outcome

The objective is to produce a defensible endpoint network investigation report that explains the observed network activity, identifies the responsible processes where possible, validates controlled tests, and records unresolved findings without making unsupported claims.

The investigation is considered complete when the evidence is organized, its integrity is documented, and the analyst can clearly explain both what the collected data establishes and what remains unknown.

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

