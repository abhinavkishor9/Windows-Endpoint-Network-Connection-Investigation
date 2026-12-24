# Investigation Notes – Windows Endpoint Network Connection Investigation

## 1. Investigation Metadata

| Field | Value |
|---|---|
| Hostname | `DESKTOP-9MMM37V` |
| Operating System | Windows 10 Pro |
| Build | 26300 |
| PowerShell | 7.7.1 |
| Investigation Date | 24 December 2026 |
| Start Time | 07:29:58 |
| End Time | 09:45:20 |
| Recorded Duration | 02:15:21.9051617 |
| Workspace | `C:\EPP-EDR-Labs\Step03-Lab05` |

The investigation collected endpoint network configuration, TCP connections, UDP endpoints, listening ports, DNS information, process correlation, Sysmon telemetry, firewall configuration, and evidence integrity data.

## 2. Baseline Findings

The initial collection included:

- Host and operating system information.
- Current user and PowerShell version.
- Sysmon, Wazuh, and Windows Defender service status.
- Network interface and IP address configuration.
- DNS server configuration.
- Routing table.
- Windows Firewall profiles and enabled rules.

The primary active Wi-Fi address observed during the controlled TCP test was `192.168.1.11`.

## 3. TCP Connections and Process Correlation

TCP connection data was collected using:

- `Get-NetTCPConnection`
- `netstat -ano`
- `Get-CimInstance Win32_Process`

The process-correlation output included local and remote addresses, ports, connection state, PID, process name, executable path, command line, and parent PID.

### Notable observations

| Process | Observed Activity |
|---|---|
| `chrome.exe` | Multiple established HTTPS connections and connections using port 5228 |
| `copilotapp.exe` | Multiple established HTTPS connections |
| `OneDrive.exe` | Established HTTPS connections |
| `ms-teams.exe` | Established HTTPS connection |
| `msedgewebview2.exe` | Established HTTPS connections |
| `Zoho Mail - Desktop.exe` | Established HTTPS connections |
| `mc-fw-host.exe` | Established HTTPS connection |
| `pwsh.exe` | Established connection to `20.37.198.118:443` |
| `wazuh-agent.exe` | Connection to `192.168.174.128:1514` in `SynSent` state |

A loopback connection was observed between:

- `elastic-agent.exe`, PID 5196
- `elastic-otel-collector.exe`, PID 12128

The local endpoints were `127.0.0.1:23889` and `127.0.0.1:49711`.

These observations describe the collected snapshot. They do not establish the full history or purpose of each connection.

## 4. Listening Port Analysis

TCP listeners were collected and correlated with process information.

Notable observations included:

| Port | Process / Component | Observation |
|---|---|---|
| 135 | `svchost.exe` | RPC-related listener |
| 139 | System | NetBIOS-related listener |
| 445 | System | SMB-related listener |
| 902, 912 | `vmware-authd.exe` | VMware authentication service |
| 5040 | `svchost.exe` | Connected Devices Platform service |
| 6789, 6791 | `elastic-agent.exe` | Local Elastic Agent endpoints |
| 21217, 49711 | `elastic-otel-collector.exe` | Local collector endpoints |
| 49664–49668 | Windows processes | Windows RPC/service endpoints |

The presence of a listener does not independently prove that it is reachable from an external network. Binding address, firewall policy, network profile, and routing context must also be considered.

## 5. UDP Endpoint Analysis

UDP endpoints were collected separately using `Get-NetUDPEndpoint`.

Observed endpoint categories included:

- NTP – port 123
- NetBIOS – ports 137–138
- SSDP – port 1900
- QWAVE – port 2177
- LLMNR – port 5355
- mDNS – port 5353
- QUIC – UDP port 443

UDP is connectionless. These records represent local UDP endpoints and do not provide the same connection-state information available for TCP.

## 6. DNS Findings

The DNS client cache contained entries associated with Microsoft services, the local hostname, and reverse DNS records.

The controlled DNS test was performed against `example.com`.

### Controlled DNS test

| Field | Result |
|---|---|
| Test start | 09:40:48 |
| Test end | 09:40:59 |
| Query | `example.com` |
| A records | `172.66.147.243`, `104.20.23.154` |
| AAAA record | `2606:4700:91b5:72db:f20d:0:ef6b:ff98` |
| Sysmon Event ID | 22 |
| Query status | 0 |
| Process | `pwsh.exe`, PID 32500 |

The DNS test was successful and a matching Sysmon Event ID 22 was captured.

## 7. Sysmon Network and DNS Findings

The Sysmon Operational channel was confirmed enabled.

The investigation collected:

- Event ID 1 – Process creation
- Event ID 3 – Network connection
- Event ID 22 – DNS query

### Network and DNS observations

Periodic DNS and network activity associated with `Zoho Mail - Desktop.exe` was observed, including DNS traffic to `1.1.1.1` and connections using TCP/UDP port 443.

DNS query failures were also observed:

- Query status `1460` (timeout) across `copilotapp.exe`, `chrome.exe`, and `Zoho Mail - Desktop.exe` around 09:16:28–09:16:32.
- Query status `10051` (network unreachable) for `updater.exe` associated with McAfee WebAdvisor around 08:27:43 and 08:39:01.

These are recorded failures in the selected telemetry. They do not independently establish malicious activity or a persistent network outage.

## 8. Controlled TCP Connectivity Test

The TCP test used:

`Test-NetConnection example.com -Port 443 -InformationLevel Detailed`

| Field | Result |
|---|---|
| Test start | 09:42:02 |
| Test end | 09:42:21 |
| Target | `example.com` |
| Destination IP | `104.20.23.154` |
| Destination port | 443 |
| Source interface | Wi-Fi |
| Source IP | `192.168.1.11` |
| Name resolution | Successful |
| Ping | Failed |
| TCP test | Successful |

The TCP connection succeeded despite the unsuccessful ping test.

The dedicated Sysmon TCP test export contained zero bytes. Therefore, a matching Event ID 3 was not established by that filtered export.

This does not contradict the successful TCP connectivity test. It means that the test result and the dedicated event export did not provide matching evidence.

## 9. Separate Process Investigation Lead: WMI-Launched PowerShell

Sysmon Event ID 1 records showed recurring PowerShell process creation by:

`C:\Windows\System32\wbem\WmiPrvSE.exe`

The child process was Windows PowerShell running as `NT AUTHORITY\SYSTEM`, approximately every five seconds.

Observed command line:

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\WMIPermanentEventLab\Payload\wmi-payload.ps1"
```

Observed PowerShell image hash:

```text
SHA256: 95CE2ACBC6CD9D7F4A22759D39A8D40FC2A53CEEECF068EF856849F0D2076961
```

This recurring execution pattern deserves follow-up because it combines WMI process creation, SYSTEM context, and an execution-policy bypass argument.

However, the following were not established in this investigation:

- The contents and behavior of `wmi-payload.ps1`.
- The WMI permanent event filter, consumer, and binding configuration.
- Whether the activity was authorized.
- Whether the activity was malicious.

The process activity is therefore documented as an investigation lead, not a confirmed compromise.

## 10. Evidence Integrity

The evidence inventory documented 31 files under the evidence directory.

A SHA256 manifest was generated for the collected evidence.

Selected hashes:

| Artifact | SHA256 |
|---|---|
| `sysmon-network-events.csv` | `65DEF4C99D1C58541FAEB4AD35331085B787BF7B622DD105B7A54EEBD5595DB0` |
| `sysmon-dns-events.csv` | `0B47FDDD07890A869F8CFBC3CEC6842B2E5E42FE6DBD9D5F2F4316C2A5688E9E` |
| `sysmon-process-events.csv` | `3135C66B4057C588869BEF496A147211A502C34793E07A84C4BC66C6C7535B96` |
| `tcp-process-correlation.csv` | `A93E509977A4D209DC398AC682D8A283B5A2378D2CF542A6627DDDCB2A284A6D` |
| `sysmon-dns-test.csv` | `680B4E79BDA7CAF64F69BDEE103B0F16DB18947BC0FE1338B49D528DE919C47D` |
| `sysmon-tcp-test.csv` | `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855` |

The empty TCP test export has the standard SHA256 hash for an empty file.

## 11. Investigation Assessment

### Confirmed observations

- TCP connections and listening ports were enumerated.
- TCP connections were correlated with process information.
- UDP endpoints and DNS cache entries were collected.
- Sysmon Event IDs 1, 3, and 22 were collected.
- The controlled DNS test succeeded and generated Event ID 22.
- The controlled TCP test succeeded on port 443.
- The dedicated TCP test event export was empty.
- Recurring WMI-launched PowerShell process activity was present in Sysmon process telemetry.
- Evidence inventory and SHA256 manifest were generated.

### Not established

- Whether any observed external connection was malicious.
- Whether any listener was externally reachable.
- Whether the Wazuh Agent's `SynSent` state represented a persistent connectivity problem.
- Whether the WMI-launched PowerShell activity was authorized or malicious.
- Whether a Sysmon Event ID 3 corresponding to the controlled TCP test was generated but missed by the filter.

## 12. Conclusion

The investigation demonstrated the value of combining endpoint network state, process ownership, DNS activity, firewall configuration, and Sysmon telemetry.

The strongest analytical lesson was the need to correlate multiple evidence sources before assigning meaning to a network event. A connection, port, process, or failed query is an observation—not a verdict.
