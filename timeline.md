# Investigation Timeline – Windows Endpoint Network Connection Investigation

**Date:** 24 December 2026  
**Host:** `DESKTOP-9MMM37V`  
**Workspace:** `C:\EPP-EDR-Labs\Step03-Lab05`

## Timeline

| Time | Activity | Evidence / Result |
|---|---|---|
| 07:29:02 | Workspace structure created | Directory structure exported |
| 07:29:58 | Investigation started | Start timestamp recorded |
| 07:30:06 | Initial host baseline collected | System information, PowerShell version, current user, security services |
| 08:08:27 | IP configuration collected | `ip-configuration.txt` |
| 08:15:18 | IP addresses collected | `ip-addresses.csv` |
| 08:15:34 | DNS server configuration collected | `dns-server-configuration.csv` |
| 08:15:40 | Routing table collected | `routing-table.csv` |
| 08:16:14–08:16:31 | Network connection snapshots collected | TCP connections, UDP endpoints, `netstat -ano` |
| 09:35:35–09:35:47 | Listening ports collected | TCP listeners and UDP endpoints |
| 09:37:22 | TCP process correlation exported | Process IDs, names, paths, command lines, parent PIDs |
| 09:38:41 | DNS client cache collected | `dns-client-cache.csv` |
| 09:39:39 | Sysmon Operational channel configuration checked | Channel confirmed enabled |
| 09:39:51 | Sysmon network events exported | Event ID 3 |
| 09:39:56 | Sysmon DNS events exported | Event ID 22 |
| 09:40:02 | Sysmon process events exported | Event ID 1 |
| 09:40:48 | Controlled DNS test started | Query for `example.com` |
| 09:40:54 | DNS results exported | A and AAAA records returned |
| 09:40:57 | Matching DNS telemetry observed | Sysmon Event ID 22, query status 0 |
| 09:40:59 | Controlled DNS test ended | Test window closed |
| 09:42:02 | Controlled TCP test started | `example.com:443` |
| 09:42:14 | TCP test result recorded | TCP connectivity successful; ping unsuccessful |
| 09:42:21 | Controlled TCP test ended | Test window closed |
| 09:43:11 | Sysmon TCP test export completed | Empty export; no matching event established |
| 09:44:07 | Firewall profiles collected | `firewall-profile.csv` |
| 09:44:28–09:44:35 | Enabled firewall rules collected | Inbound and outbound rule exports |
| 09:45:20 | Investigation ended | End timestamp and duration recorded |

## Process Telemetry Observation

During the collected Sysmon process-event window, recurring PowerShell process creation by `WmiPrvSE.exe` was observed approximately every five seconds.

The command referenced:

```text
C:\WMIPermanentEventLab\Payload\wmi-payload.ps1
```

The process ran under `NT AUTHORITY\SYSTEM`. This was documented as an investigation lead. The script contents and WMI subscription configuration were not validated during this lab.

## Investigation Completion

The investigation produced:

- Network configuration and routing evidence.
- TCP connection and UDP endpoint snapshots.
- TCP listening-port inventory.
- Process-to-network correlation.
- DNS cache and Sysmon DNS telemetry.
- Sysmon process and network event exports.
- Controlled DNS and TCP test results.
- Windows Firewall profile and rule exports.
- Evidence inventory and SHA256 manifest.

**Recorded investigation duration:** `02:15:21.9051617`

**Evidence note:** The Sysmon process, DNS, and network exports were collected before the controlled tests and had their own collection timestamps. The process telemetry described above should not be assumed to cover the entire investigation through 09:45:20.
