# Troubleshooting Notes – Windows Endpoint Network Connection Investigation

## 1. Process Correlation and Collection Time

### Observation

The TCP process-correlation collection queried `Win32_Process` for each connection owner PID.

### Consideration

A large number of connections can make repeated CIM queries slow. Processes may also terminate between the network snapshot and process lookup.

### Lesson

- Treat missing process details as a possible timing or process-lifecycle issue.
- Do not assume that a missing process record means the connection is malicious.
- For larger collections, retrieve process information once and correlate it locally by PID.

## 2. TCP Connection States

### Observation

The output contained states such as `Established`, `Listen`, `SynSent`, `TimeWait`, and `Bound`.

### Lesson

TCP states describe different stages or conditions of a socket. They should not be treated as equivalent.

For example:

- `Established` indicates an established TCP session.
- `Listen` indicates a listening socket.
- `SynSent` indicates an attempt to establish a connection.
- `TimeWait` is a normal TCP lifecycle state.
- `Bound` can appear in endpoint output and should not be interpreted as an established remote connection.

A single `SynSent` observation does not establish a persistent connectivity failure.

## 3. UDP Endpoint Interpretation

### Observation

`Get-NetUDPEndpoint` returned local UDP endpoint information.

### Lesson

UDP is connectionless. The output identifies local endpoints and owning processes, not established TCP-style sessions.

Use the term **UDP endpoints** rather than describing these records as established UDP connections.

## 4. Sysmon Event ID 22 – DNS Test

### Observation

The controlled `Resolve-DnsName example.com` test generated a matching Sysmon Event ID 22.

### Validation

The event was associated with:

- Process: `pwsh.exe`
- PID: 32500
- User: `DESKTOP-9MMM37V\Dell`
- Query status: 0

### Lesson

A controlled DNS query can be used to validate DNS telemetry when Event ID 22 collection is enabled and the event is retained.

## 5. Sysmon Event ID 3 – TCP Test

### Observation

`Test-NetConnection example.com -Port 443` succeeded, but `sysmon-tcp-test.csv` was empty.

### Interpretation

The TCP connectivity test and the Sysmon event export measure different things.

A successful connection test does not guarantee that a matching event will appear in a filtered export.

Possible areas to validate in a future investigation include:

- Whether Sysmon Event ID 3 collection is enabled by the active configuration.
- Whether the event was generated and retained.
- Whether the event timestamp falls within the query window.
- Whether the event records an IP address rather than the hostname.
- Whether the hostname-based filter excluded an otherwise relevant event.

The available evidence does not establish which of these explains the empty export.

### Lesson

When investigating a missing network event, search the full Event ID 3 time window and correlate destination IP, port, process ID, and timestamp rather than relying only on a hostname match.

## 6. Ping Failure vs TCP Success

### Observation

The controlled test returned:

- `NameResolutionSucceeded: True`
- `PingSucceeded: False`
- `TcpTestSucceeded: True`

### Interpretation

ICMP reachability and TCP connectivity are separate tests. A host may not respond to ping while still accepting TCP connections on a particular port.

### Lesson

Do not report a TCP connectivity failure solely because the ping test failed.

## 7. DNS Query Failures

### Observation

Sysmon DNS telemetry included query status values:

- `1460` – timeout
- `10051` – network unreachable

### Lesson

A failed DNS query should be assessed in context:

- Which process generated it?
- Was the failure isolated or repeated?
- Did other applications resolve names successfully?
- Was the endpoint experiencing a broader network issue?
- Did the application retry successfully?

A DNS failure is not, by itself, evidence of malicious activity.

## 8. Wazuh Agent Connection State

### Observation

The Wazuh Agent was observed connecting to `192.168.174.128:1514` in `SynSent` state.

### Lesson

This is a point-in-time snapshot. It does not establish that the agent was continuously disconnected or that the manager was unavailable.

A follow-up investigation should compare repeated connection snapshots with agent and manager logs before reaching a conclusion.

## 9. Firewall Rule Collection

### Observation

Enabled inbound and outbound firewall rules were exported separately, along with firewall profile information.

### Lesson

A rule inventory is configuration evidence, not proof that a connection was allowed or blocked at a particular moment.

For deeper analysis, correlate:

- Firewall profile.
- Rule direction and action.
- Local and remote addresses.
- Protocol and port.
- Applicable profile and rule filters.
- Relevant firewall logging, if available.

No firewall configuration was modified during this investigation.

## 10. Evidence and Hash Validation

### Observation

The investigation generated an evidence inventory and SHA256 manifest covering 31 evidence artifacts.

The dedicated TCP test event export was zero bytes and had the standard SHA256 hash for an empty file:

```text
E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855
```

### Lesson

An empty export should remain documented as an empty result. Do not replace it with an assumed event or describe it as successful telemetry validation.

Hash manifests help identify later changes to collected files, but they do not independently establish the accuracy or completeness of the original collection.

## 11. Public Repository Sanitization

Before publishing the evidence:

- Review private and internal IP addresses.
- Remove or generalize usernames and host-specific paths where appropriate.
- Review command lines and process details for sensitive information.
- Avoid publishing complete firewall rule exports if they disclose unnecessary environment details.
- Preserve the distinction between raw evidence and sanitized examples.
- Keep original evidence unchanged in the private working environment.

## 12. Key Lessons

- Correlate network activity with process information.
- Interpret TCP states correctly.
- Treat UDP endpoints separately from TCP connections.
- Validate Sysmon coverage before relying on event absence.
- Correlate DNS events with process and query status.
- Separate ICMP results from TCP connectivity results.
- Treat one-time connection snapshots as point-in-time evidence.
- Document unresolved questions instead of inventing explanations.
