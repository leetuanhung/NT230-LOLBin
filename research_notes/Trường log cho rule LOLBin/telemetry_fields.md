# Telemetry fields for student LOLBin detection

> **Ghi chú phạm vi (04/11/2026):** đây là research note cũ cho `mshta + regsvr32`. Đề tài hiện tại dùng `mshta + rundll32`; các nguyên tắc Sysmon vẫn hữu ích nhưng phần đặc thù `regsvr32` không phải phạm vi triển khai.

## Which fields are indispensable for process and parent-child rules?

### Takeaway
For a student implementation based on Sysmon, retain the complete Event ID 1 record. The minimum useful working set is event type/time/host, `Image`, `OriginalFileName`, `CommandLine`, `ProcessGuid`, `ParentProcessGuid`, `ParentImage`, and `ParentCommandLine`; `User`, `CurrentDirectory`, and `Hashes` provide triage context. This is a design recommendation derived from the official schema and Sigma's process-creation guide.

### Cited Findings
- Microsoft's current Sysmon schema lists EID 1 fields `UtcTime`, `ProcessGuid`, `ProcessId`, `Image`, `OriginalFileName`, `CommandLine`, `CurrentDirectory`, `User`, `Hashes`, `ParentProcessGuid`, `ParentProcessId`, `ParentImage`, `ParentCommandLine`, and `ParentUser`. — [Microsoft SysmonCommon manifest](https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml)
- Microsoft says the GUID is for correlating process events even when Windows reuses process IDs, and Sysmon records full command lines for child and parent. — [Microsoft Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- Sigma's process_creation logsource can be backed by Sysmon EID 1 or Security EID 4688; its guide lists the Sysmon fields and notes mappings are needed between sources. — [SigmaHQ process_creation logsource guide](https://github.com/SigmaHQ/sigma/blob/master/documentation/logsource-guides/windows/category/process_creation.md)
- Sigma processing pipelines may map generic field names such as `CommandLine` to backend-specific field names; one should inspect actual exported field names before running a rule. — [SigmaHQ processing pipelines](https://sigmahq.io/docs/digging-deeper/pipelines.html)

### Inferences
- Preserve raw events and make normalized fields separately. For a process tree, join the child Event ID 1 `ParentProcessGuid` to the parent's Event ID 1 `ProcessGuid`; use PID only as a fallback because of PID reuse. Scope by host and time when joining.
- `Image`/`OriginalFileName` identify binary; `CommandLine` captures invocation; `ParentImage`/`ParentCommandLine` explain lineage. Do not label a process malicious solely from its name.

### Gaps
- Exact field availability must be checked on the team's actual VM, Sysmon version, config, and export format. Official schema names do not prove that every local exported row is complete.

## Which optional fields support network and advanced correlation?

### Takeaway
EID 3 is required if the project claims per-process network telemetry; EID 22 can add DNS resolution. EID 7 module loads and EID 11 file creations can strengthen interpretations but are not necessary for a first detector and can add volume.

### Cited Findings
- Sysmon EID 3 logs TCP/UDP network connections, includes `ProcessGuid`, process ID, source/destination IP and port, and is **disabled by default**. — [Microsoft Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- Microsoft's schema lists EID 3 `ProcessGuid`, `Image`, `Protocol`, `Initiated`, `SourceIp`, `DestinationIp`, `DestinationHostname`, `DestinationPort`, and `UtcTime`. — [Microsoft SysmonCommon manifest](https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml)
- EID 22 records process DNS queries, successful or not, cached or not; Microsoft's schema lists `ProcessGuid`, `QueryName`, `QueryStatus`, and `QueryResults`. — [Microsoft Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon); [Microsoft SysmonCommon manifest](https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml)
- EID 7 logs image/module loads but is disabled by default and can produce significant volume; EID 11 logs file create/overwrite operations. — [Microsoft Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- Microsoft's event guide says single events are observational and should be correlated into process, DNS, network, file timelines. — [Understanding Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events)

### Inferences
- Correlate EID 3 and EID 22 to EID 1 with `ProcessGuid`; keep timestamp to constrain sequence. A URL in `CommandLine` is an invocation signal; an EID 3 connection is a different observation. Neither alone proves payload retrieval.
- For classroom marker scenarios using an IP literal such as `127.0.0.1`, no DNS query may be expected because DNS resolves names, so EID 22 must not be a compulsory feature. EID 3 should be configured and checked in advance before treating absence of network event as evidence of no connection.
- Consider EID 7 only if a question about `regsvr32` loaded modules cannot be resolved from EID 1 and EID 3; otherwise its volume raises collection and tuning cost.

### Gaps
- The sources do not establish that every `mshta` or `regsvr32` invocation will produce EID 3 or EID 22; this depends on actual activity and sensor configuration.

## How should feature engineering, missingness, and evaluation be handled?

### Takeaway
Separate raw log fields from derived features and from experimental labels. The detector should emit which observed features triggered it; absence of an expected event must be distinguished from disabled or filtered telemetry.

### Cited Findings
- Microsoft says Sysmon itself supplies observations, not interpretation; no single event is inherently malicious. — [Understanding Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events)
- Microsoft's tuning guide recommends checking enabled event types, grouping by `Image`, `CommandLine`, destinations and paths, making narrow exclusions only after assessing normal behavior, and comparing telemetry before and after tuning. — [Read and tune Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/read-tune-sysmon-events)
- Sigma has an explicit mechanism for organization-specific filters to tune noisy rules by host or user. — [SigmaHQ filters](https://sigmahq.io/docs/meta/filters)
- Microsoft Sysmon EID 16 records service configuration changes and EID 255 records errors. — [Microsoft Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

### Inferences
- Proposed derived features: `binary_name`, `has_url_in_command_line`, `target_path_class` (system/program-files/user-writable), `parent_name`, `has_child_shell`, `has_network_connection`, `destination_scope` (loopback/lab/internal/other), and `has_dns_query`. Store the raw event IDs/GUIDs that produced each feature so an alert is explainable.
- Proposed case-level metadata: `case_id`, `label` (benign/marker), scenario description, run time, VM snapshot/config version, expected events, collected events, detector result, and reason codes. These are dataset labels and provenance, **not Sysmon fields**.
- For a negative network observation, record one of: no network activity expected/observed; network monitoring disabled; data missing or filtered. This avoids counting a telemetry gap as a clean benign observation.
- Count recall/FPR at scenario or execution level, not per raw event: one run may create multiple EID 1/3/22 rows. Report coverage of expected telemetry alongside detection metrics.

### Gaps
- No source provides a universal threshold for suspicious parent process, URL, timing window, or number of benign cases. These must be defined and validated on the team's lab data; three benign executions are too few to justify production-wide false-positive claims.
