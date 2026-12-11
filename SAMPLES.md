# IoCs

Updated as new attempts are logged. Last updated Dec 10, 2026. Honeypot port 8081.

Example logs, in the new log format, with full request, headers, and response: [logs.json](logs.json)

## CVE-2026-142748, NemesIIS

### Counts
- 141 attempts, 138 payloads, 2 IPs
- 217.131.77.146, 92 payloads, Dec 10 13:30-13:34 CST
- 65.108.137.221, 46 payloads, Dec 10 13:42 CST

### Indicators
- User-Agent: `nemesiis-check/1.0 (authorized-assessment)`
- Path pattern: `/(X(A))/` + WinSxS `ASP.NETWebAdminFiles/default.aspx` + `/..?`
- Marker header: `X-Marker: nemesiis-<hex>`, 8+ hex chars
- WinSxS versions tried, examples:
  - `x86_netfx4-aspnet_webadmin_4.0.15920.100`
  - `amd64_netfx-aspnet_webadmin_10.0.14393.0`
  - `x86_netfx4-aspnet_webadmin_4.0.9280.17035`

## CVE-2026-145705, IIS2Bleed

### Counts
- 0 hits in this log

### Indicators
- No indicators observed yet

## CVE-2026-105519

### Counts
- 0 hits in this log

### Indicators
- No indicators observed yet
