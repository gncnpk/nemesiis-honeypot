# IoCs

Updated as new attempts are logged. Last updated Dec 12, 2026. Honeypot port 8081.

Logs, with full request, headers, and response: [logs.json](logs.json)

## CVE-2026-142748, NemesIIS

### Counts
- 277 attempts, 270 payloads, 5 IPs
- 217.131.77.146, 92 payloads, Dec 10 13:30-13:34 CST
- 65.108.137.221, 46 payloads, Dec 10 13:42 CST
- 193.47.62.15, 84 payloads, Dec 11 05:19-06:01 CST
- 185.255.120.70, 1 payload, Dec 11 08:40 CST
- 132.243.219.70, 47 payloads, Dec 12 17:38 CST

All five source IPs reported to AbuseIPDB and Spamhaus.

### Indicators
- User-Agents:
  - `nemesiis-check/1.0 (authorized-assessment)`
  - `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36`
  - `nemesiis-cve-2026-142748-exploit`
  - `nemesiis-cve-2026-142748-c/1.0`
- Path pattern: `/(X(A))/` + WinSxS `ASP.NETWebAdminFiles/default.aspx` or WinSxS `default.aspx` + `/..?`
- Marker header: `X-Marker: nemesiis-<hex>`, 8+ hex chars
- Marker header variant: `X-NxD: <hex>`, body marker `Nx-z`, attempts to leak `System.Environment.MachineName`
- Body marker variant: `NEMESIIS-RCE:` plus `Environment.MachineName`
- Header variant: `X-NemesIIS: ac`, body writes `NEMESIIS-RCE:` plus `System.Environment.MachineName`
- WinSxS versions tried, examples:
  - `x86_netfx4-aspnet_webadmin_4.0.15920.100`
  - `amd64_netfx-aspnet_webadmin_10.0.14393.0`
  - `x86_netfx4-aspnet_webadmin_4.0.9280.17035`
  - `x86_netfx4-aspnet_webadmin_4.0.15713.0`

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
