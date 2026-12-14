# IoCs

Updated as new attempts are logged. Last updated Dec 13, 2026. Honeypot port 8081.

Logs, with full request, headers, and response: [logs.json](logs.json)

## CVE-2026-142748, NemesIIS

### Counts
- 396 attempts, 383 payloads, 8 IPs
- 217.131.77.146, 92 payloads, Dec 10 13:30-13:34 CST
- 65.108.137.221, 46 payloads, Dec 10 13:42 CST
- 193.47.62.15, 84 payloads, Dec 11 05:19-06:01 CST
- 185.255.120.70, 1 payload, Dec 11 08:40 CST
- 132.243.219.70, 47 payloads, Dec 12 17:38 CST
- 193.163.201.154, 108 payloads, Dec 13 00:04 CST and Dec 13 19:43 CST (repeat visit)
- 13.231.13.76, 1 payload, Dec 13 01:43 CST
- 149.104.111.81, 4 payloads, Dec 13 17:46 CST

All eight source IPs reported to AbuseIPDB and Spamhaus, and listed in the OTX pulse: https://otx.alienvault.com/pulse/6b1f45fad6dccbd3f5a13ec1

### Indicators
- User-Agents:
  - `nemesiis-check/1.0 (authorized-assessment)`
  - `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36`
  - `nemesiis-cve-2026-142748-exploit`
  - `nemesiis-cve-2026-142748-c/1.0`
  - Rotating browser User-Agents, 19 unique in one burst
  - `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36`
  - `Mozilla/5.0 (Windows NT 10.0; Win64; x64)`
- Path pattern: `/(X(A))/` + WinSxS `ASP.NETWebAdminFiles/default.aspx` or WinSxS `default.aspx` + `/..?`
- Marker header: `X-Marker: nemesiis-<hex>`, 8+ hex chars
- Marker header variant: `X-NxD: <hex>`, body marker `Nx-z`, attempts to leak `System.Environment.MachineName`
- Body marker variant: `NEMESIIS-RCE:` plus `Environment.MachineName`
- Header variant: `X-NemesIIS: ac`, body writes `NEMESIIS-RCE:` plus `System.Environment.MachineName`
- Header variant: `X-df7d7d: <hex>`, body writes `R414C98` plus the header value and `System.Environment.MachineName`
- Header variant, same source on repeat visit: `X-52f89f: <hex>`, body writes `RECD789` plus the header value and `System.Environment.MachineName`
- Response header variant: `X-Marker: hackedhacked`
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
