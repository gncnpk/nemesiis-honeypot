# IIS Honeypot

Low-interaction Windows IIS / ASP.NET honeypot, built to log NemesIIS probes.

NemesIIS is CVE-2026-142748, CVSS 9.8, unauthenticated RCE in the .NET Framework ASP.NET runtime compilation, in a single HTTP request. It affects a fresh Windows IIS default site. ASP.NET Core and .NET 5+ are not affected. Microsoft fixed it in the December 2026 Patch Tuesday, restart recommended. Exploitation was observed within hours of disclosure on Dec 9, 2026.

This honeypot does not run Windows, .NET, or IIS. It emulates IIS 10.0 on a Debian host, serves the exact default IIS page, and logs every request. It never executes anything.

## What it does

- Serves the exact default IIS page, `iisstart.htm`, 703 bytes, with the real `iisstart.png`, 960x600
- Returns `Server: Microsoft-IIS/10.0`, `X-Powered-By: ASP.NET`, `X-AspNet-Version: 4.0.30319`
- Logs every request as JSON to stdout and `/var/log/iis-honeypot.log`
- Flags likely NemesIIS / Exchange / SharePoint probes: `.aspx`, `.ashx`, `.asmx`, `/owa`, `/ecp`, `/exchange`, `/ews`, `/_layouts`, `/sharepoint`, `/aspnet_client`, `/app_code`, runtime compilation, `__VIEWSTATE`, autodiscover, PowerShell, and more
- Echoes a NemesIIS scanner marker back, without running anything: if a request contains `nemesiis-<hex>` in the URL, the honeypot returns `X-Marker: nemesiis-<hex>` with a 200 and a normal ASPX page. That is what a vulnerable IIS server would do when the injected code sets the header, so scanners that check for the marker see a hit. The injected code is never executed.
- Listens on port 8081 by default, so it does not fight a real web server on 80/443

## Run it

```
python3 iis-honeypot.py --port 8081
```

Test:
```
curl -i http://127.0.0.1:8081/
curl -i http://127.0.0.1:8081/default.aspx
curl -i http://127.0.0.1:8081/iisstart.png
```

Test the marker echo, use any hex value:
```
curl -i "http://127.0.0.1:8081/test%20nemesiis-aa5bd392/default.aspx"
```
That should return `200` and `X-Marker: nemesiis-aa5bd392`.

Logs:
```
tail -f /var/log/iis-honeypot.log
```

## systemd

One-time, as root, because the unit runs as `nobody`:
```
touch /var/log/iis-honeypot.log && chown nobody:nogroup /var/log/iis-honeypot.log
```

`/etc/systemd/system/iis-honeypot.service`:
```
[Unit]
Description=IIS NemesIIS honeypot
After=network.target

[Service]
ExecStart=/usr/bin/python3 /usr/local/bin/iis-honeypot.py --port 8081
Restart=always
RestartSec=5
User=nobody
Group=nogroup

[Install]
WantedBy=multi-user.target
```

```
systemctl enable --now iis-honeypot
journalctl -u iis-honeypot -f
```

## Files

- `iis-honeypot.py` - the honeypot, Python 3 stdlib only, no dependencies
- `iisstart.png` - the real IIS 10 default page image, 960x600, Microsoft. The honeypot loads it from disk if present, otherwise it falls back to a 1x1 placeholder.

## Safety

Low-interaction only. No Windows, no .NET, no code execution. It only logs requests. Do not forward 80/443 to it, keep it on a non-standard port, and do not run it as root if you can avoid it.
