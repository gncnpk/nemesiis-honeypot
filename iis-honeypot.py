#!/usr/bin/env python3
"""
Low-interaction Windows IIS / ASP.NET honeypot - NemesIIS CVE-2026-142748
No Windows, no .NET, no code execution. Emulates IIS 10.0 + ASP.NET,
logs every request, flags likely NemesIIS / Exchange / SharePoint probes.

Also flags, detection only, no emulation of the flaw:
- IIS2Bleed CVE-2026-145705, HTTP.sys out-of-bounds read, requests for
  the 8.3 short name of web.config, WEB~1.CON, with a Range header.
  This honeypot is HTTP/1.1 only, no HTTP/2 or HTTP/3, no HTTP.sys,
  and has no real web.config or machineKey to leak, so it cannot
  reproduce IIS2Bleed, it can only log an attempt to try it.
- CVE-2026-105519, IIS path-equivalence access-restriction bypass,
  a cookieless /(X(A))/ segment followed by /..? without a NemesIIS
  payload. This honeypot has no Forms auth and no protected endpoint,
  so it cannot reproduce the bypass, it can only log the pattern.

Listen: 0.0.0.0:8080 and [::]:8080 by default, change with --port
Log: JSON lines to stdout, and to /var/log/iis-honeypot.log if writable,
     otherwise ./iis-honeypot.log
Run: python3 iis-honeypot.py --port 8081
Test: curl -i http://127.0.0.1:8080/
      curl -i http://127.0.0.1:8080/default.aspx

Optional automated reporting, off by default:
  HONEYPOT_REPORTING=1 ABUSEIPDB_API_KEY=<key> SPAMHAUS_API_KEY=<key> \
      python3 iis-honeypot.py --port 8081
Only a real NemesIIS exploit attempt is reported, once per IP per 24h.
See README.md, Automated reporting, and iis-honeypot.conf.example.

Config file, optional, in this order:
  --config <path>, /etc/iis-honeypot.conf, ./iis-honeypot.conf
Env vars override the config file, command-line flags override both.
"""
import argparse
import configparser
import datetime
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.parse
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = "/var/log/iis-honeypot.log"

# --- Automated reporting, off by default ---------------------------------
# AbuseIPDB: POST https://api.abuseipdb.com/api/v2/report, form data,
#   Key header, categories 21 (Web App Attack) and 15 (Hacking).
# Spamhaus Threat Intel Community: POST
#   https://submit.spamhaus.org/portal/api/v1/submissions/add/ip
#   Bearer token, JSON threat_type "attack", reason max 255 chars.
# Both need an account and an API key. Neither key is in this file.
# Enable with HONEYPOT_REPORTING=1 plus the key(s) you want to use.
# A submission is not a guaranteed blocklist entry, either service
# reviews it against its own criteria.
REPORTING_ENABLED = os.environ.get("HONEYPOT_REPORTING", "0") == "1"
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")
SPAMHAUS_API_KEY = os.environ.get("SPAMHAUS_API_KEY", "")
REPORT_DEDUP_SECONDS = 24 * 3600
_reported = {}
_reported_lock = threading.Lock()

DEFAULT_CONFIG_PATHS = ["/etc/iis-honeypot.conf", "./iis-honeypot.conf"]

def load_config(path=None):
    """Load an INI config file, return (host, port, log_path)."""
    global LOG_PATH, REPORTING_ENABLED, ABUSEIPDB_API_KEY, SPAMHAUS_API_KEY, REPORT_DEDUP_SECONDS
    host, port, log_path = "0.0.0.0", 8080, LOG_PATH
    candidates = [path] if path else DEFAULT_CONFIG_PATHS
    found = next((c for c in candidates if c and pathlib_exists(c)), None)
    if not found:
        return host, port, log_path
    cfg = configparser.ConfigParser()
    try:
        cfg.read(found)
    except configparser.Error as e:
        print(f"Warning: bad config {found}: {e}, using defaults", flush=True)
        return host, port, log_path
    if cfg.has_section("server"):
        host = cfg.get("server", "host", fallback=host)
        port = cfg.getint("server", "port", fallback=port)
        log_path = cfg.get("server", "log_path", fallback=log_path)
    if cfg.has_section("reporting"):
        REPORTING_ENABLED = cfg.getboolean("reporting", "enabled", fallback=REPORTING_ENABLED)
        REPORT_DEDUP_SECONDS = cfg.getint("reporting", "dedup_seconds", fallback=REPORT_DEDUP_SECONDS)
        if not os.environ.get("ABUSEIPDB_API_KEY"):
            ABUSEIPDB_API_KEY = cfg.get("reporting", "abuseipdb_api_key", fallback="").strip()
        if not os.environ.get("SPAMHAUS_API_KEY"):
            SPAMHAUS_API_KEY = cfg.get("reporting", "spamhaus_api_key", fallback="").strip()
    LOG_PATH = log_path
    # Env vars override the config file.
    if os.environ.get("HONEYPOT_REPORTING") in ("1", "true", "yes"):
        REPORTING_ENABLED = True
    if os.environ.get("ABUSEIPDB_API_KEY"):
        ABUSEIPDB_API_KEY = os.environ["ABUSEIPDB_API_KEY"]
    if os.environ.get("SPAMHAUS_API_KEY"):
        SPAMHAUS_API_KEY = os.environ["SPAMHAUS_API_KEY"]
    return host, port, log_path

def pathlib_exists(c):
    try:
        import os as _os
        return _os.path.isfile(c)
    except OSError:
        return False

def _is_iis2bleed(decoded_path, headers=None):
    # Detection only. IIS2Bleed needs HTTP/2 or HTTP/3 to http.sys,
    # an 8.3 short name for web.config, and a Range header.
    # This honeypot is HTTP/1.1 only, so a real IIS2Bleed cannot
    # happen here. Flag the request pattern, do not leak anything.
    s = decoded_path.lower()
    has_range = bool(headers and headers.get("Range"))
    if "web~1" in s:
        return True
    if has_range and ("web.config" in s or s.endswith(".config")):
        return True
    return False

def _is_cve_2026_105519(decoded_path):
    # Detection only. 105519 is a path-equivalence bypass, a
    # cookieless /(X(A))/ segment followed later by /..?
    # NemesIIS already uses that same trick, with a WinSxS path
    # and a nemesiis- marker, so exclude those, otherwise every
    # NemesIIS request would also count as 105519.
    s = decoded_path.lower()
    if "/(x(a))/" not in s:
        return False
    if "nemesiis-" in s or "winsxs" in s or "httpcontext" in s:
        return False
    if "/..?" in s or "/..;" in s or "/.." in s:
        return True
    return False

def _exploit_type(decoded_path, headers=None, body=b""):
    # Stricter than the log flag. A plain .aspx 404, a Censys 404 test,
    # or a generic secretscan sweep is NOT reported. Return the
    # exploit type, or None if this is not a reportable attempt.
    # NemesIIS first, it also uses the /(X(A))/ trick, so check it
    # before 105519, otherwise it would be misclassified.
    s = (decoded_path + " " + body.decode("utf-8", "ignore")).lower()
    if "nemesiis-" in s:
        return "nemesiis"
    if "httpcontext.current.response" in s:
        return "nemesiis"
    if "asp.netwebadminfiles" in s and "default.aspx" in s:
        return "nemesiis"
    if _is_iis2bleed(decoded_path, headers):
        return "iis2bleed"
    if _is_cve_2026_105519(decoded_path):
        return "cve-2026-105519"
    return None

def _is_exploit_attempt(decoded_path, body=b""):
    return _exploit_type(decoded_path, None, body) is not None

def _report_one(service, ip, decoded_path, exploit_type="nemesiis"):
    # Same simple text for both services: CVE + marker only, no full
    # request path. The full path is in the local log, the services
    # just need the attack name and a unique marker to identify it.
    # The text changes by exploit type.
    if exploit_type == "iis2bleed":
        comment = ("IIS2Bleed CVE-2026-145705 exploit attempt "
                   "against IIS honeypot")
    elif exploit_type == "cve-2026-105519":
        comment = ("IIS CVE-2026-105519 exploit attempt "
                   "against IIS honeypot")
    else:
        marker = re.search(r"nemesiis-([0-9a-fA-F]{8,})", decoded_path)
        comment = ("NemesIIS CVE-2026-142748 exploit attempt "
                   "against IIS honeypot")
        if marker:
            comment += f", marker nemesiis-{marker.group(1).lower()}"
    try:
        if service == "abuseipdb":
            data = urllib.parse.urlencode({
                "ip": ip,
                "categories": "21,15",
                "comment": comment,
            }).encode()
            req = urllib.request.Request(
                "https://api.abuseipdb.com/api/v2/report", data=data,
                headers={"Key": ABUSEIPDB_API_KEY,
                         "Accept": "application/json"},
                method="POST")
        else:
            data = json.dumps({
                "threat_type": "attack",
                "reason": comment[:255],
                "source": {"object": ip},
            }).encode()
            req = urllib.request.Request(
                "https://submit.spamhaus.org/portal/api/v1/submissions/add/ip",
                data=data,
                headers={"Authorization": "Bearer " + SPAMHAUS_API_KEY,
                         "Content-Type": "application/json"},
                method="POST")
        with urllib.request.urlopen(req, timeout=10) as r:
            status = r.status
        log_event({"report": service, "src": ip, "status": "ok",
                   "http_status": status, "exploit_type": exploit_type})
    except Exception as e:
        log_event({"report": service, "src": ip, "status": "failed",
                   "error": str(e)[:200], "exploit_type": exploit_type})

def _maybe_report(ip, decoded_path, headers=None, body=b""):
    if not REPORTING_ENABLED:
        return
    exploit_type = _exploit_type(decoded_path, headers, body)
    if not exploit_type:
        return
    if ip.startswith(("10.", "192.168.", "172.16.", "127.", "::1")):
        return
    # Dedup per IP per exploit type, once per 24h. An IP that does
    # NemesIIS and then IIS2Bleed gets reported for both, not just
    # the first one.
    now = time.time()
    key = (ip, exploit_type)
    with _reported_lock:
        last = _reported.get(key, 0)
        if now - last < REPORT_DEDUP_SECONDS:
            return
        _reported[key] = now
    # Background thread, never blocks the HTTP response.
    for service, key in (("abuseipdb", ABUSEIPDB_API_KEY),
                         ("spamhaus", SPAMHAUS_API_KEY)):
        if key:
            threading.Thread(target=_report_one,
                             args=(service, ip, decoded_path, exploit_type),
                             daemon=True).start()

SUSPICIOUS_PATHS = [
    ".aspx", ".ashx", ".asmx", ".axd", ".config", "web~1",
    "/owa", "/ecp", "/exchange", "/ews",
    "/_layouts", "/sharepoint", "/sites/",
    "/aspnet_client", "/app_code", "/bin/",
    "runtime", "compil", "__viewstate",
    "autodiscover", "powershell", "/api/",
]

IIS_BODY = b"""<html xmlns="http://www.w3.org/1999/xhtml"><head>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1">
<title>IIS Windows Server</title>
<style type="text/css">
<!--
body {
	color:#000000;
	background-color:#0072C6;
	margin:0;
}

#container {
	margin-left:auto;
	margin-right:auto;
	text-align:center;
	}

a img {
	border:none;
}

-->
</style>
</head>
<body>
<div id="container">
<a href="http://go.microsoft.com/fwlink/?linkid=66138&amp;clcid=0x409"><img src="iisstart.png" alt="IIS" width="960" height="600"></a>
</div>

</body></html>
"""
IIS_CSS = b"""body { font-family: Segoe UI, Arial, sans-serif; color: #fff; background: #0072c6; margin: 0; }\r
#header { padding: 20px 40px; font-size: 22px; }\r
#banner { background: #00a4ef; color: #fff; font-size: 36px; font-weight: 300; padding: 20px 40px; margin: 0 40px; }\r
#tiles { display: grid; grid-template-columns: repeat(6, 120px); gap: 0; padding: 0 40px; margin-top: 0; }\r
.tile { background: #00a4ef; color: #fff; height: 120px; display: flex; align-items: flex-end; padding: 10px; font-size: 18px; box-sizing: border-box; }\r
.tile.dark { background: #004578; }\r
.tile.light { background: #00a4ef; }\r
.tile.small { font-size: 14px; }\r
#footer { padding: 40px; font-size: 18px; }\r
"""
# Real iisstart.png, 960x600, 99,710 bytes, from a public IIS 10 server.
# Put iisstart.png next to this script, or at /usr/local/bin/iisstart.png,
# and it will be served. Otherwise fall back to a 1x1 placeholder.
def _load_png():
    for cand in ("/usr/local/bin/iisstart.png", "iisstart.png"):
        try:
            with open(cand, "rb") as f:
                return f.read()
        except OSError:
            continue
    return bytes.fromhex(
        "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
        "0000000a49444154789c6360000000020001e221bc330000000049454e44ae426082"
    )
IIS_PNG = _load_png()

VIEWSTATE = "/wEPDwULLTE2MzM3NzA5MzBkGAEFEcmlnaW5hbA8WAh4HVmlzaWJsZWhkZAIJDxYCHgRUZXh0BQxEZWZhdWx0QXNweGRk"
EVENTVALIDATION = "/wEdAAVl9KzQ4u7v8w9x0y1z2a3b4c5d6e7f8g9h0i1j2k3l4m5n6o7p8q9r0s1t2u3v4w5x6y7z8a9b0c1d2e3f4g5h6"

ASPX_BODY = b'<html xmlns="http://www.w3.org/1999/xhtml"><head><title>Default</title></head><body><form method="post" action="./Default.aspx" id="form1"><div class="aspNetHidden"><input type="hidden" name="__EVENTTARGET" id="__EVENTTARGET" value="" /><input type="hidden" name="__EVENTARGUMENT" id="__EVENTARGUMENT" value="" /><input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="/wEPDwULLTE2MzM3NzA5MzBkGAEFEcmlnaW5hbA8WAh4HVmlzaWJsZWhkZAIJDxYCHgRUZXh0BQxEZWZhdWx0QXNweGRk" /></div><div class="aspNetHidden"><input type="hidden" name="__EVENTVALIDATION" id="__EVENTVALIDATION" value="/wEdAAVl9KzQ4u7v8w9x0y1z2a3b4c5d6e7f8g9h0i1j2k3l4m5n6o7p8q9r0s1t2u3v4w5x6y7z8a9b0c1d2e3f4g5h6" /></div><h1>Default</h1></form></body></html>'

IIS_404_BODY = b'<html><head><title>IIS 10.0 Detailed Error - 404.0 - Not Found</title></head><body><h1>HTTP Error 404.0 - Not Found</h1><p>The resource you are looking for has been removed, had its name changed, or is temporarily unavailable.</p><hr /><p>Detailed Error Information</p><p>Module: IIS Web Core<br />Notification: MapRequestHandler<br />Handler: StaticFile<br />Error Code: 0x80070002</p></body></html>'

ASP_500_BODY = b'<html><head><title>Server Error in \'/\' Application.</title></head><body><h1>Server Error in \'/\' Application.</h1><hr /><h2><i>Runtime Error</i></h2><p><b>Description:</b> An application error occurred on the server. The current custom error settings for this application prevent the details of the application error from being viewed remotely (for security reasons).</p><p><b>Version Information:</b> Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8.9237.0</p></body></html>'

OWA_BODY = b'<html><head><title>Outlook Web App</title></head><body><h1>Outlook Web App</h1><form method="post" action="/owa/auth/logon.aspx"><input type="hidden" name="__VIEWSTATE" value="/wEPDwULLTE2MzM3NzA5MzBkGAEFEcmlnaW5hbA8WAh4HVmlzaWJsZWhkZAIJDxYCHgRUZXh0BQxEZWZhdWx0QXNweGRk" /><label>Domain\\user name: <input type="text" name="username" /></label><br /><label>Password: <input type="password" name="password" /></label><br /><input type="submit" value="Sign in" /></form></body></html>'
def log_event(event):
    event["ts"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    line = json.dumps(event)
    print(line, flush=True)
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        try:
            with open("iis-honeypot.log", "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass

class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/10.0"
    sys_version = ""

    def _flag(self, path, body=b""):
        p = path.lower()
        b = body.lower() if isinstance(body, bytes) else str(body).lower()
        hits = [k for k in SUSPICIOUS_PATHS if k in p or k in b.decode("utf-8", "ignore")]
        return hits

    def _handle(self, method):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else b""
        hits = self._flag(self.path, body)
        decoded = urllib.parse.unquote(self.path)
        log_event({
            "src": self.client_address[0],
            "method": method,
            "path": self.path,
            "headers": dict(self.headers),
            "body_len": len(body),
            "body_preview": body[:500].decode("utf-8", "ignore"),
            "suspicious": hits,
            "nemesiis_likely": bool(hits),
            "iis2bleed_likely": _is_iis2bleed(decoded, self.headers),
            "cve_2026_105519_likely": _is_cve_2026_105519(decoded),
        })
        _maybe_report(self.client_address[0],
                      urllib.parse.unquote(self.path), self.headers, body)
        # Always behave like a default IIS site, never execute anything.
        # Default document is C:\\inetpub\\wwwroot\\iisstart.htm, 703 bytes on a
        # fresh IIS 10 install, with iisstart.png and iisstart.css alongside it.
        path = self.path.split("?", 1)[0].lower()
        status = 200
        extra = []
        # NemesIIS check: the scanner injects VB code that sets
        # X-Marker: nemesiis-<hex> and then ends the response.
        # We never run the code, we just echo the marker back in the
        # header, with a normal ASPX body, so a vulnerable-looking
        # server is what the scanner sees. Marker is taken only from
        # the URL-decoded request path.
        marker_match = re.search(
            r"nemesiis-([0-9a-fA-F]{8,})",
            urllib.parse.unquote(self.path),
        )
        if marker_match:
            marker = marker_match.group(1).lower()
            body, ctype = ASPX_BODY, "text/html; charset=utf-8"
            extra = [("X-Marker", f"nemesiis-{marker}")]
        elif path in ("/iisstart.css",):
            body, ctype = IIS_CSS, "text/css"
        elif path in ("/iisstart.png",):
            body, ctype = IIS_PNG, "image/png"
        elif path in ("/", "/iisstart.htm", "/index.htm", "/index.html", "/default.htm"):
            body, ctype = IIS_BODY, "text/html"
        elif path in ("/default.aspx", "/index.aspx"):
            body, ctype = ASPX_BODY, "text/html; charset=utf-8"
            extra = [("Cache-Control", "private"), ("Set-Cookie", "ASP.NET_SessionId=abc123def456ghi789jkl012mno345pq; path=/; HttpOnly; SameSite=Lax")]
        elif path in ("/owa/auth/logon.aspx", "/owa/", "/ecp/", "/_layouts/15/error.aspx"):
            body, ctype = OWA_BODY, "text/html; charset=utf-8"
            extra = [("Cache-Control", "private"), ("Set-Cookie", "ASP.NET_SessionId=abc123def456ghi789jkl012mno345pq; path=/; HttpOnly; SameSite=Lax")]
        elif path.endswith((".aspx", ".ashx", ".asmx", ".axd")):
            if "compil" in path or "runtime" in path:
                status, body, ctype = 500, ASP_500_BODY, "text/html; charset=utf-8"
            else:
                status, body, ctype = 404, IIS_404_BODY, "text/html"
        else:
            status, body, ctype = 404, IIS_404_BODY, "text/html"
        self.send_response(status)
        self.send_header("Server", "Microsoft-IIS/10.0")
        self.send_header("X-Powered-By", "ASP.NET")
        self.send_header("X-AspNet-Version", "4.0.30319")
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_HEAD(self):
        self._handle("HEAD")

    def do_PUT(self):
        self._handle("PUT")

    def do_DELETE(self):
        self._handle("DELETE")

    def log_message(self, fmt, *args):
        # Suppress default stderr logging, we log JSON above.
        pass

class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

class Server6(Server):
    address_family = socket.AF_INET6

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=None)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--config", default=None,
                    help="Config file, default /etc/iis-honeypot.conf then ./iis-honeypot.conf")
    ap.add_argument("--enable-reporting", action="store_true",
                    help="Enable AbuseIPDB/Spamhaus reporting, same as HONEYPOT_REPORTING=1")
    args = ap.parse_args()
    cfg_host, cfg_port, _cfg_log = load_config(args.config)
    global REPORTING_ENABLED, LOG_PATH
    if args.enable_reporting:
        REPORTING_ENABLED = True
    host = args.host or cfg_host
    port = args.port if args.port is not None else cfg_port
    args.host, args.port = host, port
    cls = Server6 if ":" in args.host else Server
    srv = cls((args.host, args.port), Handler)
    print(f"IIS honeypot listening on {args.host}:{args.port}, log {LOG_PATH}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        sys.exit(0)

if __name__ == "__main__":
    main()
