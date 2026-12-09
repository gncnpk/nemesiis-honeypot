#!/usr/bin/env python3
"""
Low-interaction Windows IIS / ASP.NET honeypot - NemesIIS CVE-2026-142748
No Windows, no .NET, no code execution. Emulates IIS 10.0 + ASP.NET,
logs every request, flags likely NemesIIS / Exchange / SharePoint probes.

Listen: 0.0.0.0:8080 and [::]:8080 by default, change with --port
Log: JSON lines to stdout, and to /var/log/iis-honeypot.log if writable,
     otherwise ./iis-honeypot.log
Run: python3 iis-honeypot-nemesiis.py --port 8080
Test: curl -i http://127.0.0.1:8080/
      curl -i http://127.0.0.1:8080/default.aspx
"""
import argparse
import datetime
import json
import socket
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = "/var/log/iis-honeypot.log"

SUSPICIOUS_PATHS = [
    ".aspx", ".ashx", ".asmx", ".axd", ".config",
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
        log_event({
            "src": self.client_address[0],
            "method": method,
            "path": self.path,
            "headers": dict(self.headers),
            "body_len": len(body),
            "body_preview": body[:500].decode("utf-8", "ignore"),
            "suspicious": hits,
            "nemesiis_likely": bool(hits),
        })
        # Always behave like a default IIS site, never execute anything.
        # Default document is C:\\inetpub\\wwwroot\\iisstart.htm, 703 bytes on a
        # fresh IIS 10 install, with iisstart.png and iisstart.css alongside it.
        path = self.path.split("?", 1)[0].lower()
        if path in ("/iisstart.css",):
            body, ctype = IIS_CSS, "text/css"
        elif path in ("/iisstart.png",):
            body, ctype = IIS_PNG, "image/png"
        else:
            body, ctype = IIS_BODY, "text/html"
        self.send_response(200)
        self.send_header("Server", "Microsoft-IIS/10.0")
        self.send_header("X-Powered-By", "ASP.NET")
        self.send_header("X-AspNet-Version", "4.0.30319")
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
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
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    args = ap.parse_args()
    cls = Server6 if ":" in args.host else Server
    srv = cls((args.host, args.port), Handler)
    print(f"IIS honeypot listening on {args.host}:{args.port}, log {LOG_PATH}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        sys.exit(0)

if __name__ == "__main__":
    main()
