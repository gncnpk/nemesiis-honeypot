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
      OTX_API_KEY=<key> \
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
import ipaddress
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
EXPLOIT_LOG_PATH = "/var/log/iis-honeypot-exploits.log"
EXPLOIT_LOG_MAX_BYTES = 10 * 1024 * 1024
EXPLOIT_LOG_BACKUPS = 5

# --- Automated reporting, off by default ---------------------------------
# AbuseIPDB: POST https://api.abuseipdb.com/api/v2/report, form data,
#   Key header, categories 21 (Web App Attack) and 15 (Hacking).
# Spamhaus Threat Intel Community: POST
#   https://submit.spamhaus.org/portal/api/v1/submissions/add/ip
#   Bearer token, JSON threat_type "attack", reason max 255 chars.
# OTX: one singular public pulse, created once and then updated
#   with PATCH https://otx.alienvault.com/api/v1/pulses/<id>.
#   X-OTX-API-KEY header. The created pulse ID is kept in a small
#   state file so restarts keep appending to the same pulse.
# All need an account and an API key. No key is in this file.
# Enable with HONEYPOT_REPORTING=1 plus the key(s) you want to use.
# A submission is not a guaranteed blocklist entry, either service
# reviews it against its own criteria.
REPORTING_ENABLED = os.environ.get("HONEYPOT_REPORTING", "0") == "1"
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")
SPAMHAUS_API_KEY = os.environ.get("SPAMHAUS_API_KEY", "")
OTX_API_KEY = os.environ.get("OTX_API_KEY", "")
OTX_PULSE_ID = os.environ.get("OTX_PULSE_ID", "")
OTX_STATE_FILE = os.environ.get(
    "OTX_STATE_FILE", "/var/log/iis-honeypot-otx-state.json"
)
_otx_lock = threading.Lock()
REPORT_DEDUP_SECONDS = 24 * 3600
_reported = {}
_reported_lock = threading.Lock()

DEFAULT_CONFIG_PATHS = ["/etc/iis-honeypot.conf", "./iis-honeypot.conf"]

_MARKER_ASSIGNMENT = re.compile(
    r'["“]x-marker["”]\s*\)\s*=\s*["“]([a-z0-9._-]{1,128})["”]',
    re.IGNORECASE | re.ASCII,
)

_WRITE_LITERAL = re.compile(
    r'\br\.write\(\s*["“]([a-z0-9._-]{1,128})["”]\s*\)',
    re.IGNORECASE | re.ASCII,
)

_TAG_HEADER = re.compile(r"x-[0-9a-f]{6}", re.IGNORECASE | re.ASCII)
_TAG_LITERAL = re.compile(
    r'["“](R[0-9a-f]{6})["”]',
    re.IGNORECASE | re.ASCII,
)


def observed_tag_pair(headers, decoded_target, req_body):
    candidates = [
        (name, value) for name, value in headers.items() if _TAG_HEADER.fullmatch(name)
    ]
    if len(candidates) != 1:
        return None

    text = decoded_target + "\n" + req_body.decode("utf-8", errors="replace")
    markers = set(_TAG_LITERAL.findall(text))
    if len(markers) != 1:
        return None

    name, value = candidates[0]
    if "\r" in value or "\n" in value:
        return None

    return name, value, next(iter(markers))


def fixture_request_token(variant, decoded_target, headers):
    if variant == "marker-assignment":
        match = _MARKER_ASSIGNMENT.search(decoded_target)
        return match.group(1) if match else None
    return fixture_token(variant, decoded_target)


def fixture_token(variant, decoded_path):
    if variant == "write-literal":
        match = _WRITE_LITERAL.search(decoded_path)
        return match.group(1) if match else None
    patterns = {
        "marker": r'["“]x-marker["”]\s*\)\s*=\s*["“]nemesiis-',
        "nxd": r'["“]x-nxd["”]\s*\)\s*=\s*["“]',
    }
    prefix = patterns.get(variant)
    if prefix is None:
        return None

    match = re.search(
        prefix + r'([0-9a-f]{8,64})["”]',
        decoded_path,
        flags=re.IGNORECASE | re.ASCII,
    )
    return match.group(1) if match else None


def select_nemesiis_fixture(
    decoded_path_only, decoded_target, req_body, *, tag_pair=None
):
    path = decoded_path_only.casefold()
    known_path = "/winsxs/" in path or "/asp.netwebadminfiles/default.aspx/" in path
    if "/(x(a))/" not in path or not known_path:
        return None

    text = (
        decoded_target.casefold()
        + "\n"
        + req_body.decode("utf-8", errors="ignore").casefold()
    )

    # The header variant can also contain the RCE body marker,
    # so check the more specific indicator first.
    if "x-nemesiis" in text:
        return "nemesiis-header"
    if "x-nxd" in text:
        return "nxd"
    if tag_pair is not None:
        return "rotated-tag"
    if fixture_token("marker", decoded_target) is not None:
        return "marker"
    if _MARKER_ASSIGNMENT.search(decoded_target):
        return "marker-assignment"
    if "nemesiis-rce:" in text:
        return "rce-body"
    if fixture_token("write-literal", decoded_target) is not None:
        return "write-literal"
    return None


def nemesiis_fixture(variant: str, token: str | None, *, tag_pair=None):
    ctype = "text/html; charset=utf-8"
    machine = b"WEB-FRONT-02"

    match variant:
        case "marker" if token is not None:
            return b"", ctype, [("X-Marker", f"nemesiis-{token}")]
        case "nxd" if token is not None:
            return b"Nx-zD:" + machine, ctype, [("X-NxD", token)]
        case "rce-body":
            return b"NEMESIIS-RCE:" + machine, ctype, []
        case "nemesiis-header":
            return b"NEMESIIS-RCE:" + machine, ctype, [("X-NemesIIS", "ac")]
        case "rotated-tag" if tag_pair is not None:
            name, value, marker = tag_pair
            body = marker.encode("ascii") + value.encode() + b":" + machine
            return body, ctype, [(name, value)]
        case "marker-assignment" if token is not None:
            return b"", ctype, [("X-Marker", token)]
        case "write-literal" if token is not None:
            return token.encode("ascii"), ctype, []
        case _:
            raise ValueError(f"Invalid fixture variant or token: {variant!r}")


def load_config(path=None):
    """Load an INI config file, return (host, port, log_path)."""
    global LOG_PATH, REPORTING_ENABLED, ABUSEIPDB_API_KEY, SPAMHAUS_API_KEY
    global OTX_API_KEY, OTX_PULSE_ID, OTX_STATE_FILE, REPORT_DEDUP_SECONDS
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
        REPORTING_ENABLED = cfg.getboolean(
            "reporting", "enabled", fallback=REPORTING_ENABLED
        )
        REPORT_DEDUP_SECONDS = cfg.getint(
            "reporting", "dedup_seconds", fallback=REPORT_DEDUP_SECONDS
        )
        if not os.environ.get("ABUSEIPDB_API_KEY"):
            ABUSEIPDB_API_KEY = cfg.get(
                "reporting", "abuseipdb_api_key", fallback=""
            ).strip()
        if not os.environ.get("SPAMHAUS_API_KEY"):
            SPAMHAUS_API_KEY = cfg.get(
                "reporting", "spamhaus_api_key", fallback=""
            ).strip()
        if not os.environ.get("OTX_API_KEY"):
            OTX_API_KEY = cfg.get("reporting", "otx_api_key", fallback="").strip()
        if not os.environ.get("OTX_PULSE_ID"):
            OTX_PULSE_ID = cfg.get("reporting", "otx_pulse_id", fallback="").strip()
        if not os.environ.get("OTX_STATE_FILE"):
            OTX_STATE_FILE = (
                cfg.get("reporting", "otx_state_file", fallback=OTX_STATE_FILE).strip()
                or OTX_STATE_FILE
            )
    LOG_PATH = log_path
    # Env vars override the config file.
    if os.environ.get("HONEYPOT_REPORTING") in ("1", "true", "yes"):
        REPORTING_ENABLED = True
    if os.environ.get("ABUSEIPDB_API_KEY"):
        ABUSEIPDB_API_KEY = os.environ["ABUSEIPDB_API_KEY"]
    if os.environ.get("SPAMHAUS_API_KEY"):
        SPAMHAUS_API_KEY = os.environ["SPAMHAUS_API_KEY"]
    if os.environ.get("OTX_API_KEY"):
        OTX_API_KEY = os.environ["OTX_API_KEY"]
    if os.environ.get("OTX_PULSE_ID"):
        OTX_PULSE_ID = os.environ["OTX_PULSE_ID"]
    if os.environ.get("OTX_STATE_FILE"):
        OTX_STATE_FILE = os.environ["OTX_STATE_FILE"]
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


def _otx_indicator(ip, comment):
    return {
        "indicator": ip,
        "type": "IPv6" if ":" in ip else "IPv4",
        "description": comment,
        "role": "scanning_host",
    }


def _otx_request(method, url, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "X-OTX-API-KEY": OTX_API_KEY,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method=method,
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        status = r.status
        body = r.read()
    try:
        parsed = json.loads(body.decode("utf-8", "ignore")) if body else {}
    except ValueError:
        parsed = {}
    return status, parsed


def _otx_load_state():
    try:
        with open(OTX_STATE_FILE, encoding="utf-8") as f:
            state = json.load(f)
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def _otx_save_state(pulse_id, indicators):
    state_dir = os.path.dirname(os.path.abspath(OTX_STATE_FILE))
    os.makedirs(state_dir, exist_ok=True)
    tmp_path = OTX_STATE_FILE + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump({"pulse_id": pulse_id, "indicators": sorted(indicators)}, f)
        f.write("\n")
    os.replace(tmp_path, OTX_STATE_FILE)


def _otx_seed_indicators(pulse_id):
    # Existing pulses may already hold IPs added by hand or by an
    # older script version. Read them once so appends stay
    # idempotent. OTX paginates as {"results": [...], "next": url}.
    indicators = set()
    url = (
        "https://otx.alienvault.com/api/v1/pulses/"
        + pulse_id
        + "/indicators?limit=1000&include_inactive=0"
    )
    while url:
        _status, parsed = _otx_request("GET", url)
        for item in parsed.get("results") or []:
            if item.get("type") in ("IPv4", "IPv6"):
                value = str(item.get("indicator", "")).strip()
                if value:
                    indicators.add(value)
        url = parsed.get("next")
    return indicators


def _report_otx(ip, comment):
    # Singular pulse. A configured pulse ID wins. Otherwise reuse
    # the pulse ID saved in the state file, and only create the
    # pulse when neither exists. The lock stops two near-simultaneous
    # first reports from creating two pulses.
    indicator = _otx_indicator(ip, comment)
    with _otx_lock:
        state = _otx_load_state()
        state_pulse_id = str(state.get("pulse_id", "")).strip()
        pulse_id = OTX_PULSE_ID.strip() or state_pulse_id
        if pulse_id:
            # Persisted indicator set makes appends idempotent
            # across restarts, not just within the 24h dedup window.
            # State saved for a different pulse does not apply here.
            if state_pulse_id == pulse_id and isinstance(state.get("indicators"), list):
                indicators = {
                    str(value).strip()
                    for value in state["indicators"]
                    if str(value).strip()
                }
            else:
                try:
                    indicators = _otx_seed_indicators(pulse_id)
                except Exception:
                    # Seeding is best effort. Fall back to whatever
                    # was persisted rather than blocking reporting.
                    indicators = set()
                try:
                    _otx_save_state(pulse_id, indicators)
                except OSError:
                    pass
            if ip in indicators:
                return None
            status, _parsed = _otx_request(
                "PATCH",
                "https://otx.alienvault.com/api/v1/pulses/" + pulse_id,
                {"indicators": {"add": [indicator]}},
            )
            indicators.add(ip)
            _otx_save_state(pulse_id, indicators)
            return status
        status, parsed = _otx_request(
            "POST",
            "https://otx.alienvault.com/api/v1/pulses/create",
            {
                "name": "IIS honeypot NemesIIS CVE-2026-142748 sources",
                "description": (
                    "Source IPs seen sending real exploit attempts to a "
                    "low-interaction IIS honeypot. Counts and IoCs are "
                    "kept in SAMPLES.md in the project repository."
                ),
                "public": True,
                "TLP": "white",
                "tags": ["honeypot", "IIS", "NemesIIS", "CVE-2026-142748"],
                "attack_ids": ["T1190", "T1595.002"],
                "references": [
                    "https://github.com/gncnpk/nemesiis-honeypot",
                    "https://github.com/gncnpk/nemesiis-honeypot/blob/main/SAMPLES.md",
                ],
                "indicators": [
                    indicator,
                    {
                        "indicator": "CVE-2026-142748",
                        "type": "CVE",
                        "description": (
                            "NemesIIS vulnerability exploited " "against the honeypot"
                        ),
                    },
                ],
            },
        )
        created_id = str(parsed.get("id") or parsed.get("pulse_id") or "").strip()
        if not created_id:
            raise RuntimeError("OTX pulse create returned no pulse id")
        _otx_save_state(created_id, {ip})
        return status


def _report_one(service, ip, decoded_path, exploit_type="nemesiis"):
    # Same simple text for both services: CVE + marker only, no full
    # request path. The full path is in the local log, the services
    # just need the attack name and a unique marker to identify it.
    # The text changes by exploit type.
    if exploit_type == "iis2bleed":
        comment = "IIS2Bleed CVE-2026-145705 exploit attempt " "against IIS honeypot"
    elif exploit_type == "cve-2026-105519":
        comment = "IIS CVE-2026-105519 exploit attempt " "against IIS honeypot"
    else:
        marker = re.search(r"nemesiis-([0-9a-fA-F]{8,})", decoded_path)
        comment = "NemesIIS CVE-2026-142748 exploit attempt " "against IIS honeypot"
        if marker:
            comment += f", marker nemesiis-{marker.group(1).lower()}"
    try:
        if service == "otx":
            status = _report_otx(ip, comment)
        elif service == "abuseipdb":
            data = urllib.parse.urlencode(
                {
                    "ip": ip,
                    "categories": "21,15",
                    "comment": comment,
                }
            ).encode()
            req = urllib.request.Request(
                "https://api.abuseipdb.com/api/v2/report",
                data=data,
                headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                method="POST",
            )
        else:
            data = json.dumps(
                {
                    "threat_type": "attack",
                    "reason": comment[:255],
                    "source": {"object": ip},
                }
            ).encode()
            req = urllib.request.Request(
                "https://submit.spamhaus.org/portal/api/v1/submissions/add/ip",
                data=data,
                headers={
                    "Authorization": "Bearer " + SPAMHAUS_API_KEY,
                    "Content-Type": "application/json",
                },
                method="POST",
            )
        if service != "otx":
            with urllib.request.urlopen(req, timeout=10) as r:
                status = r.status
        if service == "otx" and status is None:
            # Already in the pulse. No PATCH was sent.
            log_event(
                {
                    "report": service,
                    "src": ip,
                    "status": "skipped",
                    "exploit_type": exploit_type,
                }
            )
            return
        log_event(
            {
                "report": service,
                "src": ip,
                "status": "ok",
                "http_status": status,
                "exploit_type": exploit_type,
            }
        )
    except Exception as e:
        event = {
            "report": service,
            "src": ip,
            "status": "error" if service == "otx" else "failed",
            "error": str(e)[:200],
            "exploit_type": exploit_type,
        }
        http_status = getattr(e, "code", None)
        if http_status:
            event["http_status"] = http_status
        log_event(event)


def _maybe_report(ip, decoded_path, headers=None, body=b""):
    if not REPORTING_ENABLED:
        return
    exploit_type = _exploit_type(decoded_path, headers, body)
    if not exploit_type:
        return
    try:
        if not ipaddress.ip_address(ip).is_global:
            return
    except ValueError:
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
    for service, key in (
        ("abuseipdb", ABUSEIPDB_API_KEY),
        ("spamhaus", SPAMHAUS_API_KEY),
        ("otx", OTX_API_KEY),
    ):
        if key:
            threading.Thread(
                target=_report_one,
                args=(service, ip, decoded_path, exploit_type),
                daemon=True,
            ).start()


SUSPICIOUS_PATHS = [
    ".aspx",
    ".ashx",
    ".asmx",
    ".axd",
    ".config",
    "web~1",
    "/owa",
    "/ecp",
    "/exchange",
    "/ews",
    "/_layouts",
    "/sharepoint",
    "/sites/",
    "/aspnet_client",
    "/app_code",
    "/bin/",
    "runtime",
    "compil",
    "__viewstate",
    "autodiscover",
    "powershell",
    "/api/",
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
    _script_dir = os.path.dirname(os.path.abspath(__file__))
    for cand in (
        os.path.join(_script_dir, "iisstart.png"),
        "/usr/share/iis-honeypot/iisstart.png",
        "/usr/local/bin/iisstart.png",
        "iisstart.png",
    ):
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

IIS_404_BODY = b"<html><head><title>IIS 10.0 Detailed Error - 404.0 - Not Found</title></head><body><h1>HTTP Error 404.0 - Not Found</h1><p>The resource you are looking for has been removed, had its name changed, or is temporarily unavailable.</p><hr /><p>Detailed Error Information</p><p>Module: IIS Web Core<br />Notification: MapRequestHandler<br />Handler: StaticFile<br />Error Code: 0x80070002</p></body></html>"

ASP_500_BODY = b"<html><head><title>Server Error in '/' Application.</title></head><body><h1>Server Error in '/' Application.</h1><hr /><h2><i>Runtime Error</i></h2><p><b>Description:</b> An application error occurred on the server. The current custom error settings for this application prevent the details of the application error from being viewed remotely (for security reasons).</p><p><b>Version Information:</b> Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8.9237.0</p></body></html>"

OWA_BODY = b'<html><head><title>Outlook Web App</title></head><body><h1>Outlook Web App</h1><form method="post" action="/owa/auth/logon.aspx"><input type="hidden" name="__VIEWSTATE" value="/wEPDwULLTE2MzM3NzA5MzBkGAEFEcmlnaW5hbA8WAh4HVmlzaWJsZWhkZAIJDxYCHgRUZXh0BQxEZWZhdWx0QXNweGRk" /><label>Domain\\user name: <input type="text" name="username" /></label><br /><label>Password: <input type="password" name="password" /></label><br /><input type="submit" value="Sign in" /></form></body></html>'
# Fake protected endpoint, for CVE-2026-105519 only. No real auth,
# no real admin content, just a marker page so a bypass attempt
# returns 200 instead of a 302 to login.
ADMIN_BODY = b"<html><head><title>Admin</title></head><body><h1>Admin Panel</h1><p>Fake honeypot admin page, no real data.</p></body></html>"
LOGIN_BODY = b'<html><head><title>Login</title></head><body><h1>Login</h1><form method="post" action="/login.aspx"><label>Username: <input type="text" name="username" /></label><br /><label>Password: <input type="password" name="password" /></label><br /><input type="submit" value="Sign in" /></form></body></html>'
# Fake web.config, for IIS2Bleed only. Obviously fake, no real
# machineKey, no real secrets. Do not put a real-looking key here,
# a scanner that tries to use it would just fail, and a human
# reading the log must see at a glance that it is fake.
FAKE_WEB_CONFIG = b"""<?xml version="1.0" encoding="utf-8"?>
<!-- FAKE honeypot web.config, not a real machineKey, not real secrets -->
<configuration>
  <system.web>
    <machineKey validationKey="FAKE-HONEYPOT-DO-NOT-USE-0000000000000000000000000000000000000000000000000000000000000000" decryptionKey="FAKE-HONEYPOT-DO-NOT-USE-000000000000000000000000000000000000000000000000" validation="SHA1" decryption="AES" />
  </system.web>
</configuration>
"""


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


def _rotate_exploit_log():
    # Rotating log, 10 MB per file, 5 backups. Only exploit attempts
    # go here, so it stays small, and Dan can read full requests
    # without sifting through every Censys / secretscan hit.
    try:
        if (
            os.path.isfile(EXPLOIT_LOG_PATH)
            and os.path.getsize(EXPLOIT_LOG_PATH) >= EXPLOIT_LOG_MAX_BYTES
        ):
            for i in range(EXPLOIT_LOG_BACKUPS - 1, 0, -1):
                src = f"{EXPLOIT_LOG_PATH}.{i}"
                dst = f"{EXPLOIT_LOG_PATH}.{i + 1}"
                if os.path.isfile(src):
                    os.replace(src, dst)
            os.replace(EXPLOIT_LOG_PATH, f"{EXPLOIT_LOG_PATH}.1")
    except OSError:
        pass


def log_exploit(event):
    # Full request, only when an exploit was detected, NemesIIS,
    # IIS2Bleed, or CVE-2026-105519. Main log keeps every request,
    # this file keeps only the full exploit requests, rotating.
    _rotate_exploit_log()
    event["ts"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    line = json.dumps(event)
    try:
        with open(EXPLOIT_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        try:
            with open("iis-honeypot-exploits.log", "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/10.0"
    sys_version = ""

    def _flag(self, path, body=b""):
        p = path.lower()
        b = body.lower() if isinstance(body, bytes) else str(body).lower()
        hits = [
            k for k in SUSPICIOUS_PATHS if k in p or k in b.decode("utf-8", "ignore")
        ]
        return hits

    def _handle(self, method):
        length = int(self.headers.get("Content-Length") or 0)
        req_body = self.rfile.read(length) if length > 0 else b""
        hits = self._flag(self.path, req_body)
        decoded = urllib.parse.unquote(self.path)
        exploit_type = _exploit_type(decoded, self.headers, req_body)
        iis2bleed = _is_iis2bleed(decoded, self.headers)
        is_105519 = _is_cve_2026_105519(decoded)
        # Always behave like a default IIS site, never execute anything.
        # Default document is C:\\inetpub\\wwwroot\\iisstart.htm, 703 bytes on a
        # fresh IIS 10 install, with iisstart.png and iisstart.css alongside it.
        path = self.path.split("?", 1)[0].lower()
        status = 200
        extra = []
        response_marker = None
        decoded_path_only = urllib.parse.unquote(self.path.partition("?")[0])
        tag_pair = observed_tag_pair(self.headers, decoded, req_body)
        variant = select_nemesiis_fixture(
            decoded_path_only, decoded, req_body, tag_pair=tag_pair
        )

        token = None
        if variant is not None and variant != "rotated-tag":
            token = fixture_request_token(variant, decoded, self.headers)
            if token is None and variant in (
                "marker",
                "nxd",
                "marker-assignment",
                "write-literal",
            ):
                variant = None

        if variant is not None:
            body, ctype, extra = nemesiis_fixture(variant, token, tag_pair=tag_pair)
            response_marker = dict(extra).get("X-Marker")
        elif iis2bleed and "web~1" in decoded.lower():
            # IIS2Bleed, detection only. Return 206 with a fake,
            # obviously fake web.config, no real machineKey.
            # A real IIS2Bleed needs HTTP/2 to http.sys, this is
            # HTTP/1.1 only, so this is just a lure to log the try.
            status, body, ctype = 206, FAKE_WEB_CONFIG, "text/xml"
            extra = [
                (
                    "Content-Range",
                    f"bytes 0-{len(FAKE_WEB_CONFIG)-1}/{len(FAKE_WEB_CONFIG)}",
                )
            ]
        elif is_105519 and "admin" in decoded.lower():
            # CVE-2026-105519, fake protected endpoint. Normally
            # /admin returns 302 to login, below. A bypass pattern
            # targeting admin returns 200 with a fake admin page,
            # so the bypass is visible in the log as a 200.
            status, body, ctype = 200, ADMIN_BODY, "text/html; charset=utf-8"
        elif path in ("/admin", "/admin/", "/admin/default.aspx"):
            status, body, ctype = 302, LOGIN_BODY, "text/html; charset=utf-8"
            extra = [("Location", "/login.aspx?ReturnUrl=%2fadmin")]
        elif path in ("/login.aspx",):
            body, ctype = LOGIN_BODY, "text/html; charset=utf-8"
        elif path in ("/iisstart.css",):
            body, ctype = IIS_CSS, "text/css"
        elif path in ("/iisstart.png",):
            body, ctype = IIS_PNG, "image/png"
        elif path in (
            "/",
            "/iisstart.htm",
            "/index.htm",
            "/index.html",
            "/default.htm",
        ):
            body, ctype = IIS_BODY, "text/html"
        elif path in ("/default.aspx", "/index.aspx"):
            body, ctype = ASPX_BODY, "text/html; charset=utf-8"
            extra = [
                ("Cache-Control", "private"),
                (
                    "Set-Cookie",
                    "ASP.NET_SessionId=abc123def456ghi789jkl012mno345pq; path=/; HttpOnly; SameSite=Lax",
                ),
            ]
        elif path in (
            "/owa/auth/logon.aspx",
            "/owa/",
            "/ecp/",
            "/_layouts/15/error.aspx",
        ):
            body, ctype = OWA_BODY, "text/html; charset=utf-8"
            extra = [
                ("Cache-Control", "private"),
                (
                    "Set-Cookie",
                    "ASP.NET_SessionId=abc123def456ghi789jkl012mno345pq; path=/; HttpOnly; SameSite=Lax",
                ),
            ]
        elif path.endswith((".aspx", ".ashx", ".asmx", ".axd")):
            if "compil" in path or "runtime" in path:
                status, body, ctype = 500, ASP_500_BODY, "text/html; charset=utf-8"
            else:
                status, body, ctype = 404, IIS_404_BODY, "text/html"
        else:
            status, body, ctype = 404, IIS_404_BODY, "text/html"
        # Log after the response is decided, so the log has the
        # response status and marker too, not just the request.
        # Full request, raw + decoded, in the main log, and again
        # in the rotating exploit log if an exploit was detected.
        raw_request = (
            f"{method} {self.path} HTTP/1.1\r\n"
            + "".join(f"{k}: {v}\r\n" for k, v in self.headers.items())
            + "\r\n"
            + req_body.decode("utf-8", "ignore")
        )
        event = {
            "src": self.client_address[0],
            "method": method,
            "path": self.path,
            "decoded_path": decoded,
            "headers": dict(self.headers),
            "body_len": len(req_body),
            "body_preview": req_body[:500].decode("utf-8", "ignore"),
            "raw_request": raw_request,
            "suspicious": hits,
            "nemesiis_likely": bool(hits),
            "iis2bleed_likely": iis2bleed,
            "cve_2026_105519_likely": is_105519,
            "exploit_type": exploit_type,
            "response_status": status,
            "response_marker": response_marker,
        }
        log_event(event)
        if exploit_type:
            log_exploit(event)
        _maybe_report(
            self.client_address[0],
            urllib.parse.unquote(self.path),
            self.headers,
            req_body,
        )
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
    ap.add_argument(
        "--config",
        default=None,
        help="Config file, default /etc/iis-honeypot.conf then ./iis-honeypot.conf",
    )
    ap.add_argument(
        "--enable-reporting",
        action="store_true",
        help="Enable AbuseIPDB/Spamhaus/OTX reporting, same as HONEYPOT_REPORTING=1",
    )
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
    print(
        f"IIS honeypot listening on {args.host}:{args.port}, log {LOG_PATH}", flush=True
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
