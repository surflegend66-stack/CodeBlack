"""
Honeypot Server - Low Interaction Threat Intelligence Collector
Emulates SSH, HTTP, FTP, and SMTP services to detect and log cyber threats.
"""

import asyncio
import json
import logging
import time
import hashlib
import re
from datetime import datetime, timezone
from collections import defaultdict
from pathlib import Path
from typing import Optional


CONFIG = {
    "ports": {
        "ssh":  2222,
        "http": 8080,
        "ftp":  2121,
        "smtp": 2525,
    },
    "log_file":         "threat_intel.json",
    "alert_file":       "alerts.json",
    "max_payload_len":  2048,
    "repeat_threshold": 5,
    "banner_delay":     0.5,
    "dashboard_port":   8888,
}

Path("logs").mkdir(exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("logs/honeypot.log"),
        logging.StreamHandler()
    ]
)
log = logging.getLogger("honeypot")

ip_hit_counts = defaultdict(int)
seen_payloads = set()
threat_feed   = []
alert_feed    = []
blocked_count = 0


# Known benign scanner IP ranges to silently drop
# Add your own ranges here - use IP prefixes (e.g. "1.2.3.")
SCANNER_RANGES = [
    # Google Cloud / Google Security
    "35.191.",
    "34.64.",
    "34.65.",
    "34.66.",
    "34.67.",
    "34.68.",
    "34.69.",
    "34.70.",
    "34.71.",
    "34.72.",
    "34.80.",
    "34.81.",
    # Shodan
    "198.20.64.",
    "198.20.65.",
    "198.20.66.",
    "198.20.67.",
    "198.20.68.",
    "198.20.69.",
    "198.20.70.",
    "198.20.71.",
    "209.126.110.",
    "209.126.111.",
    # Censys
    "162.142.125.",
    "167.248.133.",
    "167.248.134.",
    "167.248.135.",
    "167.248.136.",
    "167.248.137.",
    "167.248.138.",
    "167.248.139.",
    "167.248.140.",
    # Rapid7 / Project Sonar
    "71.6.135.",
    "71.6.146.",
    "71.6.158.",
    "71.6.165.",
    "71.6.167.",
    "192.168.1.",    # RFC1918 private (shouldn't hit, but just in case)
    # Palo Alto Networks
    "3.26.",
    "3.104.",
    "3.105.",
    # Internet Systems Consortium
    "199.6.1.",
    # Cloudflare research
    # Stretchoid
    "71.6.128.",
    "71.6.129.",
    # RWTH Aachen / academic scanners
    "137.226.",
    "130.83.",
    # SecurityTrails
    "54.68.",
    "34.209.",
    # Cloudflare
    "104.16.",
    "104.17.",
    "104.18.",
    "104.19.",
    "104.20.",
    "104.21.",
    "104.22.",
    "104.23.",
    "104.24.",
    "104.25.",
    "104.26.",
    "104.27.",
    "104.28.",
    "108.162.",
    "141.101.",
    "172.64.",
    "172.65.",
    "172.66.",
    "172.67.",
    "172.68.",
    "172.69.",
    "172.70.",
    "172.71.",
]

# Specific IPs to always block (add known scanners here)
SCANNER_IPS = set([
    # Add specific IPs here as you identify them e.g.:
    # "192.0.2.1",
])


def is_scanner(ip):
    """Return True if IP is a known benign scanner that should be silently dropped."""
    global blocked_count
    if ip in SCANNER_IPS:
        blocked_count += 1
        return True
    for prefix in SCANNER_RANGES:
        if ip.startswith(prefix):
            blocked_count += 1
            log.debug("Blocked scanner: " + ip + " (matched " + prefix + ")")
            return True
    return False


def build_event(service, ip, port, payload, extra=None):
    raw = payload[:CONFIG["max_payload_len"]]
    try:
        decoded = raw.decode("utf-8", errors="replace")
    except Exception:
        decoded = repr(raw)

    payload_hash    = hashlib.sha256(raw).hexdigest()
    is_novel        = payload_hash not in seen_payloads
    seen_payloads.add(payload_hash)
    ip_hit_counts[ip] += 1
    repeat_offender = ip_hit_counts[ip] >= CONFIG["repeat_threshold"]

    event = {
        "timestamp":       datetime.now(timezone.utc).isoformat(),
        "service":         service,
        "src_ip":          ip,
        "src_port":        port,
        "payload_raw":     decoded,
        "payload_hash":    payload_hash,
        "payload_bytes":   len(raw),
        "novel_payload":   is_novel,
        "hit_count":       ip_hit_counts[ip],
        "repeat_offender": repeat_offender,
        "indicators":      extract_indicators(decoded),
    }
    if extra:
        event.update(extra)
    return event


def extract_indicators(text):
    indicators = {}
    cves = re.findall(r"CVE-\d{4}-\d+", text, re.IGNORECASE)
    if cves:
        indicators["cves"] = list(set(cves))
    commands = re.findall(
        r"\b(wget|curl|chmod|bash|sh|python|perl|nc |ncat|base64"
        r"|/etc/passwd|/bin/sh|/bin/bash|cmd\.exe|powershell|whoami|id |uname)\b",
        text, re.IGNORECASE
    )
    if commands:
        indicators["suspicious_commands"] = list(set(commands))
    ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    if ips:
        indicators["embedded_ips"] = list(set(ips))
    urls = re.findall(r"https?://[^\s\"'<>]+", text, re.IGNORECASE)
    if urls:
        indicators["urls"] = list(set(urls))
    if re.search(r"[A-Za-z0-9+/]{40,}={0,2}", text):
        indicators["possible_base64"] = True
    return indicators


def record_event(event):
    threat_feed.append(event)
    with open("logs/" + CONFIG["log_file"], "a") as f:
        f.write(json.dumps(event) + "\n")

    alerts = []
    if event["novel_payload"] and event["payload_bytes"] > 10:
        alerts.append("NOVEL_PAYLOAD")
    if event["repeat_offender"]:
        alerts.append("REPEAT_OFFENDER")
    if event["indicators"].get("suspicious_commands"):
        alerts.append("SUSPICIOUS_COMMANDS")
    if event["indicators"].get("cves"):
        alerts.append("CVE_REFERENCE")
    if event["indicators"].get("urls"):
        alerts.append("EMBEDDED_URL")
    if event.get("smtp_relay_attempt"):
        alerts.append("SMTP_RELAY")
    if event.get("smtp_auth_attempts"):
        alerts.append("SMTP_AUTH_BRUTE")
    if "BULK_RCPT" in event.get("smtp_flags", []):
        alerts.append("SMTP_BULK")

    if alerts:
        alert = {**event, "alert_types": alerts}
        alert_feed.append(alert)
        with open("logs/" + CONFIG["alert_file"], "a") as f:
            f.write(json.dumps(alert) + "\n")
        log.warning("ALERT [" + ", ".join(alerts) + "] from " +
                    event["src_ip"] + " on " + event["service"].upper())
    else:
        log.info(event["service"].upper() + " probe from " +
                 event["src_ip"] + ":" + str(event["src_port"]))


# SSH Emulator

async def handle_ssh(reader, writer):
    ip, port = writer.get_extra_info("peername")
    if is_scanner(ip):
        try:
            writer.close()
        except Exception:
            pass
        return
    try:
        await asyncio.sleep(CONFIG["banner_delay"])
        writer.write(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(512), timeout=10)
        if data:
            record_event(build_event("ssh", ip, port, data,
                         extra={"banner_sent": "SSH-2.0-OpenSSH_8.9p1"}))
    except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError):
        pass
    except Exception as e:
        log.debug("SSH error from " + str(ip) + ": " + str(e))
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


# HTTP Emulator

FAKE_HTTP = (
    b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\n"
    b"Content-Type: text/html\r\nContent-Length: 148\r\nConnection: close\r\n\r\n"
    b"<html><head><title>Default Page</title></head>"
    b"<body><h1>It works!</h1><p>Apache2 Ubuntu Default Page</p></body></html>"
)

async def handle_http(reader, writer):
    ip, port = writer.get_extra_info("peername")
    if is_scanner(ip):
        try:
            writer.close()
        except Exception:
            pass
        return
    try:
        await asyncio.sleep(CONFIG["banner_delay"])
        data = await asyncio.wait_for(reader.read(2048), timeout=10)
        if data:
            first_line = data.split(b"\r\n")[0].decode("utf-8", errors="replace")
            parts = first_line.split()
            extra = {}
            if len(parts) >= 2:
                extra["http_method"] = parts[0]
                extra["http_path"]   = parts[1]
                bad_paths = ["/admin","/wp-login","/phpmyadmin","/.env",
                             "/cgi-bin","/shell","/config","/actuator",
                             "/.git","/api/v1","/console","/manager"]
                if any(p in parts[1].lower() for p in bad_paths):
                    extra["suspicious_path"] = True
            writer.write(FAKE_HTTP)
            await writer.drain()
            record_event(build_event("http", ip, port, data, extra=extra))
    except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError):
        pass
    except Exception as e:
        log.debug("HTTP error from " + str(ip) + ": " + str(e))
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


# FTP Emulator

async def handle_ftp(reader, writer):
    ip, port = writer.get_extra_info("peername")
    if is_scanner(ip):
        try:
            writer.close()
        except Exception:
            pass
        return
    try:
        await asyncio.sleep(CONFIG["banner_delay"])
        writer.write(b"220 FTP Server Ready\r\n")
        await writer.drain()
        collected = b""
        deadline  = time.time() + 15
        while time.time() < deadline:
            try:
                chunk = await asyncio.wait_for(reader.read(256), timeout=5)
                if not chunk:
                    break
                collected += chunk
                line = chunk.strip().decode("utf-8", errors="replace").upper()
                if line.startswith("USER"):
                    writer.write(b"331 Password required\r\n")
                elif line.startswith("PASS"):
                    writer.write(b"530 Login incorrect\r\n")
                    await writer.drain()
                    break
                elif line.startswith("QUIT"):
                    writer.write(b"221 Goodbye\r\n")
                    await writer.drain()
                    break
                else:
                    writer.write(b"530 Please login with USER and PASS\r\n")
                await writer.drain()
            except asyncio.TimeoutError:
                break
        if collected:
            record_event(build_event("ftp", ip, port, collected))
    except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError):
        pass
    except Exception as e:
        log.debug("FTP error from " + str(ip) + ": " + str(e))
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


# SMTP Emulator

SMTP_SUSPICIOUS = ["relay","vrfy","expn","x-mailer","bulk","unsubscribe",
                   "click here","rcpt to: <postmaster","rcpt to: <admin","rcpt to: <root"]
SMTP_RELAY_TESTS = ["rcpt to: <test@","rcpt to: <relay@","rcpt to: <nobody@",
                    "mail from: <>","mail from: <postmaster@>","@["]

async def handle_smtp(reader, writer):
    peer = writer.get_extra_info("peername")
    ip   = peer[0] if peer else "unknown"
    port = peer[1] if peer else 0
    if is_scanner(ip):
        try:
            writer.close()
        except Exception:
            pass
        return

    session = {
        "helo_domain":   None,
        "mail_from":     None,
        "rcpt_to":       [],
        "body":          [],
        "auth_attempts": [],
        "commands":      [],
        "relay_attempt": False,
        "phase":         "greeting",
    }
    payload_parts = []

    await asyncio.sleep(CONFIG["banner_delay"])
    writer.write(b"220 mail.sentinel-corp.net ESMTP Postfix (Ubuntu)\r\n")
    await writer.drain()

    try:
        while True:
            try:
                line_bytes = await asyncio.wait_for(reader.readline(), timeout=30)
            except asyncio.TimeoutError:
                break
            if not line_bytes:
                break
            line = line_bytes.decode("utf-8", errors="replace").strip()
            if not line:
                continue

            session["commands"].append(line)
            payload_parts.append(line)
            cmd = line.upper().split()[0] if line.split() else ""

            if session["phase"] == "data":
                if line == ".":
                    session["phase"] = "mail"
                    writer.write(b"250 2.0.0 Ok: queued as DEADBEEF1234\r\n")
                    await writer.drain()
                else:
                    session["body"].append(line)
                continue

            if cmd == "AUTH":
                parts = line.split()
                mech  = parts[1].upper() if len(parts) > 1 else "UNKNOWN"
                if mech == "LOGIN":
                    writer.write(b"334 VXNlcm5hbWU6\r\n")
                    await writer.drain()
                    try:
                        ub   = await asyncio.wait_for(reader.readline(), timeout=10)
                        user = ub.decode("utf-8", errors="replace").strip()
                        payload_parts.append(user)
                        writer.write(b"334 UGFzc3dvcmQ6\r\n")
                        await writer.drain()
                        pb  = await asyncio.wait_for(reader.readline(), timeout=10)
                        pwd = pb.decode("utf-8", errors="replace").strip()
                        payload_parts.append(pwd)
                        session["auth_attempts"].append(
                            {"mechanism": "LOGIN", "username": user, "password": pwd})
                    except asyncio.TimeoutError:
                        pass
                elif mech == "PLAIN" and len(parts) > 2:
                    session["auth_attempts"].append({"mechanism": "PLAIN", "data": parts[2]})
                else:
                    writer.write(b"334 \r\n")
                    await writer.drain()
                    try:
                        cb   = await asyncio.wait_for(reader.readline(), timeout=10)
                        cred = cb.decode("utf-8", errors="replace").strip()
                        payload_parts.append(cred)
                        session["auth_attempts"].append({"mechanism": mech, "data": cred})
                    except asyncio.TimeoutError:
                        pass
                writer.write(b"535 5.7.8 Error: authentication failed\r\n")
                await writer.drain()
                continue

            if cmd in ("EHLO", "HELO"):
                session["helo_domain"] = line[len(cmd):].strip()
                session["phase"] = "helo"
                if cmd == "EHLO":
                    writer.write(
                        b"250-mail.sentinel-corp.net Hello\r\n"
                        b"250-SIZE 10240000\r\n"
                        b"250-VRFY\r\n"
                        b"250-AUTH PLAIN LOGIN\r\n"
                        b"250-AUTH=PLAIN LOGIN\r\n"
                        b"250-8BITMIME\r\n"
                        b"250 DSN\r\n"
                    )
                else:
                    writer.write(b"250 mail.sentinel-corp.net\r\n")
            elif cmd == "MAIL":
                session["mail_from"] = line[10:].strip()
                session["phase"] = "mail"
                writer.write(b"250 2.1.0 Ok\r\n")
            elif cmd == "RCPT":
                addr = line[8:].strip()
                session["rcpt_to"].append(addr)
                if not any(x in addr.lower() for x in ["sentinel-corp.net", "localhost"]):
                    session["relay_attempt"] = True
                writer.write(b"250 2.1.5 Ok\r\n")
            elif cmd == "DATA":
                session["phase"] = "data"
                writer.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            elif cmd == "VRFY":
                writer.write(("252 2.0.0 " + line[5:].strip() + "\r\n").encode())
            elif cmd == "EXPN":
                writer.write(b"550 5.1.2 Bad destination mailbox address\r\n")
            elif cmd == "RSET":
                session["mail_from"] = None
                session["rcpt_to"]   = []
                session["body"]      = []
                session["phase"]     = "helo"
                writer.write(b"250 2.0.0 Ok\r\n")
            elif cmd == "NOOP":
                writer.write(b"250 2.0.0 Ok\r\n")
            elif cmd == "QUIT":
                writer.write(b"221 2.0.0 Bye\r\n")
                await writer.drain()
                break
            else:
                writer.write(b"500 5.5.2 Error: bad syntax\r\n")

            await writer.drain()

    except (ConnectionResetError, BrokenPipeError, asyncio.TimeoutError):
        pass
    except Exception as e:
        log.debug("SMTP error from " + str(ip) + ": " + str(e))
    finally:
        try:
            writer.close()
        except Exception:
            pass

    if len(session["commands"]) < 2:
        return

    full_payload = "\n".join(payload_parts)
    body_text    = "\n".join(session["body"])
    full_lower   = full_payload.lower()

    smtp_flags = []
    if session["relay_attempt"]:           smtp_flags.append("RELAY_ATTEMPT")
    if session["auth_attempts"]:           smtp_flags.append("AUTH_BRUTE")
    if any(t in full_lower for t in SMTP_RELAY_TESTS):  smtp_flags.append("RELAY_TEST")
    if any(s in full_lower for s in SMTP_SUSPICIOUS):   smtp_flags.append("SPAM_PATTERN")
    if len(session["rcpt_to"]) > 5:        smtp_flags.append("BULK_RCPT")
    if body_text and len(body_text) > 100: smtp_flags.append("BODY_CAPTURED")

    extra = {
        "smtp_helo_domain":   session["helo_domain"],
        "smtp_mail_from":     session["mail_from"],
        "smtp_rcpt_to":       session["rcpt_to"],
        "smtp_relay_attempt": session["relay_attempt"],
        "smtp_auth_attempts": session["auth_attempts"],
        "smtp_commands":      session["commands"],
        "smtp_body_preview":  body_text[:500] if body_text else None,
        "smtp_command_count": len(session["commands"]),
        "smtp_flags":         smtp_flags,
    }

    record_event(build_event("smtp", ip, port, full_payload.encode(), extra=extra))
    log.info("SMTP from " + str(ip) + " HELO=" + str(session["helo_domain"]) +
             " FROM=" + str(session["mail_from"]) +
             " RCPT=" + str(len(session["rcpt_to"])) +
             " AUTH=" + str(len(session["auth_attempts"])) +
             " RELAY=" + str(session["relay_attempt"]))


# Stats Reporter

async def stats_reporter(interval=60):
    while True:
        await asyncio.sleep(interval)
        if not threat_feed:
            continue
        by_svc = defaultdict(int)
        for e in threat_feed:
            by_svc[e["service"]] += 1
        log.info(
            "Stats - Total: " + str(len(threat_feed)) +
            " | IPs: " + str(len(set(e["src_ip"] for e in threat_feed))) +
            " | SSH: " + str(by_svc["ssh"]) +
            " | HTTP: " + str(by_svc["http"]) +
            " | FTP: " + str(by_svc["ftp"]) +
            " | SMTP: " + str(by_svc["smtp"]) +
            " | Alerts: " + str(len(alert_feed)) +
            " | Scanners blocked: " + str(blocked_count)
        )


# Dashboard API

DASHBOARD_API_PORT = CONFIG.get("dashboard_port", 8888)

async def handle_api(reader, writer):
    try:
        raw = await asyncio.wait_for(reader.read(4096), timeout=5)
        if not raw:
            return
        text       = raw.decode("utf-8", errors="replace")
        first_line = text.split("\r\n")[0]
        parts      = first_line.split()
        if len(parts) < 2:
            return
        method, path = parts[0], parts[1]

        cors = {
            "Access-Control-Allow-Origin":  "*",
            "Access-Control-Allow-Methods": "GET, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type",
        }

        if method == "OPTIONS":
            _send(writer, 204, {}, b"")
            return

        if path == "/health":
            body = json.dumps({"status": "ok", "total": len(threat_feed)}).encode()
            _send(writer, 200, {**cors, "Content-Type": "application/json"}, body)
            return

        if path.startswith("/events"):
            since = 0
            if "since=" in path:
                try:
                    since = int(path.split("since=")[1].split("&")[0])
                except ValueError:
                    pass
            payload = {"events": threat_feed[since:],
                       "total":  len(threat_feed),
                       "alerts": len(alert_feed)}
            body = json.dumps(payload, default=str).encode()
            _send(writer, 200, {**cors, "Content-Type": "application/json"}, body)
            return

        if path in ("/", "/dashboard.html"):
            dash = Path("dashboard.html")
            if dash.exists():
                _send(writer, 200, {**cors, "Content-Type": "text/html"}, dash.read_bytes())
            else:
                _send(writer, 200, {**cors, "Content-Type": "text/html"},
                      b"<h2>SENTINEL</h2><p>Place dashboard.html in /opt/sentinel/</p>")
            return

        _send(writer, 404, cors, b"Not found")

    except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError):
        pass
    except Exception as e:
        log.debug("API error: " + str(e))
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


def _send(writer, status, headers, body):
    reason = {200: "OK", 204: "No Content", 404: "Not Found"}.get(status, "OK")
    lines  = ["HTTP/1.1 " + str(status) + " " + reason,
              "Content-Length: " + str(len(body)),
              "Connection: close"]
    for k, v in headers.items():
        lines.append(k + ": " + v)
    lines += ["", ""]
    writer.write("\r\n".join(lines).encode() + body)


# Main

async def main():
    log.info("=" * 60)
    log.info("  SENTINEL Honeypot Starting")
    log.info("=" * 60)

    ssh_server  = await asyncio.start_server(handle_ssh,  "0.0.0.0", CONFIG["ports"]["ssh"])
    http_server = await asyncio.start_server(handle_http, "0.0.0.0", CONFIG["ports"]["http"])
    ftp_server  = await asyncio.start_server(handle_ftp,  "0.0.0.0", CONFIG["ports"]["ftp"])
    smtp_server = await asyncio.start_server(handle_smtp, "0.0.0.0", CONFIG["ports"]["smtp"])
    api_server  = await asyncio.start_server(handle_api,  "0.0.0.0", DASHBOARD_API_PORT)

    log.info("SSH  emulator -> port " + str(CONFIG["ports"]["ssh"]))
    log.info("HTTP emulator -> port " + str(CONFIG["ports"]["http"]))
    log.info("FTP  emulator -> port " + str(CONFIG["ports"]["ftp"]))
    log.info("SMTP emulator -> port " + str(CONFIG["ports"]["smtp"]))
    log.info("Dashboard API -> port " + str(DASHBOARD_API_PORT))
    log.info("Press Ctrl+C to stop.\n")

    asyncio.create_task(stats_reporter(interval=60))

    async with ssh_server, http_server, ftp_server, smtp_server, api_server:
        await asyncio.gather(
            ssh_server.serve_forever(),
            http_server.serve_forever(),
            ftp_server.serve_forever(),
            smtp_server.serve_forever(),
            api_server.serve_forever(),
        )


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        log.info("Honeypot stopped.")
