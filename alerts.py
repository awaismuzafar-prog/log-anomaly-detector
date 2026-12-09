import http.client
import ipaddress
import json
import logging
import socket
import ssl
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse
from config import BASE_DIR, WEBHOOK_ALLOWED_HOSTS, WEBHOOK_URL
logger = logging.getLogger("log-anomaly-detector")
SEEN_FILE = BASE_DIR / "alerts_seen.json"
def _load_seen():
    if not SEEN_FILE.exists():
        return {}
    try:
        data = json.loads(SEEN_FILE.read_text(encoding="utf-8"))
        now = datetime.now()
        kept = {}
        for k, v in data.items():
            try:
                when = datetime.fromisoformat(v)
            except (TypeError, ValueError):
                continue
            if now - when < timedelta(hours=1):
                kept[k] = v
        return kept
    except Exception as exc:
        logger.warning(f"Could not read alerts_seen.json: {exc}")
        return {}
def _save_seen(seen):
    now = datetime.now()
    pruned = {}
    for k, v in seen.items():
        try:
            when = datetime.fromisoformat(v)
        except (TypeError, ValueError):
            continue
        if now - when < timedelta(hours=1):
            pruned[k] = v
    try:
        SEEN_FILE.write_text(json.dumps(pruned), encoding="utf-8")
    except Exception as exc:
        logger.warning(f"Could not save alerts_seen.json: {exc}")
_seen = _load_seen()
def dedup_key(rule, ip):
    return f"{rule}|{ip}"
def should_alert(rule, ip, now=None):
    now = now or datetime.now()
    key = dedup_key(rule, ip)
    last = _seen.get(key)
    if last and now - datetime.fromisoformat(last) < timedelta(hours=1):
        return False
    _seen[key] = now.isoformat()
    _save_seen(_seen)
    return True
def webhook_allowed(url):
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    if parsed.scheme != "https":
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if WEBHOOK_ALLOWED_HOSTS and host not in WEBHOOK_ALLOWED_HOSTS:
        return False
    try:
        addr = ipaddress.ip_address(host)
        return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except Exception:
        return False
    for info in infos:
        ip = info[4][0]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
            return False
    return True
def _resolve_webhook(url):
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = path + "?" + parsed.query
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    ips = []
    for info in infos:
        ip = info[4][0]
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
            return None
        if ip not in ips:
            ips.append(ip)
    if not ips:
        return None
    return host, ips[0], port, path
def send_webhook(text):
    url = WEBHOOK_URL
    if not url:
        return False
    if not WEBHOOK_ALLOWED_HOSTS:
        logger.warning("Webhook blocked: WEBHOOK_ALLOWED_HOSTS is not set, an allowlist is required.")
        return False
    if not webhook_allowed(url):
        logger.warning("Webhook blocked: host not allowed or not a public https address.")
        return False
    resolved = _resolve_webhook(url)
    if resolved is None:
        logger.warning("Webhook blocked: host did not resolve to a public IP.")
        return False
    host, ip, port, path = resolved
    try:
        context = ssl.create_default_context()
        conn = http.client.HTTPSConnection(ip, port, timeout=5, context=context, server_hostname=host)
        body = json.dumps({"text": text})
        conn.request("POST", path, body=body, headers={"Host": host, "Content-Type": "application/json", "Content-Length": str(len(body))})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        return 200 <= resp.status < 300
    except Exception as exc:
        logger.warning(f"Webhook failed: {exc}")
        return False
def make_alerts(df):
    alerts = []
    bad = df[df["sec_flag"] | df["anomaly"]]
    for _, row in bad.iterrows():
        rule = row.get("sec_rule", "") or "anomaly"
        severity = row.get("sec_severity", "") or "medium"
        ip = str(row.get("ip", ""))
        if not should_alert(rule, ip):
            continue
        text = f"[{severity}] {rule} from {ip}: {row.get('reason', '')}"
        sent = send_webhook(text)
        if not sent:
            continue
        alerts.append({"rule": rule, "ip": ip, "severity": severity, "text": text, "webhook_sent": sent})
    return alerts
