import ipaddress
import json
import logging
import socket
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse
import requests
from config import BASE_DIR, WEBHOOK_ALLOWED_HOSTS, WEBHOOK_URL
logger = logging.getLogger("log-anomaly-detector")
SEEN_FILE = BASE_DIR / "alerts_seen.json"
def _load_seen():
    if not SEEN_FILE.exists():
        return {}
    try:
        data = json.loads(SEEN_FILE.read_text(encoding="utf-8"))
        now = datetime.now()
        return {k: v for k, v in data.items() if now - datetime.fromisoformat(v) < timedelta(hours=1)}
    except Exception as exc:
        logger.warning(f"Could not read alerts_seen.json: {exc}")
        return {}
def _save_seen(seen):
    try:
        SEEN_FILE.write_text(json.dumps(seen), encoding="utf-8")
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
def send_webhook(text):
    url = WEBHOOK_URL
    if not url:
        return False
    if not webhook_allowed(url):
        logger.warning("Webhook blocked: host not allowed or not a public https address.")
        return False
    try:
        resp = requests.post(url, json={"text": text}, timeout=5, allow_redirects=False)
        resp.raise_for_status()
        return True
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
        alerts.append({"rule": rule, "ip": ip, "severity": severity, "text": text, "webhook_sent": sent})
    return alerts
