import logging
import smtplib
from email.message import EmailMessage
from alerts import should_alert
from config import ALERT_EMAIL_TO, SMTP_FROM, SMTP_HOST, SMTP_PASSWORD, SMTP_PORT, SMTP_USER, SMTP_USE_TLS
logger = logging.getLogger("log-anomaly-detector")
HIGH_SEVERITIES = ("high", "critical")
def _clean_header(value):
    return str(value or "").replace("\n", " ").replace("\r", " ").strip()
def smtp_configured():
    return bool(SMTP_HOST and SMTP_FROM and ALERT_EMAIL_TO)
def send_email_alert(subject, body):
    if not smtp_configured():
        return False
    message = EmailMessage()
    message["Subject"] = _clean_header(subject)
    message["From"] = SMTP_FROM
    message["To"] = ALERT_EMAIL_TO
    message.set_content(body)
    server = None
    try:
        server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10)
        if SMTP_USE_TLS:
            server.starttls()
        if SMTP_USER:
            server.login(SMTP_USER, SMTP_PASSWORD)
        server.send_message(message)
        return True
    except Exception as exc:
        logger.warning(f"Email alert failed: {exc}")
        return False
    finally:
        if server is not None:
            try:
                server.quit()
            except Exception:
                pass
def send_high_severity_incident_emails(run_id, incidents):
    import database
    sent = 0
    for incident in incidents or []:
        incident_id = incident.get("id")
        detail = database.get_incident(incident_id) if incident_id else None
        members = (detail or {}).get("anomalies", []) or []
        if not any(str(m.get("severity", "")) in HIGH_SEVERITIES for m in members):
            continue
        if not should_alert("email-incident", str(incident_id)):
            continue
        rule = _clean_header(incident.get("rule", "anomaly"))
        ip = _clean_header(incident.get("ip", ""))
        subject = f"[Log Anomaly Detector] High severity incident: {rule} from {ip}"
        lines = [f"Incident {incident_id} in run {run_id}.", f"Rule: {rule}", f"IP: {ip}", f"Count: {incident.get('count', 0)}", f"First seen: {incident.get('first_seen', '')}", f"Last seen: {incident.get('last_seen', '')}", "", "Flagged lines:"]
        for member in members[:10]:
            lines.append(f"{member.get('ip', '')} {member.get('path', '')} {member.get('status', '')} {member.get('reason', '')}")
        if send_email_alert(subject, "\n".join(lines)):
            sent += 1
    return sent
