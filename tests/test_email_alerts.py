import email_alerts
from fastapi.testclient import TestClient
import backend
from backend import app
client = TestClient(app)
client.headers.update({"X-API-Key": backend.API_KEY})
def test_send_returns_false_when_unconfigured():
    assert email_alerts.smtp_configured() is False
    assert email_alerts.send_email_alert("subject", "body") is False
def test_send_uses_smtp(monkeypatch):
    sent = {}
    class FakeSMTP:
        def __init__(self, host, port, timeout=10):
            sent["host"] = host
            sent["port"] = port
        def starttls(self):
            sent["tls"] = True
        def login(self, user, password):
            sent["user"] = user
        def send_message(self, message):
            sent["subject"] = message["Subject"]
            sent["to"] = message["To"]
        def quit(self):
            sent["quit"] = True
    monkeypatch.setattr(email_alerts, "SMTP_HOST", "smtp.example.com")
    monkeypatch.setattr(email_alerts, "SMTP_FROM", "alerts@example.com")
    monkeypatch.setattr(email_alerts, "ALERT_EMAIL_TO", "admin@example.com")
    monkeypatch.setattr(email_alerts, "SMTP_USER", "user@example.com")
    monkeypatch.setattr(email_alerts, "SMTP_PASSWORD", "secret")
    monkeypatch.setattr(email_alerts.smtplib, "SMTP", FakeSMTP)
    assert email_alerts.send_email_alert("High severity incident", "details") is True
    assert sent["host"] == "smtp.example.com"
    assert sent["tls"] is True
    assert sent["subject"] == "High severity incident"
    assert sent["to"] == "admin@example.com"
def test_test_email_endpoint_unconfigured():
    r = client.post("/alerts/test-email")
    assert r.status_code == 200
    assert r.json()["configured"] is False
    assert r.json()["sent"] is False
def test_upload_reports_emails_sent():
    with open("sample_logs/access.log", "rb") as f:
        r = client.post("/upload", files={"file": ("access.log", f)})
    assert r.status_code == 200
    assert r.json()["emails_sent"] == 0
