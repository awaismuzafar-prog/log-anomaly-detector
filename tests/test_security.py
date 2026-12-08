import pathlib
import pytest
import alerts
import backend
from fastapi.testclient import TestClient
KEY = {"X-API-Key": "testkey123"}
XSS_LOG = b'192.168.1.10 - - [07/Dec/2026:09:09:30 +0000] "GET /admin/<script>alert(1)</script> HTTP/1.1" 404 1234\n'
@pytest.fixture
def client():
    backend._upload_times.clear()
    old_key = backend.API_KEY
    backend.API_KEY = "testkey123"
    yield TestClient(app := backend.app, raise_server_exceptions=False)
    backend.API_KEY = old_key
    backend._upload_times.clear()
def test_headers_present(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert "content-security-policy" in r.headers
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["referrer-policy"] == "no-referrer"
def test_read_endpoints_need_key(client):
    for path in ["/runs", "/metrics", "/incidents", "/triage", "/triage/summary", "/runs/1", "/runs/1/stats"]:
        assert client.get(path).status_code == 401
        assert client.get(path, headers=KEY).status_code in (200, 404)
def test_api_key_in_query_or_body_rejected(client):
    before = set(pathlib.Path("models").glob("model_*.joblib")) | set(pathlib.Path("models").glob("model_*.json"))
    try:
        assert client.post("/retrain?api_key=testkey123").status_code == 401
        assert client.post("/retrain", json={"api_key": "testkey123"}).status_code == 401
        assert client.post("/retrain", headers=KEY).status_code == 200
    finally:
        after = set(pathlib.Path("models").glob("model_*.joblib")) | set(pathlib.Path("models").glob("model_*.json"))
        for path in after - before:
            path.unlink()
def test_sql_injection_ids(client):
    assert client.get("/runs/1%20OR%201=1", headers=KEY).status_code == 422
    assert client.get("/runs/999999", headers=KEY).status_code == 404
    assert client.get("/incidents/999999", headers=KEY).status_code == 404
    assert client.get("/runs/999998", headers=KEY).status_code == 404
    assert b"Traceback" not in client.get("/runs/1%20OR%201=1", headers=KEY).content
def test_xss_stored_but_not_html(client):
    r = client.post("/upload", files={"file": ("xss.log", XSS_LOG)}, headers=KEY)
    assert r.status_code == 200
    run_id = r.json()["run_id"]
    detail = client.get(f"/runs/{run_id}", headers=KEY)
    assert detail.status_code == 200
    assert "application/json" in detail.headers["content-type"]
    assert "<script>alert(1)</script>" in detail.text
    assert "<script>" not in detail.headers["content-type"]
def test_path_traversal_filenames(client):
    for name in ["../../etc/passwd", "..\\..\\secret.txt", "/etc/passwd", "..%2f..%2fsecret.log"]:
        r = client.post("/upload", files={"file": (name, XSS_LOG)}, headers=KEY)
        assert r.status_code == 400
def test_upload_bypass_extensions(client):
    for name, body in [("photo.jpg", b"fake"), ("evil.exe", b"MZ"), ("shell.php", b"<?php"), ("page.html", b"<html>"), ("noext", b"hello"), ("access.log.jpg", b"hello")]:
        r = client.post("/upload", files={"file": (name, body)}, headers=KEY)
        assert r.status_code == 400
def test_empty_and_binary_files_rejected(client):
    assert client.post("/upload", files={"file": ("empty.log", b"")}, headers=KEY).status_code == 400
    assert client.post("/upload", files={"file": ("bin.log", bytes(range(256)) * 4)}, headers=KEY).status_code == 400
def test_oversize_rejected(client):
    old = backend.MAX_UPLOAD_MB
    backend.MAX_UPLOAD_MB = 0
    try:
        r = client.post("/upload", files={"file": ("big.log", b"x" * 100)}, headers=KEY)
        assert r.status_code == 413
    finally:
        backend.MAX_UPLOAD_MB = old
def test_rate_limit_eleventh_upload(client):
    data = open("sample_logs/access.log", "rb").read()
    codes = []
    for _ in range(11):
        r = client.post("/upload", files={"file": ("access.log", data)}, headers=KEY)
        codes.append(r.status_code)
    assert codes[:10] == [200] * 10
    assert codes[10] == 429
def test_webhook_ssrf_blocked():
    assert alerts.webhook_allowed("http://127.0.0.1:8000/health") is False
    assert alerts.webhook_allowed("https://169.254.169.254/latest/meta-data/") is False
    assert alerts.webhook_allowed("http://10.0.0.5/hook") is False
    assert alerts.webhook_allowed("https://192.168.1.1/hook") is False
    assert alerts.webhook_allowed("http://8.8.8.8/hook") is False
    assert alerts.webhook_allowed("https://8.8.8.8/hook") is True
def test_webhook_send_to_private_ip_blocked(monkeypatch):
    monkeypatch.setattr(alerts, "WEBHOOK_URL", "http://127.0.0.1:8000/health")
    assert alerts.send_webhook("test") is False
def test_bad_json_no_traceback(client):
    r = client.post("/anomalies/1/status", content=b"{bad json", headers={**KEY, "Content-Type": "application/json"})
    assert r.status_code == 422
    assert b"Traceback" not in r.content
def test_malformed_log_lines_do_not_crash(client):
    body = b"not a log line\nstill not one\n"
    r = client.post("/upload", files={"file": ("bad.log", body)}, headers=KEY)
    assert r.status_code == 400
    assert b"Traceback" not in r.content
def test_websocket_needs_key():
    with TestClient(backend.app, raise_server_exceptions=False) as c:
        old = backend.API_KEY
        backend.API_KEY = "testkey123"
        try:
            with pytest.raises(Exception):
                with c.websocket_connect("/ws"):
                    pass
        finally:
            backend.API_KEY = old
def test_env_example_has_no_default_password():
    text = pathlib.Path(".env.example").read_text(encoding="utf-8")
    assert "POSTGRES_PASSWORD=logdetector" not in text
    assert "change-me" in text
