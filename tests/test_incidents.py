from fastapi.testclient import TestClient
import backend
from backend import app
from incidents import group_incidents
client = TestClient(app)
client.headers.update({"X-API-Key": backend.API_KEY})
def row(ip, time, path="/login", status=401, rule="brute-force T1110.001"):
    return {"id": 1, "ip": ip, "time": time, "path": path, "status": status, "reason": rule + ": 5 failed logins", "template": "/login 401", "sec_rule": rule}
def test_group_incidents_60_minute_window():
    rows = [row("203.0.113.99", "07/Dec/2026:09:00:00 +0000"), row("203.0.113.99", "07/Dec/2026:09:30:00 +0000"), row("203.0.113.99", "07/Dec/2026:10:30:00 +0000")]
    groups = group_incidents(rows)
    assert len(groups) == 2
    assert [g["count"] for g in groups] == [2, 1]
    assert groups[0]["first_seen"] == "07/Dec/2026:09:00:00 +0000"
    assert groups[0]["last_seen"] == "07/Dec/2026:09:30:00 +0000"
def test_group_incidents_separate_ip():
    rows = [row("203.0.113.99", "07/Dec/2026:09:00:00 +0000"), row("198.51.100.7", "07/Dec/2026:09:05:00 +0000")]
    groups = group_incidents(rows)
    assert len(groups) == 2
    assert {g["ip"] for g in groups} == {"203.0.113.99", "198.51.100.7"}
def test_incidents_api_for_access_log():
    with open("sample_logs/access.log", "rb") as f:
        upload = client.post("/upload", files={"file": ("access.log", f)}).json()
    run_id = upload["run_id"]
    assert upload["flagged"] == 65
    assert upload["incidents"] == 35
    incidents = client.get(f"/incidents?run_id={run_id}&limit=100").json()
    assert len(incidents) == 35
    assert sum(i["count"] for i in incidents) == 65
    first = incidents[0]
    assert first["status"] == "open"
    detail = client.get(f"/incidents/{first['id']}").json()
    assert len(detail["anomalies"]) == first["count"]
    assert detail["representative"] is not None
    ack = client.post(f"/incidents/{first['id']}/acknowledge")
    assert ack.status_code == 200
    assert ack.json()["status"] == "acknowledged"
    bad_close = client.post(f"/incidents/{first['id']}/close", json={})
    assert bad_close.status_code == 400
    closed = client.post(f"/incidents/{first['id']}/close", json={"reason": "False positive"})
    assert closed.status_code == 200
    assert closed.json()["status"] == "closed"
    assert closed.json()["closing_reason"] == "False positive"
    missing = client.get("/incidents/999999")
    assert missing.status_code == 404
def test_incident_ungroup():
    with open("sample_logs/access.log", "rb") as f:
        run_id = client.post("/upload", files={"file": ("access.log", f)}).json()["run_id"]
    incidents = client.get(f"/incidents?run_id={run_id}&limit=100").json()
    target = incidents[0]["id"]
    removed = incidents[0]["count"]
    result = client.post(f"/incidents/{target}/ungroup")
    assert result.status_code == 200
    assert result.json()["ungrouped"] is True
    assert client.get(f"/incidents/{target}").status_code == 404
    remaining = client.get(f"/incidents?run_id={run_id}&limit=100").json()
    assert len(remaining) == 34
    assert sum(i["count"] for i in remaining) == 65 - removed
