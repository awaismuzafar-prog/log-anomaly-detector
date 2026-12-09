from fastapi.testclient import TestClient
import backend
from backend import app
client = TestClient(app)
client.headers.update({"X-API-Key": backend.API_KEY})
def _upload():
    with open("sample_logs/access.log", "rb") as f:
        data = client.post("/upload", files={"file": ("access.log", f)}).json()
    return data
def test_triage_status_and_closing_reason():
    data = _upload()
    run_id = data["run_id"]
    assert data["flagged"] == 65
    summary = client.get(f"/triage/summary?run_id={run_id}").json()
    assert summary["anomalies"]["all"] == 65
    assert summary["anomalies"]["open"] == 65
    assert summary["closing_reasons"] == ["True positive", "Benign true positive", "False positive", "Needs more data"]
    items = client.get(f"/triage?run_id={run_id}&status=open&limit=100").json()
    assert len(items) == 65
    first = items[0]
    assert first["triage_status"] == "open"
    ack = client.post(f"/anomalies/{first['id']}/status", json={"status": "acknowledged"})
    assert ack.status_code == 200
    assert ack.json()["triage_status"] == "acknowledged"
    second = items[1]
    bad = client.post(f"/anomalies/{second['id']}/status", json={"status": "closed"})
    assert bad.status_code == 400
    wrong = client.post(f"/anomalies/{second['id']}/status", json={"status": "closed", "closing_reason": "Fixed it"})
    assert wrong.status_code == 400
    closed = client.post(f"/anomalies/{second['id']}/status", json={"status": "closed", "closing_reason": "False positive", "closed_by": "Awais"})
    assert closed.status_code == 200
    assert closed.json()["triage_status"] == "closed"
    assert closed.json()["closing_reason"] == "False positive"
    assert closed.json()["closed_by"] == "Awais"
    assert closed.json()["closed_at"] != ""
    summary = client.get(f"/triage/summary?run_id={run_id}").json()
    assert summary["anomalies"]["open"] == 63
    assert summary["anomalies"]["acknowledged"] == 1
    assert summary["anomalies"]["closed"] == 1
    closed_list = client.get(f"/triage?run_id={run_id}&status=closed&limit=100").json()
    assert len(closed_list) == 1
    assert closed_list[0]["id"] == second["id"]
    missing = client.post("/anomalies/999999/status", json={"status": "acknowledged"})
    assert missing.status_code == 404
def test_triage_bulk_acknowledge_and_close():
    data = _upload()
    run_id = data["run_id"]
    items = client.get(f"/triage?run_id={run_id}&status=open&limit=100").json()
    ids = [a["id"] for a in items[:3]]
    ack = client.post("/triage/bulk-acknowledge", json={"ids": ids})
    assert ack.status_code == 200
    assert ack.json()["updated"] == 3
    close_ids = [a["id"] for a in items[3:5]]
    bad = client.post("/triage/bulk-close", json={"ids": close_ids})
    assert bad.status_code == 400
    closed = client.post("/triage/bulk-close", json={"ids": close_ids, "closing_reason": "True positive", "closed_by": "Awais"})
    assert closed.status_code == 200
    assert closed.json()["updated"] == 2
    summary = client.get(f"/triage/summary?run_id={run_id}").json()
    assert summary["anomalies"]["open"] == 60
    assert summary["anomalies"]["acknowledged"] == 3
    assert summary["anomalies"]["closed"] == 2
    assert summary["incidents"]["all"] == 35
    assert summary["incidents"]["open"] == 35
def test_incident_close_needs_allowed_reason():
    data = _upload()
    run_id = data["run_id"]
    incidents = client.get(f"/incidents?run_id={run_id}&limit=100").json()
    first = incidents[0]
    bad = client.post(f"/incidents/{first['id']}/close", json={"reason": "Fixed it"})
    assert bad.status_code == 400
    closed = client.post(f"/incidents/{first['id']}/close", json={"reason": "Needs more data", "closed_by": "Awais"})
    assert closed.status_code == 200
    assert closed.json()["status"] == "closed"
    assert closed.json()["closing_reason"] == "Needs more data"
    assert closed.json()["closed_by"] == "Awais"
    assert closed.json()["closed_at"] != ""
