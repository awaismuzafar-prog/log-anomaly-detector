from fastapi.testclient import TestClient
import backend
from backend import app
client = TestClient(app)
client.headers.update({"X-API-Key": backend.API_KEY})
def _upload():
    with open("sample_logs/access.log", "rb") as f:
        return client.post("/upload", files={"file": ("access.log", f)}).json()
def test_settings_defaults():
    r = client.get("/settings")
    assert r.status_code == 200
    assert r.json()["contamination"] == 0.05
    assert r.json()["big_size"] == 500000
    assert r.json()["retention_days"] == 30
def test_settings_save_and_use():
    r = client.post("/settings", json={"contamination": 0.1, "big_size": 1000})
    assert r.status_code == 200
    assert r.json()["contamination"] == 0.1
    assert r.json()["big_size"] == 1000
    result = _upload()
    assert result["total"] == 1000
    assert result["flagged"] > 65
    r = client.post("/settings", json={"contamination": 0.05, "big_size": 500000})
    assert r.status_code == 200
    result = _upload()
    assert result["flagged"] == 65
def test_settings_reject_bad_values():
    assert client.post("/settings", json={"contamination": 0.9}).status_code == 400
    assert client.post("/settings", json={"contamination": 0}).status_code == 400
    assert client.post("/settings", json={"big_size": -5}).status_code == 400
    assert client.post("/settings", json={"retention_days": 400}).status_code == 400
def test_time_range_filter():
    run_id = _upload()["run_id"]
    full = client.get(f"/runs/{run_id}?limit=1000&offset=0").json()
    assert len(full["anomalies"]) == 65
    morning = client.get(f"/runs/{run_id}?limit=1000&offset=0&from_time=2026-12-07T09:00&to_time=2026-12-07T12:00").json()
    assert 0 < len(morning["anomalies"]) < 65
    evening = client.get(f"/runs/{run_id}?limit=1000&offset=0&from_time=2026-12-07T16:00&to_time=2026-12-07T18:00").json()
    assert 0 < len(evening["anomalies"]) < 65
    assert len(morning["anomalies"]) + len(evening["anomalies"]) <= 65
def test_time_range_on_triage():
    run_id = _upload()["run_id"]
    r = client.get(f"/triage?run_id={run_id}&limit=1000&offset=0&from_time=2026-12-07T09:00&to_time=2026-12-07T12:00")
    assert r.status_code == 200
    assert 0 < len(r.json()) < 65
def test_retention_cleanup():
    import database
    run_id = _upload()["run_id"]
    database.set_setting("retention_days", 30)
    old = client.post("/maintenance/cleanup", json={"days": 0})
    assert old.status_code == 400
    result = client.post("/maintenance/cleanup", json={"days": 36500})
    assert result.status_code == 200
    assert result.json()["runs"] == 0
    import sqlite3
    conn = sqlite3.connect(database.DB_PATH)
    conn.execute("UPDATE runs SET created_at = '2020-01-01T00:00:00' WHERE id = ?", (run_id,))
    conn.commit()
    conn.close()
    result = client.post("/maintenance/cleanup", json={"days": 30})
    assert result.status_code == 200
    assert result.json()["runs"] == 1
    assert result.json()["anomalies"] == 65
    assert client.get(f"/runs/{run_id}").status_code == 404
