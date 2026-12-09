from fastapi.testclient import TestClient
import backend
from backend import app
client = TestClient(app)
client.headers.update({"X-API-Key": backend.API_KEY})
def test_save_and_list_search():
    r = client.post("/searches", json={"name": "brute force", "query": "203.0.113.99", "severity": "high", "triage_status": "open"})
    assert r.status_code == 200
    saved = r.json()
    assert saved["name"] == "brute force"
    assert saved["query"] == "203.0.113.99"
    assert saved["severity"] == "high"
    r = client.get("/searches")
    assert r.status_code == 200
    assert any(s["id"] == saved["id"] for s in r.json())
def test_get_saved_search():
    saved = client.post("/searches", json={"name": "admin paths", "query": "admin", "from_time": "2026-12-07T09:00", "to_time": "2026-12-07T12:00"}).json()
    r = client.get(f"/searches/{saved['id']}")
    assert r.status_code == 200
    assert r.json()["from_time"] == "2026-12-07T09:00"
    assert r.json()["to_time"] == "2026-12-07T12:00"
def test_delete_saved_search():
    saved = client.post("/searches", json={"name": "to delete", "query": "x"}).json()
    r = client.delete(f"/searches/{saved['id']}")
    assert r.status_code == 200
    assert r.json()["deleted"] is True
    assert client.get(f"/searches/{saved['id']}").status_code == 404
def test_delete_missing_search():
    assert client.delete("/searches/999999").status_code == 404
def test_save_search_needs_name():
    r = client.post("/searches", json={"name": "", "query": "x"})
    assert r.status_code == 400
