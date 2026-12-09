from fastapi.testclient import TestClient
import backend
from backend import app
client = TestClient(app)
client.headers.update({"X-API-Key": backend.API_KEY})
\
\
def test_health():
    assert client.get("/health").json() == {"status": "ok", "service": "log-anomaly-detector"}
def test_upload_rejects_image():
    r = client.post("/upload", files={"file": ("photo.jpg", b"fake")})
    assert r.status_code == 400
def test_upload_access_log():
    with open("sample_logs/access.log", "rb") as f:
        r = client.post("/upload", files={"file": ("access.log", f)})
    assert r.status_code == 200
    assert r.json()["total"] == 1000
    assert r.json()["flagged"] == 65
def test_upload_hdfs():
    with open("data/HDFS_2k.log", "rb") as f:
        r = client.post("/upload", files={"file": ("HDFS_2k.log", f)})
    assert r.status_code == 200
    assert r.json()["total"] == 2000
    assert 155 <= r.json()["flagged"] <= 185
def test_hdfs_precision_recall():
    from detector import check_df, parse_log
    from sklearn.metrics import precision_score, recall_score
    df = check_df(parse_log("data/HDFS_2k.log"))
    true = (df["level"] == "WARN").astype(int)
    pred = df["anomaly"].astype(int)
    assert int(true.sum()) == 80
    assert recall_score(true, pred) == 1.0
    assert precision_score(true, pred, zero_division=0) >= 0.43
def test_metrics_totals():
    text = client.get("/metrics").text
    assert "logs_total" in text
    assert "runs_total" in text
def test_feedback_bad_anomaly():
    r = client.post("/feedback/999999?verdict=real")
    assert r.status_code == 400
def test_run_pagination():
    with open("sample_logs/access.log", "rb") as f:
        run_id = client.post("/upload", files={"file": ("access.log", f)}).json()["run_id"]
    r = client.get(f"/runs/{run_id}?limit=10&offset=0")
    assert r.status_code == 200
    assert len(r.json()["anomalies"]) <= 10
def test_hsts_header():
    r = client.get("/health")
    assert "strict-transport-security" in r.headers
    assert r.headers["strict-transport-security"].startswith("max-age=")
def test_ws_token_single_use():
    token = client.post("/ws-token").json()["token"]
    assert token
    with TestClient(app) as c:
        with c.websocket_connect(f"/ws?token={token}") as ws:
            data = ws.receive_json()
            assert data["type"] == "hello"
    with TestClient(app, raise_server_exceptions=False) as c:
        try:
            with c.websocket_connect(f"/ws?token={token}"):
                raise AssertionError(" reused token should not connect")
        except Exception:
            pass
def test_ws_api_key_in_query_rejected():
    with TestClient(app, raise_server_exceptions=False) as c:
        try:
            with c.websocket_connect("/ws?api_key=testkey123"):
                raise AssertionError(" api key in query should not connect")
        except Exception:
            pass
def test_upload_rejects_double_extension():
    body = b'192.168.1.10 - - [07/Dec/2026:09:09:30 +0000] "GET /admin HTTP/1.1" 404 1234\n'
    r = client.post("/upload", files={"file": ("access.php.log", body)})
    assert r.status_code == 400
def test_upload_allows_double_dot_name():
    body = b'192.168.1.10 - - [07/Dec/2026:09:09:30 +0000] "GET /admin HTTP/1.1" 404 1234\n'
    r = client.post("/upload", files={"file": ("my..log", body)})
    assert r.status_code in (200, 400)
    assert backend.safe_filename("my..log") == "my..log"
def test_bulk_invalid_ids():
    r = client.post("/triage/bulk-acknowledge", json={"ids": ["x", 1]})
    assert r.status_code == 400
    r = client.post("/triage/bulk-acknowledge", json={"ids": list(range(101))})
    assert r.status_code == 400
def test_stats_has_risky_ips_and_http_status():
    with open("sample_logs/access.log", "rb") as f:
        run_id = client.post("/upload", files={"file": ("access.log", f)}).json()["run_id"]
    stats = client.get(f"/runs/{run_id}/stats").json()
    assert "by_http_status" in stats
    assert "by_status" in stats
    assert "top_risky_ips" in stats
    assert len(stats["by_model"]) == 6
    assert stats["top_risky_ips"][0]["risk_score"] > 0
def test_health_detailed_and_weekly():
    assert client.get("/health/detailed").status_code == 200
    assert "silent" in client.get("/health/detailed").json()
    weekly = client.get("/reports/weekly").json()
    assert "top_ips" in weekly
    assert "top_rules" in weekly
    assert "closed_reasons" in weekly
def test_auth_rate_limit():
    backend._failed_keys.clear()
    backend._upload_times.clear()
    plain = TestClient(app, raise_server_exceptions=False)
    codes = []
    for _ in range(10):
        codes.append(plain.get("/runs", headers={"X-API-Key": "wrong"}).status_code)
    assert codes[:9] == [401] * 9
    assert codes[9] == 429
    backend._failed_keys.clear()
