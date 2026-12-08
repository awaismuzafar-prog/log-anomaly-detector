from fastapi.testclient import TestClient
\
from backend import app
\
client = TestClient(app)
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
