import asyncio
import json
import tempfile
import time
from pathlib import Path
import pandas as pd
from fastapi import FastAPI, File, Header, HTTPException, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from starlette.middleware.base import BaseHTTPMiddleware
import database
from alerts import make_alerts
from config import API_KEY, BASE_DIR, MAX_UPLOAD_MB
from detector import check_df, parse_log
from logging_config import setup_logging
from parsers import detect_format
logger = setup_logging()
app = FastAPI(title="Log Anomaly Detector")
SECURITY_HEADERS = {"Content-Security-Policy": "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net https://unpkg.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=(), microphone=(), geolocation=()"}
class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers[k] = v
        return response
app.add_middleware(SecurityHeadersMiddleware)
@app.exception_handler(Exception)
async def unhandled_error(request, exc):
    return JSONResponse(status_code=500, content={"detail": "Something went wrong."}, headers=SECURITY_HEADERS)
def _page(limit, offset, max_limit=100):
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 20
    try:
        offset = int(offset)
    except (TypeError, ValueError):
        offset = 0
    return max(1, min(limit, max_limit)), max(0, offset)
def safe_filename(name):
    raw = (name or "").strip()
    if not raw or len(raw) > 255 or "\x00" in raw or "/" in raw or "\\" in raw or ".." in raw:
        return None
    return raw
database.init_db()
clients = set()
_upload_times = {}
def require_api_key(x_api_key: str = Header(default="")):
    if API_KEY and x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Missing or wrong API key.")
async def broadcast(message):
    dead = []
    for ws in list(clients):
        try:
            await ws.send_text(json.dumps(message))
        except Exception:
            dead.append(ws)
    for ws in dead:
        clients.discard(ws)
@app.websocket("/ws")
async def live_feed(ws: WebSocket):
    if API_KEY:
        key = ws.headers.get("x-api-key", "") or ws.query_params.get("api_key", "")
        if key != API_KEY:
            await ws.close(code=1008)
            return
    await ws.accept()
    clients.add(ws)
    try:
        await ws.send_text(json.dumps({"type": "hello", "message": "Live feed connected."}))
        while True:
            await asyncio.sleep(30)
            await ws.send_text(json.dumps({"type": "heartbeat"}))
    except WebSocketDisconnect:
        clients.discard(ws)
def run_detector(path, filename):
    fmt, _ = detect_format(path)
    df = parse_log(path)
    if len(df) == 0:
        raise ValueError("No lines could be parsed.")
    noise_pairs = database.get_noise_pairs()
    df = check_df(df, noise_pairs=noise_pairs)
    bad = df[df["anomaly"]].copy()
    run_id = database.save_run(filename, fmt, len(df), len(bad), bad)
    incidents = database.build_incidents_for_run(run_id)
    alerts = make_alerts(df)
    return run_id, fmt, len(df), len(bad), alerts, len(incidents or [])
@app.get("/health")
def health():
    return {"status": "ok", "service": "log-anomaly-detector"}
@app.get("/favicon.ico")
def favicon():
    from fastapi.responses import Response
    return Response(status_code=204)
@app.get("/", response_class=HTMLResponse)
def home():
    html = (BASE_DIR / "static" / "index.html").read_text(encoding="utf-8")
    return html
ALLOWED_EXTS = {".log", ".txt", ".jsonl", ".json", ".csv"}
@app.post("/upload")
async def upload(request: Request, file: UploadFile = File(...), x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    client = request.client.host if request.client else "unknown"
    now = time.time()
    recent = [t for t in _upload_times.get(client, []) if now - t < 60]
    if len(recent) >= 10:
        raise HTTPException(status_code=429, detail="Too many uploads, wait a minute.")
    recent.append(now)
    _upload_times[client] = recent
    clean_name = safe_filename(file.filename)
    if clean_name is None:
        raise HTTPException(status_code=400, detail="Filename is not allowed.")
    logger.info(f"Upload started: {clean_name}")
    suffix = Path(clean_name).suffix.lower()
    if suffix not in ALLOWED_EXTS:
        raise HTTPException(status_code=400, detail=f"Please upload a log file, like access.log or HDFS_2k.log, not a {suffix or 'unknown'} file.")
    content = await file.read()
    if b"\x00" in content[:8192]:
        raise HTTPException(status_code=400, detail="File is not a text log file.")
    if len(content) > MAX_UPLOAD_MB * 1024 * 1024:
        raise HTTPException(status_code=413, detail=f"File is over {MAX_UPLOAD_MB} MB.")
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            tmp.write(content)
            tmp_path = tmp.name
        run_id, fmt, total, flagged, alerts, incident_count = run_detector(tmp_path, clean_name)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        if tmp_path:
            Path(tmp_path).unlink(missing_ok=True)
    await broadcast({"type": "new_run", "run_id": run_id, "filename": clean_name, "total": total, "flagged": flagged, "incidents": incident_count})
    return {"run_id": run_id, "format": fmt, "total": total, "flagged": flagged, "alerts": alerts, "incidents": incident_count}
@app.post("/retrain")
def retrain(x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    from retrain import retrain_model
    try:
        return retrain_model()
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
@app.get("/metrics")
def metrics(x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    totals = database.get_totals()
    text = f"# HELP logs_total Total log lines checked\n# TYPE logs_total counter\nlogs_total {totals['total']}\n"
    text += f"# HELP anomalies_total Total flagged lines\n# TYPE anomalies_total counter\nanomalies_total {totals['flagged']}\n"
    text += f"# HELP runs_total Total runs\n# TYPE runs_total counter\nruns_total {totals['runs']}\n"
    return PlainTextResponse(text)
@app.post("/feedback/{anomaly_id}")
def feedback(anomaly_id: int, verdict: str, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    if verdict not in ("real", "noise", "unsure"):
        raise HTTPException(status_code=400, detail="verdict must be real, noise, or unsure")
    try:
        database.save_feedback(anomaly_id, verdict)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"anomaly_id": anomaly_id, "verdict": verdict}
@app.get("/incidents")
def incidents(run_id: int = None, status: str = None, limit: int = 20, offset: int = 0, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    limit, offset = _page(limit, offset)
    return database.list_incidents(run_id=run_id, status=status, limit=limit, offset=offset)
@app.get("/incidents/{incident_id}")
def incident_detail(incident_id: int, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    result = database.get_incident(incident_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return result
@app.post("/incidents/{incident_id}/acknowledge")
def incident_acknowledge(incident_id: int, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    try:
        result = database.set_incident_status(incident_id, "acknowledged")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if result is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return result
@app.post("/incidents/{incident_id}/close")
def incident_close(incident_id: int, reason: str = "", payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    closing = str((payload or {}).get("reason", "") or reason or "").strip()
    if not closing:
        closing = str((payload or {}).get("closing_reason", "") or "").strip()
    closed_by = str((payload or {}).get("closed_by", "") or "").strip()
    try:
        result = database.set_incident_status(incident_id, "closed", closing, closed_by)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if result is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return result
def _triage_body(payload):
    payload = payload or {}
    return str(payload.get("status", "") or "").strip(), str(payload.get("closing_reason", "") or payload.get("reason", "") or "").strip(), str(payload.get("closed_by", "") or "").strip()
@app.get("/triage/summary")
def triage_summary(run_id: int = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    return database.triage_summary(run_id=run_id)
@app.get("/triage")
def triage(status: str = None, run_id: int = None, limit: int = 20, offset: int = 0, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    limit, offset = _page(limit, offset)
    if status is not None and status not in ("open", "acknowledged", "closed"):
        raise HTTPException(status_code=400, detail="Status must be open, acknowledged, or closed.")
    return database.list_triage(status=status, run_id=run_id, limit=limit, offset=offset)
@app.post("/anomalies/{anomaly_id}/status")
def anomaly_status(anomaly_id: int, payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    status, closing, closed_by = _triage_body(payload)
    try:
        result = database.set_anomaly_status(anomaly_id, status, closing, closed_by)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if result is None:
        raise HTTPException(status_code=404, detail="Anomaly not found.")
    return result
@app.post("/anomalies/bulk-status")
def anomalies_bulk_status(payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    status, closing, closed_by = _triage_body(payload)
    ids = (payload or {}).get("ids", []) or []
    try:
        updated = database.bulk_anomaly_status(ids, status, closing, closed_by)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"updated": len(updated), "anomalies": updated}
@app.post("/triage/bulk-acknowledge")
def triage_bulk_acknowledge(payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    ids = (payload or {}).get("ids", []) or []
    updated = database.bulk_anomaly_status(ids, "acknowledged")
    return {"updated": len(updated), "anomalies": updated}
@app.post("/triage/bulk-close")
def triage_bulk_close(payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    status, closing, closed_by = _triage_body(payload)
    ids = (payload or {}).get("ids", []) or []
    try:
        updated = database.bulk_anomaly_status(ids, "closed", closing, closed_by)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"updated": len(updated), "anomalies": updated}
@app.post("/incidents/bulk-acknowledge")
def incidents_bulk_acknowledge(payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    ids = (payload or {}).get("ids", []) or []
    updated = database.bulk_incident_status(ids, "acknowledged")
    return {"updated": len(updated), "incidents": updated}
@app.post("/incidents/bulk-close")
def incidents_bulk_close(payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    status, closing, closed_by = _triage_body(payload)
    ids = (payload or {}).get("ids", []) or []
    try:
        updated = database.bulk_incident_status(ids, "closed", closing, closed_by)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"updated": len(updated), "incidents": updated}
@app.post("/incidents/{incident_id}/ungroup")
def incident_ungroup(incident_id: int, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    if not database.delete_incident(incident_id):
        raise HTTPException(status_code=404, detail="Incident not found.")
    return {"incident_id": incident_id, "ungrouped": True}
@app.post("/runs/{run_id}/incidents")
def rebuild_incidents(run_id: int, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    groups = database.build_incidents_for_run(run_id)
    if groups is None:
        raise HTTPException(status_code=404, detail="Run not found.")
    return groups
@app.get("/runs/{run_id}/stats")
def run_stats(run_id: int, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    return database.get_stats(run_id)
@app.get("/runs")
def runs(limit: int = 20, offset: int = 0, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    limit, offset = _page(limit, offset)
    return database.list_runs(limit=limit, offset=offset)
@app.get("/runs/{run_id}")
def run_detail(run_id: int, limit: int = 1000, offset: int = 0, x_api_key: str = Header(default="")):
    require_api_key(x_api_key)
    limit, offset = _page(limit, offset, 1000)
    result = database.get_run(run_id, limit=limit, offset=offset)
    if result is None:
        raise HTTPException(status_code=404, detail="Run not found.")
    return result
