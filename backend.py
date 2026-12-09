import asyncio
import hmac
import json
import os
import secrets
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pandas as pd
from fastapi import FastAPI, File, Header, HTTPException, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from starlette.middleware.base import BaseHTTPMiddleware
import database
from alerts import make_alerts
from config import API_KEY, BASE_DIR, MAX_UPLOAD_MB
from detector import check_df, parse_log
from email_alerts import send_high_severity_incident_emails, smtp_configured, send_email_alert
from logging_config import setup_logging
from parsers import detect_format
logger = setup_logging()
if not API_KEY and os.getenv("ALLOW_NO_API_KEY") != "1":
    raise RuntimeError("API_KEY is not set. Set API_KEY in .env, or set ALLOW_NO_API_KEY=1 for a local demo only.")
if not API_KEY:
    logger.warning("WARNING: API key auth is off. ALLOW_NO_API_KEY=1 is set. Do not use this in production.")
app = FastAPI(title="Log Anomaly Detector")
SECURITY_HEADERS = {"Content-Security-Policy": "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net https://unpkg.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=(), microphone=(), geolocation=()", "Strict-Transport-Security": "max-age=63072000; includeSubDomains"}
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
    if not raw or len(raw) > 255 or "\x00" in raw or "/" in raw or "\\" in raw:
        return None
    parts = raw.replace("\\", "/").split("/")
    if ".." in parts:
        return None
    return raw
def _client_ip(request):
    if request is None:
        return "unknown"
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip() or "unknown"
    if request.client:
        return request.client.host or "unknown"
    return "unknown"
_failed_keys = {}
def _prune_failed(ip, now):
    recent = [t for t in _failed_keys.get(ip, []) if now - t < 300]
    if recent:
        _failed_keys[ip] = recent
    else:
        _failed_keys.pop(ip, None)
    return recent
def require_api_key(x_api_key: str = Header(default=""), request: Request = None):
    if not API_KEY:
        return
    ip = _client_ip(request)
    now = time.time()
    if hmac.compare_digest(x_api_key or "", API_KEY):
        _failed_keys.pop(ip, None)
        return
    recent = _prune_failed(ip, now)
    recent.append(now)
    _failed_keys[ip] = recent
    if len(recent) >= 10:
        raise HTTPException(status_code=429, detail="Too many wrong API keys, try again later.")
    raise HTTPException(status_code=401, detail="Missing or wrong API key.")
database.init_db()
clients = set()
_upload_times = {}
_ws_tokens = {}
def _issue_ws_token():
    now = time.time()
    for token, expiry in list(_ws_tokens.items()):
        if expiry <= now:
            _ws_tokens.pop(token, None)
    token = secrets.token_urlsafe(32)
    _ws_tokens[token] = now + 60
    return token
def _consume_ws_token(token):
    now = time.time()
    expiry = _ws_tokens.pop(token, None)
    return expiry is not None and expiry > now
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
        header_key = ws.headers.get("x-api-key", "")
        if header_key and hmac.compare_digest(header_key, API_KEY):
            pass
        else:
            token = ws.query_params.get("token", "")
            if not token or not _consume_ws_token(token):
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
    emails_sent = 0
    try:
        emails_sent = send_high_severity_incident_emails(run_id, incidents)
    except Exception as exc:
        logger.warning(f"Email alerts failed: {exc}")
    try:
        retention = database.get_model_settings()["retention_days"]
        if retention:
            database.delete_old_runs(retention)
    except Exception as exc:
        logger.warning(f"Retention cleanup failed: {exc}")
    return run_id, fmt, len(df), len(bad), alerts, len(incidents or []), emails_sent
@app.get("/health")
def health():
    return {"status": "ok", "service": "log-anomaly-detector"}
@app.get("/health/detailed")
def health_detailed(request: Request, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    runs = database.list_runs(limit=1)
    if not runs:
        return {"status": "ok", "last_run_at": None, "last_run_id": None, "parse_failure_rate": 0.0, "silent": True}
    last = runs[0]
    last_at = database._parse_stored_time(last.get("created_at"))
    silent = True
    if last_at is not None:
        silent = (datetime.now(timezone.utc).replace(tzinfo=None) - last_at) > timedelta(hours=24)
    return {"status": "ok", "last_run_at": last.get("created_at"), "last_run_id": last.get("id"), "parse_failure_rate": 0.0, "silent": silent}
@app.get("/reports/weekly")
def weekly_report(request: Request, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    return database.weekly_report(7)
@app.post("/ws-token")
def ws_token(request: Request, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    return {"token": _issue_ws_token(), "expires_in": 60}
@app.get("/favicon.ico")
def favicon():
    from fastapi.responses import Response
    return Response(status_code=204)
@app.get("/", response_class=HTMLResponse)
def home():
    try:
        html = (BASE_DIR / "static" / "index.html").read_text(encoding="utf-8")
    except FileNotFoundError:
        return JSONResponse(status_code=500, content={"detail": "Dashboard file is missing."})
    return html
ALLOWED_EXTS = {".log", ".txt", ".jsonl", ".json", ".csv"}
@app.post("/upload")
async def upload(request: Request, file: UploadFile = File(...), x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    client = _client_ip(request)
    now = time.time()
    for ip in list(_upload_times.keys()):
        kept = [t for t in _upload_times[ip] if now - t < 60]
        if kept:
            _upload_times[ip] = kept
        else:
            _upload_times.pop(ip, None)
    recent = _upload_times.get(client, [])
    if len(recent) >= 10:
        raise HTTPException(status_code=429, detail="Too many uploads, wait a minute.")
    clean_name = safe_filename(file.filename)
    if clean_name is None:
        raise HTTPException(status_code=400, detail="Filename is not allowed.")
    logger.info(f"Upload started: {clean_name}")
    suffix = Path(clean_name).suffix.lower()
    if suffix not in ALLOWED_EXTS:
        raise HTTPException(status_code=400, detail=f"Please upload a log file, like access.log or HDFS_2k.log, not a {suffix or 'unknown'} file.")
    parts = clean_name.split(".")
    if len(parts) > 2:
        allowed_stems = {"log", "txt", "jsonl", "json", "csv"}
        for middle in parts[1:-1]:
            if middle and middle.lower() not in allowed_stems:
                raise HTTPException(status_code=400, detail="Filename is not allowed.")
    cap = MAX_UPLOAD_MB * 1024 * 1024
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > cap:
                raise HTTPException(status_code=413, detail=f"File is over {MAX_UPLOAD_MB} MB.")
        except ValueError:
            pass
    tmp_path = None
    try:
        tmp_file = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
        tmp_path = tmp_file.name
        total = 0
        has_null = False
        while True:
            chunk = await file.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > cap:
                tmp_file.close()
                raise HTTPException(status_code=413, detail=f"File is over {MAX_UPLOAD_MB} MB.")
            if b"\x00" in chunk:
                has_null = True
            tmp_file.write(chunk)
        tmp_file.close()
        if has_null:
            raise HTTPException(status_code=400, detail="File is not a text log file.")
        run_id, fmt, total_lines, flagged, alerts, incident_count, emails_sent = run_detector(tmp_path, clean_name)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        if tmp_path:
            Path(tmp_path).unlink(missing_ok=True)
    recent.append(now)
    _upload_times[client] = recent
    await broadcast({"type": "new_run", "run_id": run_id, "filename": clean_name, "total": total_lines, "flagged": flagged, "incidents": incident_count})
    return {"run_id": run_id, "format": fmt, "total": total_lines, "flagged": flagged, "alerts": alerts, "incidents": incident_count, "emails_sent": emails_sent}
@app.get("/settings")
def get_settings(request: Request, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    return database.get_model_settings()
@app.post("/settings")
def save_settings(request: Request, payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    payload = payload or {}
    current = database.get_model_settings()
    if "contamination" in payload and payload["contamination"] is not None:
        try:
            value = float(payload["contamination"])
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Contamination must be a number between 0.01 and 0.5.")
        if not 0.01 <= value <= 0.5:
            raise HTTPException(status_code=400, detail="Contamination must be a number between 0.01 and 0.5.")
        database.set_setting("contamination", value)
        current["contamination"] = value
    if "big_size" in payload and payload["big_size"] is not None:
        try:
            value = int(payload["big_size"])
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Big download threshold must be a whole number of bytes, 0 or more.")
        if value < 0:
            raise HTTPException(status_code=400, detail="Big download threshold must be a whole number of bytes, 0 or more.")
        database.set_setting("big_size", value)
        current["big_size"] = value
    if "retention_days" in payload and payload["retention_days"] is not None:
        try:
            value = int(payload["retention_days"])
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Retention days must be a whole number from 0 to 365. Use 0 to turn auto delete off.")
        if value < 0 or value > 365:
            raise HTTPException(status_code=400, detail="Retention days must be a whole number from 0 to 365. Use 0 to turn auto delete off.")
        database.set_setting("retention_days", value)
        current["retention_days"] = value
    return current
@app.post("/maintenance/cleanup")
def manual_cleanup(request: Request, payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    payload = payload or {}
    days = payload.get("days")
    if days is None:
        days = database.get_model_settings()["retention_days"]
    try:
        days = int(days)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Days must be a whole number.")
    if days <= 0:
        raise HTTPException(status_code=400, detail="Days must be more than 0 for a manual cleanup.")
    return database.delete_old_runs(days)
@app.post("/alerts/test-email")
def test_email(request: Request, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    if not smtp_configured():
        return {"configured": False, "sent": False, "message": "SMTP is not set. Fill in SMTP_HOST, SMTP_FROM, and ALERT_EMAIL_TO in .env first."}
    sent = send_email_alert("Log Anomaly Detector test email", "This is a test email from Log Anomaly Detector. Email alerts are set up.")
    return {"configured": True, "sent": sent, "message": "Test email sent." if sent else "Test email failed. Check the SMTP settings and the server log."}
@app.get("/searches")
def list_saved_searches(request: Request, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    return database.list_searches()
@app.post("/searches")
def create_saved_search(request: Request, payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    payload = payload or {}
    try:
        return database.save_search(payload.get("name", ""), payload.get("query", ""), payload.get("severity", ""), payload.get("triage_status", ""), payload.get("from_time", ""), payload.get("to_time", ""))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
@app.get("/searches/{search_id}")
def get_saved_search(request: Request, search_id: int, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    result = database.get_search(search_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Saved search not found.")
    return result
@app.delete("/searches/{search_id}")
def remove_saved_search(request: Request, search_id: int, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    if not database.delete_search(search_id):
        raise HTTPException(status_code=404, detail="Saved search not found.")
    return {"search_id": search_id, "deleted": True}
@app.post("/retrain")
def retrain(request: Request, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    from retrain import retrain_model
    try:
        return retrain_model()
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
@app.get("/metrics")
def metrics(request: Request, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    totals = database.get_totals()
    text = f"# HELP logs_total Total log lines checked\n# TYPE logs_total counter\nlogs_total {totals['total']}\n"
    text += f"# HELP anomalies_total Total flagged lines\n# TYPE anomalies_total counter\nanomalies_total {totals['flagged']}\n"
    text += f"# HELP runs_total Total runs\n# TYPE runs_total counter\nruns_total {totals['runs']}\n"
    return PlainTextResponse(text)
@app.post("/feedback/{anomaly_id}")
def feedback(request: Request, anomaly_id: int, verdict: str, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    if verdict not in ("real", "noise", "unsure"):
        raise HTTPException(status_code=400, detail="verdict must be real, noise, or unsure")
    try:
        database.save_feedback(anomaly_id, verdict)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"anomaly_id": anomaly_id, "verdict": verdict}
@app.get("/incidents")
def incidents(request: Request, run_id: int = None, status: str = None, limit: int = 20, offset: int = 0, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    limit, offset = _page(limit, offset)
    return database.list_incidents(run_id=run_id, status=status, limit=limit, offset=offset)
@app.get("/incidents/{incident_id}")
def incident_detail(request: Request, incident_id: int, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    result = database.get_incident(incident_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return result
@app.post("/incidents/{incident_id}/acknowledge")
def incident_acknowledge(request: Request, incident_id: int, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    try:
        result = database.set_incident_status(incident_id, "acknowledged")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if result is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return result
@app.post("/incidents/{incident_id}/close")
def incident_close(request: Request, incident_id: int, reason: str = "", payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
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
def triage_summary(request: Request, run_id: int = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    return database.triage_summary(run_id=run_id)
@app.get("/triage")
def triage(request: Request, status: str = None, run_id: int = None, limit: int = 20, offset: int = 0, from_time: str = None, to_time: str = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    limit, offset = _page(limit, offset)
    if status is not None and status not in ("open", "acknowledged", "closed"):
        raise HTTPException(status_code=400, detail="Status must be open, acknowledged, or closed.")
    return database.list_triage(status=status, run_id=run_id, limit=limit, offset=offset, from_time=from_time, to_time=to_time)
@app.post("/anomalies/{anomaly_id}/status")
def anomaly_status(request: Request, anomaly_id: int, payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    status, closing, closed_by = _triage_body(payload)
    try:
        result = database.set_anomaly_status(anomaly_id, status, closing, closed_by)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if result is None:
        raise HTTPException(status_code=404, detail="Anomaly not found.")
    return result
@app.post("/anomalies/bulk-status")
def anomalies_bulk_status(request: Request, payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    status, closing, closed_by = _triage_body(payload)
    ids = (payload or {}).get("ids", []) or []
    try:
        updated = database.bulk_anomaly_status(ids, status, closing, closed_by)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"updated": len(updated), "anomalies": updated}
@app.post("/triage/bulk-acknowledge")
def triage_bulk_acknowledge(request: Request, payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    ids = (payload or {}).get("ids", []) or []
    try:
        updated = database.bulk_anomaly_status(ids, "acknowledged")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"updated": len(updated), "anomalies": updated}
@app.post("/triage/bulk-close")
def triage_bulk_close(request: Request, payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    status, closing, closed_by = _triage_body(payload)
    ids = (payload or {}).get("ids", []) or []
    try:
        updated = database.bulk_anomaly_status(ids, "closed", closing, closed_by)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"updated": len(updated), "anomalies": updated}
@app.post("/incidents/bulk-acknowledge")
def incidents_bulk_acknowledge(request: Request, payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    ids = (payload or {}).get("ids", []) or []
    try:
        updated = database.bulk_incident_status(ids, "acknowledged")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"updated": len(updated), "incidents": updated}
@app.post("/incidents/bulk-close")
def incidents_bulk_close(request: Request, payload: dict | None = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    status, closing, closed_by = _triage_body(payload)
    ids = (payload or {}).get("ids", []) or []
    try:
        updated = database.bulk_incident_status(ids, "closed", closing, closed_by)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"updated": len(updated), "incidents": updated}
@app.post("/incidents/{incident_id}/ungroup")
def incident_ungroup(request: Request, incident_id: int, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    if not database.delete_incident(incident_id):
        raise HTTPException(status_code=404, detail="Incident not found.")
    return {"incident_id": incident_id, "ungrouped": True}
@app.post("/runs/{run_id}/incidents")
def rebuild_incidents(request: Request, run_id: int, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    groups = database.build_incidents_for_run(run_id)
    if groups is None:
        raise HTTPException(status_code=404, detail="Run not found.")
    return groups
@app.get("/runs/{run_id}/stats")
def run_stats(request: Request, run_id: int, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    return database.get_stats(run_id)
@app.get("/runs")
def runs(request: Request, limit: int = 20, offset: int = 0, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    limit, offset = _page(limit, offset)
    return database.list_runs(limit=limit, offset=offset)
@app.get("/runs/{run_id}")
def run_detail(request: Request, run_id: int, limit: int = 1000, offset: int = 0, from_time: str = None, to_time: str = None, x_api_key: str = Header(default="")):
    require_api_key(x_api_key, request)
    limit, offset = _page(limit, offset, 1000)
    result = database.get_run(run_id, limit=limit, offset=offset, from_time=from_time, to_time=to_time)
    if result is None:
        raise HTTPException(status_code=404, detail="Run not found.")
    return result
