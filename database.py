import sqlite3
from datetime import datetime, timezone
from config import DATABASE_URL, DB_PATH
CLOSING_REASONS = ("True positive", "Benign true positive", "False positive", "Needs more data")
TRIAGE_STATUSES = ("open", "acknowledged", "closed")
def is_postgres():
    return DATABASE_URL.startswith("postgres://") or DATABASE_URL.startswith("postgresql://")
def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
def _check_status(status):
    if status not in TRIAGE_STATUSES:
        raise ValueError("Status must be open, acknowledged, or closed.")
def _check_closing_reason(status, closing_reason):
    if status == "closed":
        if str(closing_reason or "").strip() not in CLOSING_REASONS:
            raise ValueError("A closing reason is required to close. Pick True positive, Benign true positive, False positive, or Needs more data.")
def _safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default
def _validate_ids(ids):
    if not isinstance(ids, list) or len(ids) > 100:
        raise ValueError("Ids must be a list of up to 100 numbers.")
    cleaned = []
    for item in ids:
        if isinstance(item, bool):
            raise ValueError("Ids must be a list of up to 100 numbers.")
        if isinstance(item, int):
            cleaned.append(item)
        elif isinstance(item, str) and item.strip().isdigit():
            cleaned.append(int(item.strip()))
        else:
            raise ValueError("Ids must be a list of up to 100 numbers.")
    return list(dict.fromkeys(cleaned))
def _parse_stored_time(value):
    if value is None or str(value).strip() == "":
        return None
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text.replace(" ", "T", 1))
        return parsed.replace(tzinfo=None)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%d/%b/%Y:%H:%M:%S %z"):
        try:
            parsed = datetime.strptime(text, fmt)
            if parsed.tzinfo is not None:
                parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
            return parsed
        except ValueError:
            continue
    return None
def get_db():
    if is_postgres():
        import psycopg
        from psycopg.rows import dict_row
        return psycopg.connect(DATABASE_URL, row_factory=dict_row)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn
def _sql(sql):
    if is_postgres():
        return sql.replace("?", "%s")
    return sql
def _exec(conn, sql, params=()):
    return conn.execute(_sql(sql), params)
def _many(conn, sql, rows):
    if is_postgres():
        cur = conn.cursor()
        cur.executemany(_sql(sql), rows)
        cur.close()
        return cur
    return conn.executemany(_sql(sql), rows)
def _insert_id(conn, sql, params):
    if is_postgres():
        cur = conn.execute(_sql(sql) + " RETURNING id", params)
        return cur.fetchone()["id"]
    cur = conn.execute(sql, params)
    return cur.lastrowid
def _columns(conn, table):
    if is_postgres():
        cur = conn.execute("SELECT column_name FROM information_schema.columns WHERE table_name = %s", (table,))
        return {r["column_name"] for r in cur.fetchall()}
    cur = conn.execute("PRAGMA table_info(" + table + ")")
    return {r[1] for r in cur.fetchall()}
def _id_col():
    return "SERIAL PRIMARY KEY" if is_postgres() else "INTEGER PRIMARY KEY AUTOINCREMENT"
def _now_default():
    return "now()::text" if is_postgres() else "(datetime('now'))"
def init_db():
    conn = get_db()
    idc = _id_col()
    nowd = _now_default()
    _exec(conn, "CREATE TABLE IF NOT EXISTS runs (id " + idc + ", filename TEXT, format TEXT, total INTEGER, flagged INTEGER, created_at TEXT DEFAULT " + nowd + ")")
    _exec(conn, "CREATE TABLE IF NOT EXISTS anomalies (id " + idc + ", run_id INTEGER, ip TEXT, time TEXT, method TEXT, path TEXT, status INTEGER, size INTEGER, reason TEXT, severity TEXT DEFAULT 'medium', line TEXT, models TEXT DEFAULT '', triage_status TEXT DEFAULT 'open', closing_reason TEXT DEFAULT '', closed_by TEXT DEFAULT '', closed_at TEXT DEFAULT '', FOREIGN KEY (run_id) REFERENCES runs (id))")
    cols = _columns(conn, "anomalies")
    if "severity" not in cols:
        _exec(conn, "ALTER TABLE anomalies ADD COLUMN severity TEXT DEFAULT 'medium'")
    if "models" not in cols:
        _exec(conn, "ALTER TABLE anomalies ADD COLUMN models TEXT DEFAULT ''")
    for name in ("template", "sec_rule"):
        if name not in cols:
            _exec(conn, "ALTER TABLE anomalies ADD COLUMN " + name + " TEXT DEFAULT ''")
    for name, default in (("triage_status", "'open'"), ("closing_reason", "''"), ("closed_by", "''"), ("closed_at", "''")):
        if name not in cols:
            _exec(conn, "ALTER TABLE anomalies ADD COLUMN " + name + " TEXT DEFAULT " + default)
    _exec(conn, "CREATE INDEX IF NOT EXISTS idx_anomalies_status ON anomalies (status)")
    _exec(conn, "CREATE TABLE IF NOT EXISTS feedback (id " + idc + ", anomaly_id INTEGER, verdict TEXT, created_at TEXT DEFAULT " + nowd + ", FOREIGN KEY (anomaly_id) REFERENCES anomalies (id))")
    _exec(conn, "CREATE INDEX IF NOT EXISTS idx_anomalies_run ON anomalies (run_id)")
    _exec(conn, "CREATE INDEX IF NOT EXISTS idx_feedback_anomaly ON feedback (anomaly_id)")
    _exec(conn, "CREATE TABLE IF NOT EXISTS incidents (id " + idc + ", run_id INTEGER, key TEXT, rule TEXT, ip TEXT, template TEXT, first_seen TEXT, last_seen TEXT, count INTEGER, status TEXT DEFAULT 'open', closing_reason TEXT DEFAULT '', closed_by TEXT DEFAULT '', closed_at TEXT DEFAULT '', created_at TEXT DEFAULT " + nowd + ", FOREIGN KEY (run_id) REFERENCES runs (id))")
    icol = _columns(conn, "incidents")
    for name in ("closed_by", "closed_at"):
        if name not in icol:
            _exec(conn, "ALTER TABLE incidents ADD COLUMN " + name + " TEXT DEFAULT ''")
    _exec(conn, "CREATE TABLE IF NOT EXISTS incident_members (incident_id INTEGER, anomaly_id INTEGER, PRIMARY KEY (incident_id, anomaly_id), FOREIGN KEY (incident_id) REFERENCES incidents (id), FOREIGN KEY (anomaly_id) REFERENCES anomalies (id))")
    _exec(conn, "CREATE INDEX IF NOT EXISTS idx_incidents_run ON incidents (run_id)")
    _exec(conn, "CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status)")
    _exec(conn, "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)")
    _exec(conn, "CREATE TABLE IF NOT EXISTS saved_searches (id " + idc + ", name TEXT, query TEXT DEFAULT '', severity TEXT DEFAULT '', triage_status TEXT DEFAULT '', from_time TEXT DEFAULT '', to_time TEXT DEFAULT '', created_at TEXT DEFAULT " + nowd + ")")
    conn.commit()
    conn.close()
def get_setting(key, default):
    try:
        conn = get_db()
    except Exception:
        return default
    try:
        row = _exec(conn, "SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    except Exception:
        return default
    finally:
        conn.close()
    if row is None:
        return default
    return row["value"]
def set_setting(key, value):
    conn = get_db()
    if is_postgres():
        _exec(conn, "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value", (key, str(value)))
    else:
        _exec(conn, "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, str(value)))
    conn.commit()
    conn.close()
def get_model_settings():
    from config import CONTAMINATION, RETENTION_DAYS
    from features import BIG_SIZE
    try:
        contamination = float(get_setting("contamination", CONTAMINATION))
    except (TypeError, ValueError):
        contamination = CONTAMINATION
    try:
        big_size = int(get_setting("big_size", BIG_SIZE))
    except (TypeError, ValueError):
        big_size = BIG_SIZE
    try:
        retention_days = int(get_setting("retention_days", RETENTION_DAYS))
    except (TypeError, ValueError):
        retention_days = RETENTION_DAYS
    if not 0.01 <= contamination <= 0.5:
        contamination = CONTAMINATION
    if big_size < 0:
        big_size = BIG_SIZE
    if retention_days < 0 or retention_days > 365:
        retention_days = RETENTION_DAYS
    return {"contamination": contamination, "big_size": big_size, "retention_days": retention_days}
def save_search(name, query="", severity="", triage_status="", from_time="", to_time=""):
    name = str(name or "").strip()
    if not name:
        raise ValueError("A name is required to save a search.")
    if len(name) > 100:
        raise ValueError("Name must be 100 characters or less.")
    if "<script" in name.lower():
        raise ValueError("Search name must not contain script tags.")
    conn = get_db()
    search_id = _insert_id(conn, "INSERT INTO saved_searches (name, query, severity, triage_status, from_time, to_time) VALUES (?, ?, ?, ?, ?, ?)", (name, str(query or ""), str(severity or ""), str(triage_status or ""), str(from_time or ""), str(to_time or "")))
    conn.commit()
    conn.close()
    return get_search(search_id)
def list_searches():
    conn = get_db()
    rows = _exec(conn, "SELECT * FROM saved_searches ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]
def get_search(search_id):
    conn = get_db()
    row = _exec(conn, "SELECT * FROM saved_searches WHERE id = ?", (search_id,)).fetchone()
    conn.close()
    return dict(row) if row else None
def delete_search(search_id):
    conn = get_db()
    row = _exec(conn, "SELECT id FROM saved_searches WHERE id = ?", (search_id,)).fetchone()
    if row is None:
        conn.close()
        return False
    _exec(conn, "DELETE FROM saved_searches WHERE id = ?", (search_id,))
    conn.commit()
    conn.close()
    return True
def delete_old_runs(days):
    if days is None or _safe_int(days) <= 0:
        return {"runs": 0, "anomalies": 0, "incidents": 0}
    from datetime import timedelta
    cutoff = (datetime.now(timezone.utc) - timedelta(days=_safe_int(days))).replace(tzinfo=None)
    conn = get_db()
    all_runs = _exec(conn, "SELECT id, created_at FROM runs").fetchall()
    run_ids = []
    for r in all_runs:
        created = _parse_stored_time(r["created_at"])
        if created is not None and created < cutoff:
            run_ids.append(int(r["id"]))
    if not run_ids:
        conn.close()
        return {"runs": 0, "anomalies": 0, "incidents": 0}
    placeholders = ", ".join(["?"] * len(run_ids))
    anomaly_count = _exec(conn, "SELECT COUNT(*) AS n FROM anomalies WHERE run_id IN (" + placeholders + ")", run_ids).fetchone()["n"]
    incident_count = _exec(conn, "SELECT COUNT(*) AS n FROM incidents WHERE run_id IN (" + placeholders + ")", run_ids).fetchone()["n"]
    _exec(conn, "DELETE FROM incident_members WHERE incident_id IN (SELECT id FROM incidents WHERE run_id IN (" + placeholders + "))", run_ids)
    _exec(conn, "DELETE FROM feedback WHERE anomaly_id IN (SELECT id FROM anomalies WHERE run_id IN (" + placeholders + "))", run_ids)
    _exec(conn, "DELETE FROM incidents WHERE run_id IN (" + placeholders + ")", run_ids)
    _exec(conn, "DELETE FROM anomalies WHERE run_id IN (" + placeholders + ")", run_ids)
    _exec(conn, "DELETE FROM runs WHERE id IN (" + placeholders + ")", run_ids)
    conn.commit()
    conn.close()
    return {"runs": len(run_ids), "anomalies": int(anomaly_count), "incidents": int(incident_count)}
def save_feedback(anomaly_id, verdict):
    conn = get_db()
    row = _exec(conn, "SELECT id FROM anomalies WHERE id = ?", (anomaly_id,)).fetchone()
    if row is None:
        conn.close()
        raise ValueError("Anomaly not found.")
    _exec(conn, "INSERT INTO feedback (anomaly_id, verdict) VALUES (?, ?)", (anomaly_id, verdict))
    conn.commit()
    conn.close()
def get_noise_pairs():
    conn = get_db()
    rows = _exec(conn, "SELECT a.ip AS ip, a.path AS path, COUNT(*) AS n FROM feedback f JOIN anomalies a ON a.id = f.anomaly_id WHERE f.verdict = 'noise' GROUP BY a.ip, a.path HAVING COUNT(*) >= 2").fetchall()
    conn.close()
    return {(r["ip"], r["path"]) for r in rows}
def save_run(filename, fmt, total, flagged, bad_df):
    conn = get_db()
    run_id = _insert_id(conn, "INSERT INTO runs (filename, format, total, flagged) VALUES (?, ?, ?, ?)", (filename, fmt, _safe_int(total), _safe_int(flagged)))
    rows = []
    for _, row in bad_df.iterrows():
        rows.append((run_id, str(row.get("ip", "")), str(row.get("time", "")), str(row.get("method", "")), str(row.get("path", "")), _safe_int(row.get("status", 0)), _safe_int(row.get("size", 0)), str(row.get("reason", "")), str(row.get("sec_severity", "medium") or "medium"), str(row.get("line", "")), str(row.get("models", "")), str(row.get("template", "")), str(row.get("sec_rule", ""))))
    _many(conn, "INSERT INTO anomalies (run_id, ip, time, method, path, status, size, reason, severity, line, models, template, sec_rule) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
    conn.commit()
    conn.close()
    return run_id
def save_incidents(run_id, groups):
    conn = get_db()
    saved = []
    member_sql = "INSERT INTO incident_members (incident_id, anomaly_id) VALUES (?, ?) ON CONFLICT DO NOTHING" if is_postgres() else "INSERT OR IGNORE INTO incident_members (incident_id, anomaly_id) VALUES (?, ?)"
    for group in groups:
        incident_id = _insert_id(conn, "INSERT INTO incidents (run_id, key, rule, ip, template, first_seen, last_seen, count) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (run_id, group["key"], group["rule"], group["ip"], group.get("template", ""), group["first_seen"], group["last_seen"], int(group["count"])))
        _many(conn, member_sql, [(incident_id, aid) for aid in group["anomaly_ids"]])
        saved.append({"id": incident_id, "run_id": run_id, "key": group["key"], "rule": group["rule"], "ip": group["ip"], "template": group.get("template", ""), "first_seen": group["first_seen"], "last_seen": group["last_seen"], "count": int(group["count"]), "status": "open", "closing_reason": "", "closed_by": "", "closed_at": "", "representative": group["representative"]})
    conn.commit()
    conn.close()
    return saved
def delete_incidents_for_run(run_id):
    conn = get_db()
    _exec(conn, "DELETE FROM incident_members WHERE incident_id IN (SELECT id FROM incidents WHERE run_id = ?)", (run_id,))
    _exec(conn, "DELETE FROM incidents WHERE run_id = ?", (run_id,))
    conn.commit()
    conn.close()
def build_incidents_for_run(run_id):
    from incidents import group_incidents
    conn = get_db()
    run = _exec(conn, "SELECT id FROM runs WHERE id = ?", (run_id,)).fetchone()
    if run is None:
        conn.close()
        return None
    rows = _exec(conn, "SELECT * FROM anomalies WHERE run_id = ? ORDER BY id", (run_id,)).fetchall()
    conn.close()
    delete_incidents_for_run(run_id)
    groups = group_incidents([dict(r) for r in rows])
    return save_incidents(run_id, groups)
def list_incidents(run_id=None, status=None, limit=20, offset=0):
    conn = get_db()
    query = "SELECT * FROM incidents"
    params = []
    clauses = []
    if run_id is not None:
        clauses.append("run_id = ?")
        params.append(run_id)
    if status is not None:
        clauses.append("status = ?")
        params.append(status)
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY count DESC, id LIMIT ? OFFSET ?"
    params.extend([limit, offset])
    rows = _exec(conn, query, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]
def get_incident(incident_id):
    conn = get_db()
    row = _exec(conn, "SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if row is None:
        conn.close()
        return None
    members = _exec(conn, "SELECT a.* FROM incident_members m JOIN anomalies a ON a.id = m.anomaly_id WHERE m.incident_id = ? ORDER BY a.id", (incident_id,)).fetchall()
    conn.close()
    result = dict(row)
    result["anomalies"] = [dict(r) for r in members]
    result["representative"] = result["anomalies"][0] if result["anomalies"] else None
    return result
def set_incident_status(incident_id, status, closing_reason="", closed_by=""):
    _check_status(status)
    _check_closing_reason(status, closing_reason)
    conn = get_db()
    row = _exec(conn, "SELECT id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if row is None:
        conn.close()
        return None
    if status == "closed":
        _exec(conn, "UPDATE incidents SET status = ?, closing_reason = ?, closed_by = ?, closed_at = ? WHERE id = ?", (status, str(closing_reason).strip(), str(closed_by or "").strip(), _now(), incident_id))
    else:
        _exec(conn, "UPDATE incidents SET status = ?, closing_reason = '', closed_by = '', closed_at = '' WHERE id = ?", (status, incident_id))
    conn.commit()
    conn.close()
    return get_incident(incident_id)
def bulk_incident_status(ids, status, closing_reason="", closed_by=""):
    cleaned = _validate_ids(ids)
    _check_status(status)
    _check_closing_reason(status, closing_reason)
    updated = []
    for incident_id in cleaned:
        result = set_incident_status(incident_id, status, closing_reason, closed_by)
        if result is not None:
            updated.append(result)
    return updated
def get_anomaly(anomaly_id):
    conn = get_db()
    row = _exec(conn, "SELECT * FROM anomalies WHERE id = ?", (anomaly_id,)).fetchone()
    conn.close()
    return dict(row) if row else None
def set_anomaly_status(anomaly_id, status, closing_reason="", closed_by=""):
    _check_status(status)
    _check_closing_reason(status, closing_reason)
    conn = get_db()
    row = _exec(conn, "SELECT id FROM anomalies WHERE id = ?", (anomaly_id,)).fetchone()
    if row is None:
        conn.close()
        return None
    if status == "closed":
        _exec(conn, "UPDATE anomalies SET triage_status = ?, closing_reason = ?, closed_by = ?, closed_at = ? WHERE id = ?", (status, str(closing_reason).strip(), str(closed_by or "").strip(), _now(), anomaly_id))
    else:
        _exec(conn, "UPDATE anomalies SET triage_status = ?, closing_reason = '', closed_by = '', closed_at = '' WHERE id = ?", (status, anomaly_id))
    conn.commit()
    conn.close()
    return get_anomaly(anomaly_id)
def bulk_anomaly_status(ids, status, closing_reason="", closed_by=""):
    cleaned = _validate_ids(ids)
    _check_status(status)
    _check_closing_reason(status, closing_reason)
    updated = []
    for anomaly_id in cleaned:
        result = set_anomaly_status(anomaly_id, status, closing_reason, closed_by)
        if result is not None:
            updated.append(result)
    return updated
def _normalise_time_bound(value):
    parsed = _parse_range_bound(value)
    if parsed is None:
        return None
    return parsed
def _time_sql_clause(alias, from_time=None, to_time=None):
    start = _normalise_time_bound(from_time)
    end = _normalise_time_bound(to_time)
    if start is None and end is None:
        return "", []
    col = alias + ".time"
    formats = ("%d/%b/%Y:%H:%M:%S +0000", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S")
    parts = []
    params = []
    for fmt in formats:
        low = start.strftime(fmt) if start is not None else None
        high = end.strftime(fmt) if end is not None else None
        term = []
        if low is not None:
            term.append(col + " >= ?")
            params.append(low)
        if high is not None:
            term.append(col + " <= ?")
            params.append(high)
        if term:
            parts.append("(" + " AND ".join(term) + ")")
    other = "(" + col + " NOT GLOB '[0-9][0-9]/[A-Z][a-z][a-z]/[0-9]*' AND " + col + " NOT GLOB '20[0-9][0-9]-[0-9][0-9]-[0-9][0-9]*')"
    clause = "((" + " OR ".join(parts) + ") OR " + other + ")"
    return clause, params
def list_triage(status=None, run_id=None, limit=20, offset=0, from_time=None, to_time=None):
    query = "SELECT a.*, r.filename AS filename FROM anomalies a JOIN runs r ON r.id = a.run_id"
    params = []
    clauses = []
    if status is not None:
        clauses.append("a.triage_status = ?")
        params.append(status)
    if run_id is not None:
        clauses.append("a.run_id = ?")
        params.append(run_id)
    time_clause, time_params = _time_sql_clause("a", from_time, to_time)
    if time_clause:
        clauses.append(time_clause)
        params.extend(time_params)
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY a.id LIMIT ? OFFSET ?"
    params.extend([limit, offset])
    conn = get_db()
    rows = _exec(conn, query, params).fetchall()
    conn.close()
    return _filter_by_time([dict(r) for r in rows], from_time, to_time)
def _parse_range_bound(value):
    if value is None or str(value).strip() == "":
        return None
    from incidents import parse_time
    return parse_time(str(value).strip())
def _filter_by_time(rows, from_time=None, to_time=None):
    start = _parse_range_bound(from_time)
    end = _parse_range_bound(to_time)
    if start is None and end is None:
        return rows
    from incidents import parse_time
    kept = []
    for row in rows:
        when = parse_time(row.get("time", ""))
        if when is None:
            kept.append(row)
            continue
        if start is not None and when < start:
            continue
        if end is not None and when > end:
            continue
        kept.append(row)
    return kept
def triage_summary(run_id=None):
    conn = get_db()
    def counts(table, status_col):
        query = "SELECT " + status_col + " AS s, COUNT(*) AS n FROM " + table
        params = []
        if run_id is not None:
            query += " WHERE run_id = ?"
            params.append(run_id)
        query += " GROUP BY " + status_col
        rows = _exec(conn, query, params).fetchall()
        out = {"open": 0, "acknowledged": 0, "closed": 0}
        for r in rows:
            if r["s"] in out:
                out[r["s"]] = int(r["n"])
        out["all"] = sum(out.values())
        return out
    anomalies = counts("anomalies", "triage_status")
    incidents = counts("incidents", "status")
    conn.close()
    return {"closing_reasons": list(CLOSING_REASONS), "anomalies": anomalies, "incidents": incidents}
def delete_incident(incident_id):
    conn = get_db()
    row = _exec(conn, "SELECT id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if row is None:
        conn.close()
        return False
    _exec(conn, "DELETE FROM incident_members WHERE incident_id = ?", (incident_id,))
    _exec(conn, "DELETE FROM incidents WHERE id = ?", (incident_id,))
    conn.commit()
    conn.close()
    return True
def get_totals():
    conn = get_db()
    row = _exec(conn, "SELECT COUNT(*) AS runs, COALESCE(SUM(total), 0) AS total, COALESCE(SUM(flagged), 0) AS flagged FROM runs").fetchone()
    conn.close()
    return {"runs": int(row["runs"]), "total": int(row["total"]), "flagged": int(row["flagged"])}
def get_stats(run_id):
    conn = get_db()
    top_ips = _exec(conn, "SELECT ip, COUNT(*) as n FROM anomalies WHERE run_id = ? GROUP BY ip ORDER BY n DESC LIMIT 5", (run_id,)).fetchall()
    by_sev = _exec(conn, "SELECT severity, COUNT(*) as n FROM anomalies WHERE run_id = ? GROUP BY severity", (run_id,)).fetchall()
    by_status = _exec(conn, "SELECT status, COUNT(*) as n FROM anomalies WHERE run_id = ? GROUP BY status ORDER BY n DESC LIMIT 5", (run_id,)).fetchall()
    by_model = []
    for name in ("Rule", "Isolation Forest", "TF-IDF", "Autoencoder", "Security", "Baseline"):
        row = _exec(conn, "SELECT COUNT(*) as n FROM anomalies WHERE run_id = ? AND models LIKE ?", (run_id, "%" + name + "%")).fetchone()
        by_model.append({"model": name, "n": int(row["n"])})
    weights = {"high": 3, "medium": 2, "low": 1}
    risk_rows = _exec(conn, "SELECT ip, severity, COUNT(*) as n FROM anomalies WHERE run_id = ? GROUP BY ip, severity", (run_id,)).fetchall()
    scores = {}
    for r in risk_rows:
        ip = r["ip"]
        entry = scores.get(ip, {"ip": ip, "risk_score": 0, "n": 0})
        entry["risk_score"] += weights.get(str(r["severity"]).lower(), 1) * int(r["n"])
        entry["n"] += int(r["n"])
        scores[ip] = entry
    top_risky = sorted(scores.values(), key=lambda x: (-x["risk_score"], -x["n"]))[:5]
    conn.close()
    by_http_status = [dict(r) for r in by_status]
    return {"top_ips": [dict(r) for r in top_ips], "by_severity": [dict(r) for r in by_sev], "by_http_status": by_http_status, "by_status": by_http_status, "by_model": by_model, "top_risky_ips": top_risky}
def weekly_report(days=7):
    from datetime import timedelta
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=_safe_int(days, 7))
    conn = get_db()
    runs = _exec(conn, "SELECT * FROM runs").fetchall()
    run_ids = []
    run_rows = []
    for r in runs:
        created = _parse_stored_time(r["created_at"])
        if created is not None and created >= cutoff:
            run_ids.append(int(r["id"]))
            run_rows.append(dict(r))
    if not run_ids:
        conn.close()
        return {"days": _safe_int(days, 7), "runs": 0, "total": 0, "flagged": 0, "anomalies": {"open": 0, "acknowledged": 0, "closed": 0, "all": 0}, "incidents": {"open": 0, "acknowledged": 0, "closed": 0, "all": 0}, "top_ips": [], "top_rules": [], "closed_reasons": []}
    placeholders = ", ".join(["?"] * len(run_ids))
    anomalies = _exec(conn, "SELECT * FROM anomalies WHERE run_id IN (" + placeholders + ")", run_ids).fetchall()
    incidents = _exec(conn, "SELECT * FROM incidents WHERE run_id IN (" + placeholders + ")", run_ids).fetchall()
    conn.close()
    counts = {"open": 0, "acknowledged": 0, "closed": 0}
    ip_counts = {}
    for a in anomalies:
        status = str(a["triage_status"])
        if status in counts:
            counts[status] += 1
        ip_counts[str(a["ip"])] = ip_counts.get(str(a["ip"]), 0) + 1
    counts["all"] = sum(counts.values())
    inc_counts = {"open": 0, "acknowledged": 0, "closed": 0}
    rule_counts = {}
    closed_reasons = {}
    for i in incidents:
        status = str(i["status"])
        if status in inc_counts:
            inc_counts[status] += 1
        rule_counts[str(i["rule"])] = rule_counts.get(str(i["rule"]), 0) + 1
        reason = str(i["closing_reason"] or "").strip()
        if reason:
            closed_reasons[reason] = closed_reasons.get(reason, 0) + 1
    for a in anomalies:
        reason = str(a["closing_reason"] or "").strip()
        if reason:
            closed_reasons[reason] = closed_reasons.get(reason, 0) + 1
    top_ips = [{"ip": ip, "n": n} for ip, n in sorted(ip_counts.items(), key=lambda x: -x[1])[:5]]
    top_rules = [{"rule": rule, "n": n} for rule, n in sorted(rule_counts.items(), key=lambda x: -x[1])[:5]]
    closed_list = [{"reason": reason, "n": n} for reason, n in sorted(closed_reasons.items(), key=lambda x: -x[1])]
    return {"days": _safe_int(days, 7), "runs": len(run_rows), "total": sum(_safe_int(r["total"]) for r in run_rows), "flagged": sum(_safe_int(r["flagged"]) for r in run_rows), "anomalies": counts, "incidents": {**inc_counts, "all": sum(inc_counts.values())}, "top_ips": top_ips, "top_rules": top_rules, "closed_reasons": closed_list}
def list_runs(limit=20, offset=0):
    conn = get_db()
    rows = _exec(conn, "SELECT * FROM runs ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
    conn.close()
    return [dict(r) for r in rows]
def get_run(run_id, limit=1000, offset=0, from_time=None, to_time=None):
    conn = get_db()
    run = _exec(conn, "SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if run is None:
        conn.close()
        return None
    time_clause, time_params = _time_sql_clause("", from_time, to_time)
    if time_clause:
        time_clause = time_clause.replace(".time", "time")
    count_query = "SELECT COUNT(*) AS n FROM anomalies WHERE run_id = ?"
    count_params = [run_id]
    if time_clause:
        count_query += " AND " + time_clause
        count_params.extend(time_params)
    total = _exec(conn, count_query, count_params).fetchone()["n"]
    rows_query = "SELECT * FROM anomalies WHERE run_id = ?"
    rows_params = [run_id]
    if time_clause:
        rows_query += " AND " + time_clause
        rows_params.extend(time_params)
    rows_query += " ORDER BY id LIMIT ? OFFSET ?"
    rows_params.extend([limit, offset])
    rows = _exec(conn, rows_query, rows_params).fetchall()
    conn.close()
    filtered = _filter_by_time([dict(r) for r in rows], from_time, to_time)
    return {"run": dict(run), "total_anomalies": int(total), "anomalies": filtered}
