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
    conn.commit()
    conn.close()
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
    run_id = _insert_id(conn, "INSERT INTO runs (filename, format, total, flagged) VALUES (?, ?, ?, ?)", (filename, fmt, int(total), int(flagged)))
    rows = []
    for _, row in bad_df.iterrows():
        rows.append((run_id, str(row.get("ip", "")), str(row.get("time", "")), str(row.get("method", "")), str(row.get("path", "")), int(row.get("status", 0)), int(row.get("size", 0)), str(row.get("reason", "")), str(row.get("sec_severity", "medium") or "medium"), str(row.get("line", "")), str(row.get("models", ""))))
    _many(conn, "INSERT INTO anomalies (run_id, ip, time, method, path, status, size, reason, severity, line, models) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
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
def build_incidents_for_run(run_id):
    from incidents import group_incidents
    conn = get_db()
    run = _exec(conn, "SELECT id FROM runs WHERE id = ?", (run_id,)).fetchone()
    if run is None:
        conn.close()
        return None
    rows = _exec(conn, "SELECT * FROM anomalies WHERE run_id = ? ORDER BY id", (run_id,)).fetchall()
    conn.close()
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
    _check_status(status)
    _check_closing_reason(status, closing_reason)
    updated = []
    for incident_id in list(dict.fromkeys([int(i) for i in ids or []])):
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
    _check_status(status)
    _check_closing_reason(status, closing_reason)
    updated = []
    for anomaly_id in list(dict.fromkeys([int(i) for i in ids or []])):
        result = set_anomaly_status(anomaly_id, status, closing_reason, closed_by)
        if result is not None:
            updated.append(result)
    return updated
def list_triage(status=None, run_id=None, limit=20, offset=0):
    query = "SELECT a.*, r.filename AS filename FROM anomalies a JOIN runs r ON r.id = a.run_id"
    params = []
    clauses = []
    if status is not None:
        clauses.append("a.triage_status = ?")
        params.append(status)
    if run_id is not None:
        clauses.append("a.run_id = ?")
        params.append(run_id)
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY a.id LIMIT ? OFFSET ?"
    params.extend([limit, offset])
    conn = get_db()
    rows = _exec(conn, query, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]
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
    for name in ("Isolation Forest", "TF-IDF", "Autoencoder"):
        row = _exec(conn, "SELECT COUNT(*) as n FROM anomalies WHERE run_id = ? AND models LIKE ?", (run_id, "%" + name + "%")).fetchone()
        by_model.append({"model": name, "n": int(row["n"])})
    conn.close()
    return {"top_ips": [dict(r) for r in top_ips], "by_severity": [dict(r) for r in by_sev], "by_status": [dict(r) for r in by_status], "by_model": by_model}
def list_runs(limit=20, offset=0):
    conn = get_db()
    rows = _exec(conn, "SELECT * FROM runs ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
    conn.close()
    return [dict(r) for r in rows]
def get_run(run_id, limit=1000, offset=0):
    conn = get_db()
    run = _exec(conn, "SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if run is None:
        conn.close()
        return None
    total = _exec(conn, "SELECT COUNT(*) AS n FROM anomalies WHERE run_id = ?", (run_id,)).fetchone()["n"]
    rows = _exec(conn, "SELECT * FROM anomalies WHERE run_id = ? ORDER BY id LIMIT ? OFFSET ?", (run_id, limit, offset)).fetchall()
    conn.close()
    return {"run": dict(run), "total_anomalies": int(total), "anomalies": [dict(r) for r in rows]}
