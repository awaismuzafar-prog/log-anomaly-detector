import os
import sqlite3
import sys
import database
ALLOWED_TABLES = ("runs", "anomalies", "feedback", "incidents", "incident_members")
def _check_table(table):
    if table not in ALLOWED_TABLES:
        raise ValueError("Table is not allowed.")
def read_table(path, table):
    _check_table(table)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute("SELECT * FROM " + table).fetchall()]
    conn.close()
    return rows
def copy_table(target, table, cols, rows):
    _check_table(table)
    if not rows:
        return 0
    placeholders = ", ".join(["?"] * len(cols))
    for row in rows:
        database._exec(target, "INSERT INTO " + table + " (" + ", ".join(cols) + ") VALUES (" + placeholders + ")", tuple(row.get(c) for c in cols))
    return len(rows)
def main():
    source = sys.argv[1] if len(sys.argv) > 1 else "logs.db"
    if not database.DATABASE_URL:
        print("Set DATABASE_URL first. Example: DATABASE_URL=postgresql://user:change-me@localhost:5432/logdetector python migrate.py")
        return 1
    if not os.path.exists(source):
        print("SQLite file not found: " + source)
        return 1
    database.init_db()
    target = database.get_db()
    for table in ("incident_members", "feedback", "incidents", "anomalies", "runs"):
        _check_table(table)
        database._exec(target, "DELETE FROM " + table)
    target.commit()
    counts = {}
    counts["runs"] = copy_table(target, "runs", ["id", "filename", "format", "total", "flagged", "created_at"], read_table(source, "runs"))
    counts["anomalies"] = copy_table(target, "anomalies", ["id", "run_id", "ip", "time", "method", "path", "status", "size", "reason", "severity", "line", "models", "triage_status", "closing_reason", "closed_by", "closed_at"], read_table(source, "anomalies"))
    counts["feedback"] = copy_table(target, "feedback", ["id", "anomaly_id", "verdict", "created_at"], read_table(source, "feedback"))
    counts["incidents"] = copy_table(target, "incidents", ["id", "run_id", "key", "rule", "ip", "template", "first_seen", "last_seen", "count", "status", "closing_reason", "closed_by", "closed_at", "created_at"], read_table(source, "incidents"))
    counts["incident_members"] = copy_table(target, "incident_members", ["incident_id", "anomaly_id"], read_table(source, "incident_members"))
    target.commit()
    for table in ("runs", "anomalies", "feedback", "incidents"):
        _check_table(table)
        database._exec(target, "SELECT setval(pg_get_serial_sequence('" + table + "', 'id'), COALESCE((SELECT MAX(id) FROM " + table + "), 1))")
    target.commit()
    target.close()
    for table, n in counts.items():
        print(table + ": " + str(n) + " rows copied")
    print("Migration done.")
    return 0
if __name__ == "__main__":
    raise SystemExit(main())
