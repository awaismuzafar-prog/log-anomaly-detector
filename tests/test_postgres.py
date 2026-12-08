import os
import sqlite3
import pandas as pd
import pytest
import config
import database
import migrate
def test_sqlite_is_default(monkeypatch):
    monkeypatch.setattr(database, "DATABASE_URL", "")
    assert database.is_postgres() is False
def test_postgres_url_detected(monkeypatch):
    monkeypatch.setattr(database, "DATABASE_URL", "postgresql://u:p@localhost:5432/db")
    assert database.is_postgres() is True
    monkeypatch.setattr(database, "DATABASE_URL", "postgres://u:p@localhost:5432/db")
    assert database.is_postgres() is True
def test_sql_translation(monkeypatch):
    monkeypatch.setattr(database, "DATABASE_URL", "")
    assert database._sql("SELECT * FROM runs WHERE id = ?") == "SELECT * FROM runs WHERE id = ?"
    monkeypatch.setattr(database, "DATABASE_URL", "postgresql://u:p@localhost:5432/db")
    assert database._sql("SELECT * FROM runs WHERE id = ?") == "SELECT * FROM runs WHERE id = %s"
    assert database._sql("INSERT INTO runs VALUES (?, ?, ?)") == "INSERT INTO runs VALUES (%s, %s, %s)"
def test_id_and_now_defaults(monkeypatch):
    monkeypatch.setattr(database, "DATABASE_URL", "")
    assert database._id_col() == "INTEGER PRIMARY KEY AUTOINCREMENT"
    assert database._now_default() == "(datetime('now'))"
    monkeypatch.setattr(database, "DATABASE_URL", "postgresql://u:p@localhost:5432/db")
    assert database._id_col() == "SERIAL PRIMARY KEY"
    assert database._now_default() == "now()::text"
def test_postgres_url_builder(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "")
    monkeypatch.setattr(config, "DATABASE_URL", "")
    assert config.postgres_url().startswith("postgresql://")
    assert "5432" in config.postgres_url()
    monkeypatch.setattr(config, "DATABASE_URL", "postgresql://a:b@h:5432/d")
    assert config.postgres_url() == "postgresql://a:b@h:5432/d"
def test_migrate_copy_table_sqlite(tmp_path):
    source = tmp_path / "src.db"
    conn = sqlite3.connect(source)
    conn.execute("CREATE TABLE runs (id INTEGER PRIMARY KEY, filename TEXT, format TEXT, total INTEGER, flagged INTEGER, created_at TEXT)")
    conn.execute("INSERT INTO runs VALUES (1, 'a.log', 'apache', 10, 2, '2026-12-08')")
    conn.commit()
    conn.close()
    target = sqlite3.connect(":memory:")
    target.execute("CREATE TABLE runs (id INTEGER PRIMARY KEY, filename TEXT, format TEXT, total INTEGER, flagged INTEGER, created_at TEXT)")
    rows = migrate.read_table(str(source), "runs")
    assert len(rows) == 1
    assert rows[0]["filename"] == "a.log"
    n = migrate.copy_table(target, "runs", ["id", "filename", "format", "total", "flagged", "created_at"], rows)
    assert n == 1
    got = target.execute("SELECT filename, total FROM runs WHERE id = 1").fetchone()
    assert got == ("a.log", 10)
    target.close()
def test_migrate_requires_database_url(monkeypatch, tmp_path):
    monkeypatch.setattr(database, "DATABASE_URL", "")
    assert migrate.main() == 1
@pytest.mark.skipif(not os.environ.get("PG_TEST_URL"), reason="No live Postgres server. Set PG_TEST_URL to run this test.")
def test_postgres_live(monkeypatch):
    url = os.environ["PG_TEST_URL"]
    monkeypatch.setattr(database, "DATABASE_URL", url)
    monkeypatch.setattr(config, "DATABASE_URL", url)
    database.init_db()
    df = pd.DataFrame([{"ip": "203.0.113.99", "time": "07/Dec/2026:09:09:30", "method": "POST", "path": "/login", "status": 401, "size": 210, "reason": "14 failed logins from this IP", "sec_severity": "high", "line": "x", "models": "Isolation Forest"}])
    run_id = database.save_run("access.log", "apache", 1000, 1, df)
    assert run_id >= 1
    assert database.get_totals()["runs"] >= 1
    assert database.get_totals()["flagged"] >= 1
    result = database.get_run(run_id)
    assert result["run"]["filename"] == "access.log"
    assert len(result["anomalies"]) == 1
    assert result["anomalies"][0]["ip"] == "203.0.113.99"
    database.save_feedback(result["anomalies"][0]["id"], "real")
    assert database.get_noise_pairs() == set()
    incidents = database.build_incidents_for_run(run_id)
    assert isinstance(incidents, list)
    stats = database.get_stats(run_id)
    assert stats["top_ips"][0]["ip"] == "203.0.113.99"
    assert stats["by_severity"][0]["n"] == 1
