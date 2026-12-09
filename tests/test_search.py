from search import search_anomalies
def _row(ip, path, status, severity, reason, time):
    return {"ip": ip, "path": path, "status": status, "severity": severity, "reason": reason, "time": time}
def _rows():
    return [_row("203.0.113.99", "/admin", 401, "high", "failed login", "2026-12-08T10:00:00"), _row("203.0.113.99", "/login", 401, "medium", "failed login", "2026-12-08T11:00:00"), _row("198.51.100.7", "/admin", 404, "medium", "secret path scan", "2026-12-08T12:00:00"), _row("10.0.0.6", "/download", 200, "low", "big download", "2026-12-08T16:00:00"), _row("192.0.2.1", "/home", 500, "critical", "server error", "2026-12-08T17:00:00")]
def test_no_filters_returns_all():
    assert len(search_anomalies(_rows())) == 5
def test_query_matches_path_and_reason():
    found = search_anomalies(_rows(), query="admin")
    assert len(found) == 2
    assert all("admin" in (row["path"] + row["reason"]).lower() for row in found)
def test_query_is_case_insensitive():
    found = search_anomalies(_rows(), query="FAILED LOGIN")
    assert len(found) == 2
def test_ip_filter():
    found = search_anomalies(_rows(), ip="203.0.113.99")
    assert len(found) == 2
    assert all(row["ip"] == "203.0.113.99" for row in found)
def test_ip_filter_partial():
    found = search_anomalies(_rows(), ip="203.0.113")
    assert len(found) == 2
def test_path_filter():
    found = search_anomalies(_rows(), path="/admin")
    assert len(found) == 2
def test_status_filter_as_int():
    found = search_anomalies(_rows(), status=401)
    assert len(found) == 2
def test_status_filter_as_text():
    found = search_anomalies(_rows(), status="500")
    assert len(found) == 1
    assert found[0]["ip"] == "192.0.2.1"
def test_severity_filter():
    found = search_anomalies(_rows(), severity="medium")
    assert len(found) == 2
def test_severity_filter_case_insensitive():
    found = search_anomalies(_rows(), severity="HIGH")
    assert len(found) == 1
def test_time_range_filter():
    found = search_anomalies(_rows(), from_time="2026-12-08T11:00:00", to_time="2026-12-08T12:00:00")
    assert len(found) == 2
    assert found[0]["path"] == "/login"
    assert found[1]["path"] == "/admin"
def test_time_range_from_only():
    found = search_anomalies(_rows(), from_time="2026-12-08T16:00:00")
    assert len(found) == 2
def test_combined_filters():
    found = search_anomalies(_rows(), query="failed", ip="203.0.113.99", severity="high")
    assert len(found) == 1
    assert found[0]["path"] == "/admin"
def test_no_match_returns_empty():
    assert search_anomalies(_rows(), query="nothing here") == []
    assert search_anomalies(_rows(), ip="8.8.8.8") == []
def test_empty_rows_returns_empty():
    assert search_anomalies([], query="admin") == []
    assert search_anomalies(None) == []
