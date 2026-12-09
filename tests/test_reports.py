from datetime import datetime, timedelta, timezone
from reports import silence_check, weekly_summary
def _ago(hours):
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
def _days_ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
def _row(ip, severity, reason, triage_status, closing_reason, days_old):
    return {"ip": ip, "severity": severity, "reason": reason, "triage_status": triage_status, "closing_reason": closing_reason, "time": _days_ago(days_old)}
def _rows():
    return [_row("203.0.113.99", "high", "failed login", "open", "", 1), _row("203.0.113.99", "high", "failed login", "closed", "True positive", 1), _row("198.51.100.7", "medium", "secret path scan", "closed", "False positive", 2), _row("10.0.0.6", "low", "big download", "open", "", 3), _row("192.0.2.1", "critical", "server error", "open", "", 10)]
def _incidents():
    return [{"id": 1, "rule": "failed login", "ip": "203.0.113.99", "status": "open", "first_seen": _days_ago(1)}, {"id": 2, "rule": "secret path scan", "ip": "198.51.100.7", "status": "closed", "closing_reason": "False positive", "first_seen": _days_ago(2)}, {"id": 3, "rule": "old rule", "ip": "192.0.2.1", "status": "open", "first_seen": _days_ago(10)}]
def test_silent_when_no_run_time():
    result = silence_check(None, 0)
    assert result["silent"] is True
def test_silent_when_last_run_over_24_hours_ago():
    result = silence_check(_ago(25), 0)
    assert result["silent"] is True
def test_not_silent_when_last_run_recent():
    result = silence_check(_ago(1), 0)
    assert result["silent"] is False
def test_not_silent_at_24_hours():
    result = silence_check(_ago(23), 0)
    assert result["silent"] is False
def test_parse_warning_over_ten_percent_as_fraction():
    result = silence_check(_ago(1), 0.2)
    assert result["parse_warning"] is True
def test_parse_warning_at_ten_percent_is_false():
    result = silence_check(_ago(1), 0.10)
    assert result["parse_warning"] is False
def test_parse_warning_over_ten_percent_as_number():
    result = silence_check(_ago(1), 15)
    assert result["parse_warning"] is True
def test_parse_warning_low_rate_is_false():
    result = silence_check(_ago(1), 0.05)
    assert result["parse_warning"] is False
def test_silence_check_returns_message():
    result = silence_check(_ago(1), 0)
    assert result["message"] == "Runs are on time and parse failures are low."
def test_weekly_summary_counts_last_7_days_only():
    result = weekly_summary(_rows(), _incidents())
    assert result["total"] == 4
    assert result["flagged"] == 4
def test_weekly_summary_open_and_closed():
    result = weekly_summary(_rows(), _incidents())
    assert result["open"] == 2
    assert result["closed"] == 2
def test_weekly_summary_top_ips():
    result = weekly_summary(_rows(), _incidents())
    assert result["top_ips"][0] == {"ip": "203.0.113.99", "count": 2}
def test_weekly_summary_top_rules():
    result = weekly_summary(_rows(), _incidents())
    assert result["top_rules"][0] == {"rule": "failed login", "count": 2}
def test_weekly_summary_closed_reasons():
    result = weekly_summary(_rows(), _incidents())
    assert result["closed_reasons"]["True positive"] == 1
    assert result["closed_reasons"]["False positive"] == 2
def test_weekly_summary_incidents():
    result = weekly_summary(_rows(), _incidents())
    assert result["incidents"]["total"] == 2
    assert result["incidents"]["open"] == 1
    assert result["incidents"]["closed"] == 1
def test_weekly_summary_by_severity():
    result = weekly_summary(_rows(), _incidents())
    assert result["by_severity"]["high"] == 2
    assert result["by_severity"]["medium"] == 1
    assert result["by_severity"]["low"] == 1
def test_weekly_summary_empty():
    result = weekly_summary([], [])
    assert result["total"] == 0
    assert result["top_ips"] == []
    assert result["incidents"]["total"] == 0
