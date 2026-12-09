from reports import risk_score, risk_scores
def _row(ip, severity, security_flag=False):
    return {"ip": ip, "severity": severity, "security_flag": security_flag}
def _rows():
    return [_row("203.0.113.99", "high"), _row("203.0.113.99", "medium"), _row("198.51.100.7", "low"), _row("198.51.100.7", "low"), _row("10.0.0.6", "critical")]
def test_high_is_three_and_medium_is_two():
    assert risk_score("203.0.113.99", _rows()) == 5
def test_low_is_one():
    assert risk_score("198.51.100.7", _rows()) == 2
def test_critical_is_four():
    assert risk_score("10.0.0.6", _rows()) == 4
def test_unknown_ip_is_zero():
    assert risk_score("8.8.8.8", _rows()) == 0
def test_security_flag_adds_two_once():
    rows = [_row("203.0.113.99", "high", True), _row("203.0.113.99", "high", True)]
    assert risk_score("203.0.113.99", rows) == 8
def test_security_flag_on_one_row_only():
    rows = [_row("203.0.113.99", "low", True), _row("203.0.113.99", "low")]
    assert risk_score("203.0.113.99", rows) == 4
def test_sorted_list_highest_first():
    ranked = risk_scores(_rows())
    assert ranked[0]["ip"] == "203.0.113.99"
    assert ranked[0]["score"] == 5
    assert ranked[1]["ip"] == "10.0.0.6"
    assert ranked[1]["score"] == 4
    assert ranked[2]["ip"] == "198.51.100.7"
    assert ranked[2]["score"] == 2
def test_no_ip_returns_sorted_list():
    ranked = risk_score(None, _rows())
    assert isinstance(ranked, list)
    assert ranked[0]["score"] >= ranked[-1]["score"]
def test_empty_rows_returns_empty_list():
    assert risk_scores([]) == []
    assert risk_score("203.0.113.99", []) == 0
