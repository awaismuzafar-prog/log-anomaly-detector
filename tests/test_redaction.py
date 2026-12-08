from redaction import redact
\
\
def test_email_redacted():
    assert "[EMAIL]" in redact("user awais@example.com logged in")
def test_password_redacted():
    out = redact("login?password=hunter2")
    assert "hunter2" not in out
    assert "[REDACTED]" in out
def test_clean_text_unchanged():
    assert redact("GET /home 200") == "GET /home 200"
def test_hdfs_line_not_redacted():
    line = "081109 203615 148 INFO dfs.DataNode$PacketResponder: PacketResponder 1 for block blk_38865049064139660 terminating"
    assert redact(line) == line
def test_hdfs_parses_2000_after_redaction():
    from detector import parse_log
    df = parse_log("data/HDFS_2k.log")
    assert len(df) == 2000
def test_card_number_redacted():
    assert "[CARD]" in redact("card 4111 1111 1111 1111 charged")
