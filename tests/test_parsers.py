from parsers import parse_line
\
APACHE = '192.168.1.10 - - [07/Dec/2026:09:09:30 +0000] "GET /home HTTP/1.1" 200 1234'
\
\
def test_apache_parses():
    row = parse_line(APACHE)
    assert row["ip"] == "192.168.1.10"
    assert row["method"] == "GET"
    assert row["path"] == "/home"
    assert row["status"] == 200
def test_bad_line_returns_none():
    assert parse_line("not a log line at all") is None
def test_bgl_parses():
    line = "- 1117838570 2005.06.03 R02-M1-N0-C:J12-U11 2005-06-03-15.42.50.675872 R02-M1-N0-C:J12-U11 RAS KERNEL INFO instruction cache parity error corrected"
    row = parse_line(line)
    assert row["source"] == "bgl"
    assert row["level"] == "INFO"
    assert row["path"] == "KERNEL"
def test_bgl_file_parses_2000():
    from detector import parse_log
    df = parse_log("data/BGL_2k.log")
    assert len(df) == 2000
