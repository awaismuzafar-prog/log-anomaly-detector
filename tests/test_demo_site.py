import functools
import socket
import threading
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from demo_site import Handler
from detector import check_df, parse_log
from fetch_website_logs import check_file, download_log
from run_demo_test import drive_traffic
def start_demo(tmp_path):
    log_path = tmp_path / "demo_access.log"
    log_path.write_text("", encoding="utf-8")
    import demo_site
    demo_site.LOG_PATH = log_path
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                break
        except OSError:
            time.sleep(0.05)
    return server, f"http://127.0.0.1:{port}", log_path
def test_demo_site_real_traffic(tmp_path):
    server, base, log_path = start_demo(tmp_path)
    try:
        counts = drive_traffic(base)
        assert counts == {200: 22, 401: 14, 404: 6, 500: 3}
        df = parse_log(log_path)
        assert len(df) == 45
        df = check_df(df)
        bad = df[df["anomaly"]]
        assert len(bad) == 24
        assert int((df["sec_rule"] == "brute-force T1110.001").sum()) == 14
        assert int((df["is_admin"] == 1).sum()) == 7
        assert int((df["status"] >= 500).sum()) == 3
        assert int((df["size"] > 500000).sum()) == 1
        assert int((df["ip"] == "203.0.113.99").sum()) == 14
        normal = df[df["ip"].isin(["192.168.1.10", "192.168.1.11", "10.0.0.5"])]
        assert int(normal["anomaly"].sum()) == 3
    finally:
        server.shutdown()
def test_fetch_website_logs_from_url(tmp_path):
    server, base, log_path = start_demo(tmp_path)
    try:
        drive_traffic(base)
        handler = functools.partial(SimpleHTTPRequestHandler, directory=str(tmp_path))
        file_server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        file_thread = threading.Thread(target=file_server.serve_forever, daemon=True)
        file_thread.start()
        file_port = file_server.server_address[1]
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", file_port), timeout=1):
                    break
            except OSError:
                time.sleep(0.05)
        try:
            url = f"http://127.0.0.1:{file_server.server_address[1]}/demo_access.log"
            out = download_log(url, tmp_path / "downloaded.log")
            assert out.read_text(encoding="utf-8").count("\n") == 45
            result = check_file(out)
            assert result == {"total": 45, "flagged": 24, "format": "apache"}
        finally:
            file_server.shutdown()
    finally:
        server.shutdown()
def test_fetch_website_logs_from_file(tmp_path):
    server, base, log_path = start_demo(tmp_path)
    try:
        drive_traffic(base)
        result = check_file(log_path)
        assert result == {"total": 45, "flagged": 24, "format": "apache"}
    finally:
        server.shutdown()
def test_fetch_website_logs_no_input():
    import pytest
    import runpy
    import sys
    sys.argv = ["fetch_website_logs.py"]
    with pytest.raises(SystemExit) as exc:
        runpy.run_path("fetch_website_logs.py", run_name="__main__")
    assert exc.value.code == 2
