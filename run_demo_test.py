import threading
import time
import urllib.request
import urllib.error
from pathlib import Path
from demo_site import Handler, LOG_PATH
from detector import check_df, parse_log
BASE_DIR = Path(__file__).parent
NORMAL_IPS = ["192.168.1.10", "192.168.1.11", "10.0.0.5"]
def request(base, method, path, data=None, ip="192.168.1.10"):
    req = urllib.request.Request(base + path, data=data, method=method, headers={"X-Forwarded-For": ip})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
            return resp.status
    except urllib.error.HTTPError as e:
        e.read()
        return e.code
    except Exception:
        return 0
def drive_traffic(base):
    counts = {}
    n = [0]
    def hit(method, path, times, data=None, ip=None):
        for _ in range(times):
            use_ip = ip or NORMAL_IPS[n[0] % len(NORMAL_IPS)]
            n[0] += 1
            status = request(base, method, path, data, use_ip)
            counts[status] = counts.get(status, 0) + 1
    hit("GET", "/", 5)
    hit("GET", "/home", 5)
    hit("GET", "/movies", 5)
    hit("GET", "/search?q=action", 3)
    hit("GET", "/api/movies", 2)
    hit("GET", "/login", 1)
    hit("POST", "/login", 14, data=b"user=admin&password=wrong", ip="203.0.113.99")
    hit("GET", "/admin/.env", 3, ip="198.51.100.7")
    hit("GET", "/admin", 2, ip="198.51.100.7")
    hit("GET", "/wp-admin", 1, ip="198.51.100.7")
    hit("GET", "/error", 3)
    hit("GET", "/download/backup.zip", 1, ip="10.0.0.6")
    return counts
def main():
    from http.server import ThreadingHTTPServer
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    LOG_PATH.write_text("", encoding="utf-8")
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    counts = drive_traffic(base)
    time.sleep(1)
    server.shutdown()
    print(f"Requests by status: {counts}")
    df = parse_log(LOG_PATH)
    df = check_df(df)
    bad = df[df["anomaly"]]
    print(f"Total lines: {len(df)}")
    print(f"Flagged lines: {len(bad)}")
    print(f"Rule flags: {int(df['rule_flag'].sum())}")
    print(f"Model flags: {int(df['model_flag'].sum())}")
    print(f"Text model flags: {int(df['text_flag'].sum())}")
    print(f"Security flags: {int(df['sec_flag'].sum())}")
    print(f"Baseline flags: {int(df['baseline_flag'].sum())}")
    print(f"Autoencoder flags: {int(df['auto_flag'].sum())}")
    print(f"Brute force lines: {int((df['sec_rule'] == 'brute-force T1110.001').sum())}")
    print(f"Admin path lines: {int((df['is_admin'] == 1).sum())}")
    print(f"Server error lines: {int((df['status'] >= 500).sum())}")
    print(f"Big download lines: {int((df['size'] > 500000).sum())}")
    for reason, count in bad["reason"].value_counts().head(10).items():
        print(f"  {count} x {reason}")
    return {"total": int(len(df)), "flagged": int(len(bad))}
if __name__ == "__main__":
    main()
