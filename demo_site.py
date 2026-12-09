import argparse
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
BASE_DIR = Path(__file__).parent
LOG_PATH = BASE_DIR / "demo_logs" / "demo_access.log"
LOCK = threading.Lock()
def log_line(ip, method, path, status, size):
    now = datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    clean_path = str(path).replace("\n", "_").replace("\r", "_")
    line = f'{ip} - - [{now}] "{method} {clean_path} HTTP/1.1" {status} {size}\n'
    with LOCK:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line)
class Handler(BaseHTTPRequestHandler):
    def _send(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        ip = self.headers.get("X-Forwarded-For") or self.client_address[0]
        log_line(ip, self.command, self.path, status, len(body))
    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/home", "/movies", "/search", "/api/movies", "/login"):
            self._send(200, b"<html><body><h1>Demo site</h1></body></html>")
        elif path == "/error":
            self._send(500, b"<html><body><h1>Server error</h1></body></html>")
        elif path == "/download/backup.zip":
            self._send(200, b"0" * 950000)
        elif path in ("/admin", "/admin/.env", "/wp-admin", "/.git/config", "/backup.zip"):
            self._send(404, b"<html><body><h1>Not found</h1></body></html>")
        else:
            self._send(404, b"<html><body><h1>Not found</h1></body></html>")
    def do_POST(self):
        path = self.path.split("?")[0]
        if path == "/login":
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            self._send(401, b"<html><body><h1>Wrong password</h1></body></html>")
        else:
            self._send(404, b"<html><body><h1>Not found</h1></body></html>")
    def log_message(self, fmt, *args):
        return
def run_server(port, log_path):
    global LOG_PATH
    LOG_PATH = Path(log_path)
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    LOG_PATH.write_text("", encoding="utf-8")
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Demo site on http://127.0.0.1:{server.server_address[1]}")
    print(f"Logs go to {LOG_PATH}")
    server.serve_forever()
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--log", default=str(LOG_PATH))
    args = parser.parse_args()
    run_server(args.port, args.log)
if __name__ == "__main__":
    main()
