\
\
\
\
import random
from datetime import datetime, timedelta
\
random.seed(42)
\
IPS = ["192.168.1.10", "192.168.1.11", "192.168.1.12", "10.0.0.5", "10.0.0.6"]
PATHS = ["/", "/home", "/movies", "/search?q=action", "/login", "/profile", "/api/movies"]
METHODS = ["GET", "GET", "GET", "POST"]
STATUSES = [200, 200, 200, 200, 200, 200, 200, 404, 301]
\
\
def normal_line(now):
    ip = random.choice(IPS)
    method = random.choice(METHODS)
    path = random.choice(PATHS)
    status = random.choice(STATUSES)
    size = random.randint(500, 8000)
    date = now.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{date}] "{method} {path} HTTP/1.1" {status} {size}'
def strange_line(now):
    kind = random.choice(["brute", "error", "scan", "big"])
    date = now.strftime("%d/%b/%Y:%H:%M:%S +0000")
    if kind == "brute":
        \
        return f'203.0.113.99 - - [{date}] "POST /login HTTP/1.1" 401 210'
    if kind == "error":
        return f'192.168.1.11 - - [{date}] "GET /api/movies HTTP/1.1" 500 900'
    if kind == "scan":
        return f'198.51.100.7 - - [{date}] "GET /admin/.env HTTP/1.1" 404 180'
    return f'10.0.0.6 - - [{date}] "GET /download/backup.zip HTTP/1.1" 200 950000'
def main():
    start = datetime(2026, 12, 7, 9, 0, 0)
    lines = []
    for i in range(1000):
        now = start + timedelta(seconds=i * 30)
        if i % 20 == 19:
            lines.append(strange_line(now))
        else:
            lines.append(normal_line(now))
    with open("sample_logs/access.log", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("Wrote 1000 lines to sample_logs/access.log")
if __name__ == "__main__":
    main()
