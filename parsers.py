import json
import re
APACHE_PATTERN = re.compile(r'(?P<ip>\S+) - - \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) HTTP/[^"]+" (?P<status>\d+) (?P<size>\d+|-)\s*$')
NGINX_PATTERN = re.compile(r'(?P<ip>\S+) - - \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) HTTP/[^"]+" (?P<status>\d+) (?P<size>\d+|-) "(?P<referrer>[^"]*)" "(?P<agent>[^"]*)"\s*$')
HDFS_PATTERN = re.compile(r'(?P<date>\d{6}) (?P<time>\d{6}) (?P<pid>\d+) (?P<level>INFO|WARN|ERROR|FATAL) (?P<component>\S+): (?P<message>.*)')
BGL_PATTERN = re.compile(r'^\S+\s+\d+\s+[\d.]+\s+\S+\s+(?P<when>\d{4}-\d{2}-\d{2}-\d{2}\.\d{2}\.\d{2}\.\d+)\s+\S+\s+\S+\s+(?P<component>\S+)\s+(?P<level>INFO|WARNING|ERROR|FATAL|SEVERE|DEBUG)\s+(?P<message>.*)$')
IP_RE = re.compile(r'(\d+\.\d+\.\d+\.\d+)')
CSV_IP_RE = re.compile(r'^(\d+\.\d+\.\d+\.\d+),')
def _safe_int(value, default):
    try:
        if value is None:
            return default
        if isinstance(value, str) and value.strip() == "":
            return default
        return int(value)
    except (TypeError, ValueError):
        return default
def _safe_size(value):
    if value == "-":
        return 0
    return int(value)
def parse_apache(line):
    m = APACHE_PATTERN.match(line)
    if not m:
        return None
    d = m.groupdict()
    return {"ip": d["ip"], "time": d["time"], "method": d["method"], "path": d["path"], "status": int(d["status"]), "size": _safe_size(d["size"]), "agent": "", "source": "apache", "line": line}
def parse_nginx(line):
    m = NGINX_PATTERN.match(line)
    if not m:
        return None
    d = m.groupdict()
    return {"ip": d["ip"], "time": d["time"], "method": d["method"], "path": d["path"], "status": int(d["status"]), "size": _safe_size(d["size"]), "agent": d["agent"], "source": "nginx", "line": line}
def parse_json(line):
    try:
        d = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(d, dict):
        return None
    if "ip" not in d or "path" not in d:
        return None
    return {"ip": str(d["ip"]), "time": str(d.get("time", "")), "method": str(d.get("method", "GET")), "path": str(d["path"]), "status": _safe_int(d.get("status", 200), 200), "size": _safe_int(d.get("size", 0), 0), "agent": str(d.get("agent", "")), "source": "json", "line": line}
def parse_hdfs(line):
    m = HDFS_PATTERN.match(line)
    if not m:
        return None
    d = m.groupdict()
    ip_match = IP_RE.search(d["message"])
    return {"ip": ip_match.group(1) if ip_match else "", "time": d["date"] + " " + d["time"], "method": "", "path": d["component"], "status": 200, "size": len(d["message"]), "agent": "", "source": "hdfs", "level": d["level"], "message": d["message"], "line": line}
def parse_bgl(line):
    m = BGL_PATTERN.match(line)
    if not m:
        return None
    d = m.groupdict()
    ip_match = IP_RE.search(d["message"])
    return {"ip": ip_match.group(1) if ip_match else "", "time": d["when"], "method": "", "path": d["component"], "status": 200, "size": len(d["message"]), "agent": "", "source": "bgl", "level": d["level"], "message": d["message"], "line": line}
def parse_csv(line):
    if not CSV_IP_RE.match(line):
        return None
    parts = [p.strip() for p in line.split(",")]
    if len(parts) < 6:
        return None
    try:
        return {"ip": parts[0], "time": parts[1], "method": parts[2], "path": parts[3], "status": int(parts[4]), "size": int(parts[5]), "agent": "", "source": "csv", "line": line}
    except (TypeError, ValueError):
        return None
def parse_line(line):
    line = line.strip()
    if not line:
        return None
    if line.startswith("{"):
        return parse_json(line)
    row = parse_apache(line)
    if row:
        return row
    row = parse_nginx(line)
    if row:
        return row
    row = parse_hdfs(line)
    if row:
        return row
    row = parse_bgl(line)
    if row:
        return row
    return parse_csv(line)
def detect_format(path):
    counts = {"apache": 0, "nginx": 0, "json": 0, "hdfs": 0, "bgl": 0, "csv": 0, "bad": 0}
    order = ["json", "apache", "nginx", "hdfs", "bgl", "csv", "bad"]
    with open(path, encoding="utf-8", errors="ignore") as f:
        for i, line in enumerate(f):
            if i >= 1000:
                break
            row = parse_line(line)
            if row is None:
                counts["bad"] += 1
            else:
                counts[row["source"]] += 1
    best = "bad"
    best_count = -1
    for name in order:
        if counts[name] > best_count:
            best = name
            best_count = counts[name]
    return best, counts
