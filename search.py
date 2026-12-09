from datetime import datetime, timezone
def _as_text(value):
    if value is None:
        return ""
    return str(value)
def _as_lower(value):
    return _as_text(value).lower()
def _parse_time(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed
def _row_time(row):
    for key in ("time", "created_at", "timestamp", "first_seen"):
        if key in row and row[key]:
            parsed = _parse_time(row[key])
            if parsed is not None:
                return parsed
    return None
def _match_query(row, query):
    needle = str(query).strip().lower()
    if not needle:
        return True
    hay = " ".join([_as_lower(row.get("ip")), _as_lower(row.get("path")), _as_lower(row.get("status")), _as_lower(row.get("reason")), _as_lower(row.get("severity"))])
    return needle in hay
def search_anomalies(rows, query=None, ip=None, path=None, status=None, severity=None, from_time=None, to_time=None):
    start = _parse_time(from_time) if from_time else None
    end = _parse_time(to_time) if to_time else None
    found = []
    for row in rows or []:
        if query and not _match_query(row, query):
            continue
        if ip and str(ip).strip().lower() not in _as_lower(row.get("ip")):
            continue
        if path and str(path).strip().lower() not in _as_lower(row.get("path")):
            continue
        if status is not None and str(status).strip() != "" and str(status).strip() != _as_text(row.get("status")).strip():
            continue
        if severity and str(severity).strip().lower() != _as_lower(row.get("severity")).strip():
            continue
        moment = _row_time(row)
        if start is not None and (moment is None or moment < start):
            continue
        if end is not None and (moment is None or moment > end):
            continue
        found.append(row)
    return found
