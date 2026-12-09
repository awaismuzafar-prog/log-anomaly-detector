from collections import Counter
from datetime import datetime, timedelta, timezone
WEIGHTS = {"critical": 4, "high": 3, "medium": 2, "low": 1}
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
def _row_score(row):
    return WEIGHTS.get(str(row.get("severity") or "").strip().lower(), 0)
def _has_security_flag(row):
    return bool(row.get("security_flag") or row.get("security_flagged") or row.get("is_security"))
def _ip_scores(rows):
    scores = {}
    flagged = set()
    for row in rows or []:
        ip = str(row.get("ip") or "").strip()
        if not ip:
            continue
        scores[ip] = scores.get(ip, 0) + _row_score(row)
        if _has_security_flag(row):
            flagged.add(ip)
    for ip in flagged:
        scores[ip] = scores.get(ip, 0) + 2
    return scores
def _top(counter, limit=5):
    ranked = sorted(counter.items(), key=lambda item: (-item[1], str(item[0])))
    return [{"name": name, "count": count} for name, count in ranked[:limit]]
def risk_scores(rows):
    scores = _ip_scores(rows)
    ranked = [{"ip": ip, "score": score} for ip, score in scores.items()]
    ranked.sort(key=lambda item: (-item["score"], item["ip"]))
    return ranked
def risk_score(ip, rows):
    if ip is None or str(ip).strip() == "":
        return risk_scores(rows)
    scores = _ip_scores(rows)
    return scores.get(str(ip).strip(), 0)
def silence_check(last_run_time, parse_failure_rate):
    last = _parse_time(last_run_time) if last_run_time else None
    now = datetime.now(timezone.utc)
    silent = True
    if last is not None:
        silent = (now - last) > timedelta(hours=24)
    rate = parse_failure_rate
    if rate is None:
        rate = 0
    try:
        rate = float(rate)
    except (TypeError, ValueError):
        rate = 0
    if rate > 1:
        warning = rate > 10
    else:
        warning = rate > 0.10
    if silent and warning:
        message = "No run in the last 24 hours, and parse failures are over 10 percent."
    elif silent:
        message = "No run in the last 24 hours."
    elif warning:
        message = "Parse failures are over 10 percent."
    else:
        message = "Runs are on time and parse failures are low."
    return {"silent": silent, "parse_warning": warning, "message": message}
def weekly_summary(rows, incidents):
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=7)
    recent_rows = []
    for row in rows or []:
        moment = _row_time(row)
        if moment is None or moment >= cutoff:
            recent_rows.append(row)
    recent_incidents = []
    for item in incidents or []:
        moment = _row_time(item)
        if moment is None or moment >= cutoff:
            recent_incidents.append(item)
    by_severity = dict(Counter(str(row.get("severity") or "unknown").strip().lower() for row in recent_rows))
    top_ips = _top(Counter(str(row.get("ip") or "unknown").strip() for row in recent_rows))
    top_ips = [{"ip": item["name"], "count": item["count"]} for item in top_ips]
    top_rules = _top(Counter(str(row.get("reason") or row.get("rule") or "unknown").strip() for row in recent_rows))
    top_rules = [{"rule": item["name"], "count": item["count"]} for item in top_rules]
    closed_reasons = Counter()
    open_count = 0
    closed_count = 0
    for row in recent_rows:
        state = str(row.get("triage_status") or row.get("status") or "open").strip().lower()
        if state == "closed":
            closed_count += 1
            reason = str(row.get("closing_reason") or "no reason").strip()
            closed_reasons[reason] += 1
        elif state == "open":
            open_count += 1
    for item in recent_incidents:
        state = str(item.get("status") or "open").strip().lower()
        if state == "closed":
            reason = str(item.get("closing_reason") or "no reason").strip()
            closed_reasons[reason] += 1
    incident_states = Counter(str(item.get("status") or "open").strip().lower() for item in recent_incidents)
    return {"total": len(recent_rows), "flagged": len(recent_rows), "open": open_count, "closed": closed_count, "by_severity": by_severity, "top_ips": top_ips, "top_rules": top_rules, "closed_reasons": dict(closed_reasons), "incidents": {"total": len(recent_incidents), "open": incident_states.get("open", 0), "acknowledged": incident_states.get("acknowledged", 0), "closed": incident_states.get("closed", 0)}}
