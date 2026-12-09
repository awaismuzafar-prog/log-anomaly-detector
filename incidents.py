from datetime import datetime, timedelta, timezone
WINDOW_MINUTES = 60
FORMATS = ["%d/%b/%Y:%H:%M:%S %z", "%y%m%d %H%M%S", "%Y-%m-%d-%H.%M.%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"]
def parse_time(text):
    if not text:
        return None
    value = str(text).strip()
    for fmt in FORMATS:
        try:
            parsed = datetime.strptime(value, fmt)
            if parsed.tzinfo is not None:
                parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
            return parsed
        except ValueError:
            continue
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed
    except ValueError:
        return None
def group_key(row):
    rule = str(row.get("sec_rule", "") or "").strip()
    if not rule:
        reason = str(row.get("reason", "") or "")
        if ": " in reason:
            head = reason.split(": ", 1)[0]
            if len(head) <= 60 and ("T1" in head or "T10" in head or "brute" in head or "spray" in head or "stuffing" in head or "burst" in head or "download" in head or "rare" in head):
                rule = head
    if not rule:
        rule = "anomaly"
    template = str(row.get("template", "") or "").strip()
    if not template:
        template = str(row.get("path", "")) + " " + str(row.get("status", ""))
    ip = str(row.get("ip", "") or "")
    return rule + "|" + template + "|" + ip
def group_incidents(rows, window_minutes=WINDOW_MINUTES):
    ordered = []
    for row in rows:
        item = dict(row)
        item["_when"] = parse_time(item.get("time", ""))
        ordered.append(item)
    ordered.sort(key=lambda r: (r["_when"] is None, r["_when"] or datetime.min, int(r.get("id", 0) or 0)))
    groups = {}
    order = []
    for row in ordered:
        key = group_key(row)
        current = groups.get(key)
        when = row["_when"]
        if current is None or (when is None and current["_first_when"] is not None) or (when is not None and current["_first_when"] is not None and when - current["_first_when"] > timedelta(minutes=window_minutes)):
            current = {"key": key, "rule": key.split("|", 1)[0], "ip": str(row.get("ip", "") or ""), "template": str(row.get("template", "") or row.get("path", "")), "first_seen": str(row.get("time", "") or ""), "last_seen": str(row.get("time", "") or ""), "count": 0, "anomaly_ids": [], "representative": dict(row), "_first_when": when}
            current["representative"].pop("_when", None)
            groups[key + "#" + str(len(order))] = current
            order.append(current)
            groups[key] = current
        current["count"] += 1
        current["last_seen"] = str(row.get("time", "") or current["last_seen"])
        anomaly_id = row.get("id")
        if anomaly_id is not None:
            current["anomaly_ids"].append(int(anomaly_id))
        if when is not None and current["_first_when"] is None:
            current["_first_when"] = when
            current["first_seen"] = str(row.get("time", "") or current["first_seen"])
    result = []
    for group in order:
        group = dict(group)
        group.pop("_first_when", None)
        result.append(group)
    return result
