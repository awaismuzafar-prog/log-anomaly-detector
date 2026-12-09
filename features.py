from bisect import bisect_left, bisect_right
import numpy as np
import pandas as pd
ADMIN_WORDS = ["admin", ".env", "wp-admin", "config", "backup", ".git"]
ERROR_WORDS = ["exception", "error", "failed", "failure", "timeout", "warn", "not found"]
BIG_SIZE = 500000
def _to_naive(series):
    try:
        series = series.dt.tz_localize(None)
    except (TypeError, ValueError, AttributeError):
        pass
    try:
        return series.astype("datetime64[us]")
    except (TypeError, ValueError):
        return series
def add_features(df):
    df = df.copy()
    apache_time = _to_naive(pd.to_datetime(df["time"], format="%d/%b/%Y:%H:%M:%S %z", errors="coerce"))
    hdfs_time = _to_naive(pd.to_datetime(df["time"], format="%y%m%d %H%M%S", errors="coerce"))
    bgl_time = _to_naive(pd.to_datetime(df["time"], format="%Y-%m-%d-%H.%M.%S.%f", errors="coerce"))
    iso_time = _to_naive(pd.to_datetime(df["time"], format="%Y-%m-%d %H:%M:%S", errors="coerce"))
    iso_t_time = _to_naive(pd.to_datetime(df["time"], format="%Y-%m-%dT%H:%M:%S", errors="coerce"))
    fallback_time = _to_naive(pd.to_datetime(df["time"], errors="coerce", format="mixed", utc=True))
    parsed_time = apache_time.fillna(hdfs_time).fillna(bgl_time).fillna(iso_time).fillna(iso_t_time).fillna(fallback_time)
    df["hour"] = parsed_time.dt.hour.fillna(12)
    df["path_len"] = df["path"].str.len()
    if "message" not in df.columns:
        df["message"] = df["path"]
    df["message"] = df["message"].fillna("")
    df["msg_len"] = df["message"].str.len()
    df["has_error_word"] = df["message"].str.lower().apply(lambda m: 1 if any(w in m for w in ERROR_WORDS) else 0)
    df["is_admin"] = df["path"].str.lower().apply(lambda p: 1 if any(w in p for w in ADMIN_WORDS) else 0)
    df["is_fail"] = ((df["status"] == 401) | (df["status"] == 403)).astype(int)
    ip_counts = df["ip"].value_counts()
    fail_counts = df[df["is_fail"] == 1]["ip"].value_counts()
    df["ip_fails"] = df["ip"].map(fail_counts).fillna(0)
    fail_hour = df[df["is_fail"] == 1].groupby(["ip", "hour"]).size().to_dict()
    fail_times = {}
    fail_rows = df[df["is_fail"] == 1]
    for ip, when in zip(fail_rows["ip"], parsed_time.loc[fail_rows.index]):
        if pd.notna(when):
            fail_times.setdefault(ip, []).append(when)
    for times in fail_times.values():
        times.sort()
    window = pd.Timedelta(hours=3)
    ip_3h = []
    for ip, when, hour in zip(df["ip"], parsed_time, df["hour"]):
        if pd.notna(when):
            times = fail_times.get(ip, [])
            start = when - window
            ip_3h.append(int(bisect_right(times, when) - bisect_left(times, start)))
        else:
            ip_3h.append(int(sum(fail_hour.get((ip, hour - k), 0) for k in range(3))))
    df["ip_3h_fails"] = ip_3h
    df["size_log"] = np.log1p(df["size"].clip(lower=0))
    return df
def explain(row, big_size=BIG_SIZE):
    reasons = []
    level = row["level"] if "level" in row else None
    level_missing = level is None or pd.isna(level) or str(level).strip() == ""
    if not level_missing and level in ("WARN", "ERROR", "FATAL"):
        reasons.append(f"log level {level}")
    if row["status"] >= 500 and level_missing:
        reasons.append(f"server error {row['status']}")
    if row["is_admin"]:
        reasons.append("admin or secret path")
    if row["ip_fails"] >= 5:
        reasons.append(f"{int(row['ip_fails'])} failed logins from this IP")
    if row["size"] > big_size:
        reasons.append(f"very big response {row['size']} bytes")
    if row["status"] == 404 and row["path_len"] > 30:
        reasons.append("long path that was not found")
    if not reasons:
        reasons.append("model found this line very different from normal")
    return "; ".join(reasons)
