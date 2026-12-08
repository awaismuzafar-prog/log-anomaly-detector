import numpy as np
import pandas as pd
ADMIN_WORDS = ["admin", ".env", "wp-admin", "config", "backup", ".git"]
ERROR_WORDS = ["exception", "error", "failed", "failure", "timeout", "warn", "not found"]
BIG_SIZE = 500000
def add_features(df):
    df = df.copy()
    hour = pd.to_datetime(df["time"], format="%d/%b/%Y:%H:%M:%S %z", errors="coerce").dt.hour
    hour_hdfs = pd.to_datetime(df["time"], format="%y%m%d %H%M%S", errors="coerce").dt.hour
    hour_bgl = pd.to_datetime(df["time"], format="%Y-%m-%d-%H.%M.%S.%f", errors="coerce").dt.hour
    df["hour"] = hour.fillna(hour_hdfs).fillna(hour_bgl).fillna(12)
    df["path_len"] = df["path"].str.len()
    if "message" not in df.columns:
        df["message"] = df["path"]
    df["message"] = df["message"].fillna("")
    df["msg_len"] = df["message"].str.len()
    df["msg_digits"] = df["message"].str.count(r"\d")
    df["has_error_word"] = df["message"].str.lower().apply(lambda m: 1 if any(w in m for w in ERROR_WORDS) else 0)
    df["is_admin"] = df["path"].str.lower().apply(lambda p: 1 if any(w in p for w in ADMIN_WORDS) else 0)
    df["is_error"] = (df["status"] >= 500).astype(int)
    df["is_fail"] = ((df["status"] == 401) | (df["status"] == 403)).astype(int)
    df["is_not_found"] = (df["status"] == 404).astype(int)
    ip_counts = df["ip"].value_counts()
    df["ip_total"] = df["ip"].map(ip_counts)
    fail_counts = df[df["is_fail"] == 1]["ip"].value_counts()
    df["ip_fails"] = df["ip"].map(fail_counts).fillna(0)
    fail_hour = df[df["is_fail"] == 1].groupby(["ip", "hour"]).size().to_dict()
    df["ip_hour_fails"] = [int(fail_hour.get((ip, hour), 0)) for ip, hour in zip(df["ip"], df["hour"])]
    df["ip_3h_fails"] = [int(sum(fail_hour.get((ip, hour - k), 0) for k in range(3))) for ip, hour in zip(df["ip"], df["hour"])]
    df["size_log"] = np.log1p(df["size"].clip(lower=0))
    return df
def explain(row, big_size=BIG_SIZE):
    reasons = []
    if "level" in row and row["level"] in ("WARN", "ERROR", "FATAL"):
        reasons.append(f"log level {row['level']}")
    if row["status"] >= 500 and "level" not in row:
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
