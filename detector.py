import sys
from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest
try:
    from threadpoolctl import threadpool_limits
except Exception:
    import contextlib
    def threadpool_limits(n):
        return contextlib.nullcontext()
from autoencoder import auto_result
from baseline import ewma_flags
from config import BASE_DIR, CONTAMINATION
from features import BIG_SIZE, add_features, explain
from parsers import detect_format, parse_line
from redaction import redact
from security import security_flags
from templates import template_counts
from text_model import text_flags
MODEL_FEATURES = ["hour", "status", "size_log", "path_len", "is_admin", "ip_fails", "msg_len", "has_error_word"]
def parse_log(path):
    rows = []
    bad = 0
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = redact(line)
            row = parse_line(line)
            if row is None:
                bad += 1
                continue
            rows.append(row)
    print(f"Parsed {len(rows)} lines, skipped {bad} bad lines.")
    return pd.DataFrame(rows)
def rule_flags(df, big_size=BIG_SIZE):
    df = df.copy()
    df["rule_flag"] = False
    df.loc[df["status"] >= 500, "rule_flag"] = True
    df.loc[df["is_admin"] == 1, "rule_flag"] = True
    df.loc[(df["ip_3h_fails"] >= 5) & (df["is_fail"] == 1), "rule_flag"] = True
    df.loc[df["size"] > big_size, "rule_flag"] = True
    return df
def latest_model_path(source):
    models_dir = BASE_DIR / "models"
    if not models_dir.exists():
        return None
    files = list(models_dir.glob(f"model_{source}_v*.joblib"))
    if not files:
        return None
    def version(p):
        try:
            return int(p.stem.split("_v")[1])
        except (IndexError, ValueError):
            return 0
    return max(files, key=version)
def model_flags(df, contamination=CONTAMINATION):
    df = df.copy()
    if len(df) == 0:
        df["model_flag"] = pd.Series([], dtype=bool, index=df.index)
        return df
    feats = df[MODEL_FEATURES]
    source = ""
    if "source" in df.columns:
        modes = df["source"].mode()
        if len(modes):
            source = str(modes.iloc[0])
    path = latest_model_path(source)
    model = None
    if path is not None:
        try:
            model = joblib.load(path)
        except Exception:
            model = None
    if model is None:
        model = IsolationForest(contamination=contamination, random_state=42)
        with threadpool_limits(1):
            df["model_flag"] = model.fit_predict(feats) == -1
    else:
        try:
            with threadpool_limits(1):
                df["model_flag"] = model.predict(feats) == -1
        except Exception:
            fresh = IsolationForest(contamination=contamination, random_state=42)
            with threadpool_limits(1):
                df["model_flag"] = fresh.fit_predict(feats) == -1
    return df
def check_df(df, noise_pairs=None):
    import database
    settings = database.get_model_settings()
    big_size = settings["big_size"]
    contamination = settings["contamination"]
    df = add_features(df)
    df = template_counts(df)
    df = rule_flags(df, big_size=big_size)
    df = model_flags(df, contamination=contamination)
    df["text_flag"] = text_flags(df, contamination)
    df = security_flags(df, big_size=big_size)
    df["baseline_flag"] = ewma_flags(df)
    auto_flags, auto_errors = auto_result(df, contamination)
    df["auto_flag"] = auto_flags
    df["auto_error"] = auto_errors
    df["anomaly"] = (df["rule_flag"] | df["model_flag"] | df["text_flag"] | df["sec_flag"] | df["baseline_flag"] | df["auto_flag"] | (df["template_rare"] & (df["model_flag"] | df["text_flag"])))
    df["models"] = df.apply(lambda r: ", ".join([name for name, flag in (("Rule", r["rule_flag"]), ("Isolation Forest", r["model_flag"]), ("TF-IDF", r["text_flag"]), ("Autoencoder", r["auto_flag"]), ("Security", r["sec_flag"]), ("Baseline", r["baseline_flag"])) if flag]), axis=1)
    df["reason"] = df.apply(lambda r: explain(r, big_size=big_size), axis=1)
    df.loc[df["sec_flag"], "reason"] = (df.loc[df["sec_flag"], "sec_rule"] + ": " + df.loc[df["sec_flag"], "reason"])
    if noise_pairs:
        mask = df.apply(lambda r: (str(r.get("ip", "")), str(r.get("path", ""))) in noise_pairs, axis=1)
        df.loc[mask & df["anomaly"], "reason"] = df.loc[mask & df["anomaly"], "reason"] + "; marked noise before"
        df.loc[mask, "anomaly"] = False
    return df
def main():
    if len(sys.argv) < 2:
        print("Usage: python detector.py sample_logs/access.log")
        return
    log_path = sys.argv[1]
    fmt, counts = detect_format(log_path)
    print(f"Detected format: {fmt} {counts}")
    df = parse_log(log_path)
    if len(df) == 0:
        print("No lines could be parsed. Check the log format.")
        return
    df = check_df(df)
    out = BASE_DIR / "output"
    out.mkdir(exist_ok=True)
    bad = df[df["anomaly"]].copy()
    cols = ["ip", "time", "method", "path", "status", "size", "reason", "models", "line"]
    if "level" in bad.columns:
        cols = ["level"] + cols
    bad[cols].to_csv(out / "anomalies.csv", index=False)
    top_ips = bad["ip"].value_counts().head(5)
    with open(out / "report.txt", "w", encoding="utf-8") as f:
        f.write(f"Format: {fmt}\n")
        f.write(f"Total lines: {len(df)}\n")
        f.write(f"Flagged lines: {len(bad)}\n")
        f.write(f"Rule flags: {int(df['rule_flag'].sum())}\n")
        f.write(f"Model flags: {int(df['model_flag'].sum())}\n")
        f.write(f"Text model flags: {int(df['text_flag'].sum())}\n")
        f.write(f"Security flags: {int(df['sec_flag'].sum())}\n")
        f.write(f"Baseline flags: {int(df['baseline_flag'].sum())}\n")
        f.write(f"Autoencoder flags: {int(df['auto_flag'].sum())}\n")
        f.write("Top IPs in flagged lines:\n")
        for ip, count in top_ips.items():
            f.write(f"  {ip}: {count}\n")
    print(f"Flagged {len(bad)} lines out of {len(df)}.")
    print("Wrote output/anomalies.csv and output/report.txt")
if __name__ == "__main__":
    main()
