import argparse
import shutil
import sys
import urllib.request
from pathlib import Path
from detector import check_df, parse_log
from parsers import detect_format
BASE_DIR = Path(__file__).parent
MAX_MB = 50
def download_log(url, output, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "LogAnomalyDetector/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(MAX_MB * 1024 * 1024 + 1)
    if len(data) > MAX_MB * 1024 * 1024:
        raise ValueError(f"Log file is over {MAX_MB} MB.")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(data)
    return output
def check_file(path):
    fmt, counts = detect_format(path)
    print(f"Detected format: {fmt} {counts}")
    df = parse_log(path)
    if len(df) == 0:
        print("No lines could be parsed. Check the log format.")
        return {"total": 0, "flagged": 0, "format": fmt}
    df = check_df(df)
    bad = df[df["anomaly"]].copy()
    out = BASE_DIR / "output"
    out.mkdir(exist_ok=True)
    cols = ["ip", "time", "method", "path", "status", "size", "reason", "models", "line"]
    if "level" in bad.columns:
        cols = ["level"] + cols
    bad[cols].to_csv(out / "anomalies.csv", index=False)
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
        for ip, count in bad["ip"].value_counts().head(5).items():
            f.write(f"  {ip}: {count}\n")
    print(f"Flagged {len(bad)} lines out of {len(df)}.")
    print("Wrote output/anomalies.csv and output/report.txt")
    return {"total": int(len(df)), "flagged": int(len(bad)), "format": fmt}
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="")
    parser.add_argument("--file", default="")
    parser.add_argument("--output", default="")
    args = parser.parse_args()
    if args.url:
        name = args.url.rstrip("/").split("/")[-1] or "website.log"
        output = Path(args.output) if args.output else BASE_DIR / "downloaded_logs" / name
        path = download_log(args.url, output)
        print(f"Downloaded {args.url} to {path}")
        return check_file(path)
    if args.file:
        return check_file(Path(args.file))
    print("Usage: python fetch_website_logs.py --url https://example.com/access.log")
    print("   or: python fetch_website_logs.py --file /var/log/nginx/access.log")
    sys.exit(2)
if __name__ == "__main__":
    main()
