import os
import sys
import time
import pandas as pd
from config import BASE_DIR
from detector import check_df
from parsers import parse_line
from redaction import redact
def check_batch(rows):
    if len(rows) < 100:
        return False
    df = pd.DataFrame(rows)
    df = check_df(df)
    for _, row in df[df["anomaly"]].iterrows():
        print(f"ALERT {row['ip']} {row['path']} {row['status']}: {row['reason']}", flush=True)
    return True
def main():
    path = sys.argv[1] if len(sys.argv) > 1 else str(BASE_DIR / "sample_logs" / "access.log")
    print(f"Watching {path}. Press Ctrl+C to stop.")
    buffer = []
    f = open(path, encoding="utf-8", errors="ignore")
    f.seek(0, 2)
    inode = os.fstat(f.fileno()).st_ino
    try:
        while True:
            try:
                new_inode = os.stat(path).st_ino
                size = os.stat(path).st_size
                if new_inode != inode or size < f.tell():
                    f.close()
                    f = open(path, encoding="utf-8", errors="ignore")
                    inode = new_inode
            except FileNotFoundError:
                time.sleep(2)
                continue
            lines = []
            while len(lines) < 100:
                line = f.readline()
                if not line:
                    break
                lines.append(line)
            for line in lines:
                row = parse_line(redact(line))
                if row:
                    buffer.append(row)
            if buffer:
                if check_batch(buffer):
                    buffer = []
            time.sleep(2)
    finally:
        f.close()
if __name__ == "__main__":
    main()
