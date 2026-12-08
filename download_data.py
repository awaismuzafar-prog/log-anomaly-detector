import urllib.request
from pathlib import Path
FILES = {\
    "HDFS_2k.log": "https://raw.githubusercontent.com/logpai/loghub/master/HDFS/HDFS_2k.log",\
    "BGL_2k.log": "https://raw.githubusercontent.com/logpai/loghub/master/BGL/BGL_2k.log",\
}
def main():
    data = Path("data")
    data.mkdir(exist_ok=True)
    for name, url in FILES.items():
        out = data / name
        print(f"Downloading {name}...")
        last = None
        for attempt in range(3):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "log-anomaly-detector"})
                with urllib.request.urlopen(req, timeout=30) as resp, open(out, "wb") as f:
                    f.write(resp.read())
                last = None
                break
            except Exception as exc:
                last = exc
        if last is not None:
            raise last
        print(f"Saved {out}, {out.stat().st_size} bytes")
if __name__ == "__main__":
    main()
