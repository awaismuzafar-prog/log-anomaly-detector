\
\
\
\
import json
import random
\
random.seed(7)
\
IPS = ["192.168.1.10", "192.168.1.11", "10.0.0.5"]
\
\
def main():
    lines = []
    for i in range(200):
        row = {\
            "ip": random.choice(IPS),\
            "time": "07/Dec/2026:10:00:00 +0000",\
            "method": "GET",\
            "path": random.choice(["/home", "/movies", "/search?q=comedy"]),\
            "status": 200,\
            "size": random.randint(500, 5000),\
            "agent": "Mozilla/5.0",\
        }
        if i % 25 == 24:
            row["ip"] = "203.0.113.99"
            row["path"] = "/login"
            row["method"] = "POST"
            row["status"] = 401
        lines.append(json.dumps(row))
    with open("sample_logs/app.jsonl", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("Wrote 200 lines to sample_logs/app.jsonl")
if __name__ == "__main__":
    main()
