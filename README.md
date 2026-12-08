# Log Anomaly Detector

This tool reads server logs and flags strange lines. It finds failed logins, server errors, scans for secret paths, big downloads, and lines that look different from the rest.

## How to run it

Install Python 3.12, 3.13, or 3.14, then run these commands in the project folder:

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn backend:app --reload
```

If pip fails on psycopg, run `pip install "psycopg[binary]==3.3.10"` on its own first, then run `pip install -r requirements.txt` again. Postgres is optional. The app runs on SQLite without it. To skip Postgres, delete the `psycopg[binary]==3.3.10` line from requirements.txt, then run `pip install -r requirements.txt` again.

On Linux or macOS, use `.venv/bin/activate` in place of `.venv\Scripts\activate`.

Open http://127.0.0.1:8000 in a browser. Upload a log file and check the run.

To run it from the command line instead:

```
python detector.py sample_logs/access.log
```

To run the tests:

```
pip install -r requirements-dev.txt
python -m pytest -q
```

## How it works

The code reads Apache, Nginx, JSON, HDFS, BGL, and CSV logs. It finds the format on its own.

Each line is checked in this order:

1. Rules. Status 500 or more, a secret path, 5 or more failed logins from one IP in a 3 hour window, or a response over 500000 bytes.
2. Security rules. Brute force, credential stuffing, password spray, success after a burst, rare hour errors, and big downloads. Each rule has a MITRE ATT&CK id.
3. Three models. An Isolation Forest on numbers like status, size, and hour, a TF-IDF model on the message text, and an autoencoder on the same numbers. The autoencoder is a small neural net with layers of 4, 2, and 4 nodes. It learns to rebuild normal lines and flags lines it rebuilds badly. Each flagged line stores which models flagged it, so the dashboard can show Isolation Forest, TF-IDF, or Autoencoder next to the line.
4. A baseline. It counts each log template per hour and flags a template only when its count jumps to at least 5 times its earlier mean.
5. Feedback. If you mark the same IP and path as noise twice, later runs stop flagging that pair.

Private data is redacted before it is stored. Email addresses, passwords, tokens, Bearer keys, and card numbers are replaced. Card numbers must be 4 groups of 4 digits.

The web page shows total lines, flagged lines, flag rate, and critical count. It has a bar chart of the top bad IPs and a donut chart by severity. You can search by IP, path, status, or reason, filter by severity, and page through the flagged lines. Each line has Real, Noise, and Unsure buttons. You can export the filtered lines as CSV. Pick a from and to time to see only the flagged lines in that time range. Save a search by name to reuse it later, and delete it when you do not need it.

The Model tuning panel lets you change the Isolation Forest contamination and the big download threshold. Save it, and the next upload uses the new values. It also holds the retention setting and buttons to test email alerts and delete old runs now.

The backend has a live WebSocket feed at /ws. When a new run is ready, open dashboards update at once. It also has a health check at /health and Prometheus metrics at /metrics.

Retraining saves one model per log format in models/. The detector loads the model for the format it is checking, if one exists. If no model exists, it fits a fresh one. Retraining also records a test flag rate for each model.

You can watch a live log file with:

```
python tail_logs.py sample_logs/access.log
```

It checks new lines in batches of 100 and prints flagged lines. It handles log rotation.

To retrain on a schedule, run `python scheduler.py`. It retrains daily at 3am by default. Set RETRAIN_HOUR in .env to change the hour.

## Settings

Copy .env.example to .env and change the values. The settings are LOG_LEVEL, LOG_DB_PATH, DATABASE_URL, POSTGRES_USER, POSTGRES_PASSWORD, POSTGRES_DB, POSTGRES_HOST, POSTGRES_PORT, MAX_UPLOAD_MB, CONTAMINATION, RETRAIN_HOUR, API_KEY, LOG_ALERT_WEBHOOK, SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM, ALERT_EMAIL_TO, SMTP_USE_TLS, and RETENTION_DAYS. Leave DATABASE_URL empty to use SQLite. Set it to a Postgres URL to use Postgres.

If API_KEY is set, send it as an X-API-Key header on every endpoint, including the read endpoints, /upload, /retrain, and /feedback. The key is not accepted in a query string or in a JSON body. The WebSocket feed at /ws also needs the key. If it is empty, the endpoints stay open.

If LOG_ALERT_WEBHOOK is set, alerts are sent to that Slack, Discord, or Teams webhook. Alerts are deduped by rule and IP for one hour. The dedup list is saved in alerts_seen.json, so it survives a restart.

If SMTP_HOST, SMTP_FROM, and ALERT_EMAIL_TO are set, an email goes out when a high or critical severity incident is created. One email per incident, deduped for one hour. Use POST /alerts/test-email to check the setup. It sends nothing when SMTP is not set.

Runs older than RETENTION_DAYS are deleted on each upload. The default is 30 days. Set it to 0 to turn auto delete off. POST /maintenance/cleanup deletes old runs by hand. It takes an optional days value in the JSON body.

## Postgres

SQLite is the default. Set DATABASE_URL to use Postgres instead. The code uses the same functions for both. No endpoint changes.

```
DATABASE_URL=postgresql://logdetector:logdetector@localhost:5432/logdetector
```

To use Postgres on your own machine, install Postgres 16, create a user and a database, then start the backend with DATABASE_URL set. The tables are made on first start.

To move old data from SQLite to Postgres, run:

```
DATABASE_URL=postgresql://logdetector:logdetector@localhost:5432/logdetector python migrate.py logs.db
```

The script copies runs, anomalies, feedback, incidents, and incident members, then fixes the id counters. Run it once. It clears the Postgres tables first.

## Docker

```
docker compose up --build
```

The app runs on http://127.0.0.1:8000, Prometheus on http://127.0.0.1:9090, and Grafana on http://127.0.0.1:3000. Grafana login is admin / admin. Docker Compose starts Postgres too, on a named volume called pgdata, with a healthcheck. The api service waits for the database to be healthy, then connects with DATABASE_URL. In Compose the app always uses Postgres. To use SQLite in Compose, remove the db service and the DATABASE_URL line from docker-compose.yml.

## Verified numbers

Checked on 8 Dec 2026, Python 3.12, with the pinned requirements. All 72 tests pass with SQLite. The live Postgres test is skipped unless PG_TEST_URL is set. The psycopg pin was raised to 3.3.10 on 8 Dec 2026, because 3.2.6 has no wheel for Python 3.14 and pip failed with no matching distribution found. All other pins already have Python 3.13 and 3.14 wheels.

- sample_logs/access.log: 1000 lines parsed, 65 flagged, grouped into 35 incidents. Autoencoder flags: 50. Isolation Forest flags: 50. TF-IDF flags: 26.
- sample_logs/app.jsonl: 200 lines parsed, 11 flagged.
- data/HDFS_2k.log: 2000 lines parsed, 165 flagged. Precision 0.485, recall 1.000, F1 0.653. True WARN lines: 80. Caught: 80. False alarms: 85. Autoencoder alone: precision 0.800, recall 1.000, F1 0.889. The flagged count can move by about 12 lines on Windows, because the three small models train with floating point maths that differs by platform. The test checks 155 to 185 flagged, recall 1.000, and precision 0.43 or more, instead of one exact count.
- data/BGL_2k.log: 2000 lines parsed, 218 flagged. Precision 0.578, recall 0.319, F1 0.411. True lines are ERROR, FATAL, and SEVERE: 395. Autoencoder alone: precision 0.618, recall 0.159, F1 0.254.

Run `python evaluate.py data/HDFS_2k.log` to check the HDFS numbers yourself.

## Security

Checked on 8 Dec 2026, after the hardening step. All 72 tests pass. 16 of them are security tests in tests/test_security.py. A live server was also checked. The home page loads. The upload of access.log gave 1000 total and 65 flagged. A file over 50 MB was refused with 413. A .jpg upload was refused with 400. The WebSocket sent the hello message.

These problems were found and fixed.

- Missing security headers. Every response now sends Content-Security-Policy, X-Content-Type-Options nosniff, X-Frame-Options DENY, Referrer-Policy no-referrer, and Permissions-Policy.
- Read endpoints had no key check. /runs, /metrics, /incidents, /triage, and the other read endpoints now need the X-API-Key header when a key is set. Without it they give 401.
- The API key was accepted in a query string or in a JSON body. That leaks the key into logs and URLs. The key is now accepted only as an X-API-Key header.
- SQL injection through id values. A value like 1 OR 1=1 in /runs/1 OR 1=1 now gives 422. An id that does not exist gives 404.
- Stored cross site scripting. A log line can hold a script tag. It is stored, but it is served as JSON, never as HTML. The dashboards use textContent, never innerHTML.
- Path traversal in upload names. Names like ../../etc/passwd now give 400.
- Upload type bypass. Files ending in .jpg, .exe, .php, or .html, files with no extension, and double extensions like access.log.jpg now give 400.
- Empty and binary uploads now give 400.
- Oversize uploads now give 413. The limit is 50 MB, set by MAX_UPLOAD_MB.
- No upload rate limit. The 11th upload from one client in a minute now gives 429.
- Webhook SSRF. A webhook URL could point at a private address, like 127.0.0.1, 10.0.0.5, 192.168.1.1, or the cloud metadata address 169.254.169.254. Only public https hosts are now allowed. The host is resolved with DNS first, and redirects are not followed.
- Stack traces in error replies. Bad JSON and bad log lines now give a clean 422 or 400 with no traceback text. Other unhandled errors give a plain 500 message.
- WebSocket had no key check. /ws now closes the connection without a valid key when a key is set.
- Default Postgres password in .env.example. The example now uses a change-me placeholder.
- Malformed log lines crashed the upload. They now give a 400 error.

## Incidents

Flagged lines are grouped into incidents. Same rule, same IP, and same template within 60 minutes is one incident. Each incident has a count, first seen, last seen, and a representative alert. You can expand an incident to see all its alerts, acknowledge it, close it with a closing reason, or ungroup it. Closing without a reason gives a 400 error.

The backend has GET /incidents, GET /incidents/{id}, POST /incidents/{id}/acknowledge, POST /incidents/{id}/close, and POST /incidents/{id}/ungroup. The close endpoint takes a reason in the query string or in a JSON body, like {"reason": "False positive"}.

## Triage

Every flagged line and every incident has a triage status: open, acknowledged, or closed. New alerts start open. A close needs a reason, picked from a list: True positive, Benign true positive, False positive, or Needs more data. A close without a reason gives a 400 error. A close with a reason that is not on the list also gives a 400 error. The close stores the reason, the time, and who closed it, if you give a name.

The backend has GET /triage?status=open, GET /triage/summary, POST /anomalies/{id}/status, POST /anomalies/bulk-status, POST /triage/bulk-acknowledge, POST /triage/bulk-close, POST /incidents/bulk-acknowledge, and POST /incidents/bulk-close. The summary gives counts by status for anomalies and incidents, for one run or for all runs.

The dashboards show status tabs with counts: All, Open, Acknowledged, Closed. Tick alerts to bulk acknowledge or bulk close them. The bulk close button refuses to close without a reason. The detail drawer shows the triage status, closing reason, who closed it, and when.

Checked on access.log: 65 open at first. After 1 acknowledge, 3 bulk acknowledges, 1 close, and 2 bulk closes, the counts were 58 open, 4 acknowledged, and 3 closed. The counts add up to 65.

## React dashboard

The React dashboard is in frontend/. It has stat cards, a bar chart of top bad IPs, a donut chart by severity, a line chart of flagged lines per run, a runs table, an Incidents section with expand, acknowledge, close, and ungroup, and a flagged lines table with search, severity filter, and 50 rows per page. The flagged lines table has a Models column that shows which models flagged each line, Isolation Forest, TF-IDF, or Autoencoder, and a line under the charts that shows the count for each model in the run. The flagged lines table has triage tabs with counts, checkboxes, bulk acknowledge and bulk close, a closing reason dropdown, and a closed by name box. Each row has Real, Noise, and Unsure buttons, plus Acknowledge and Close. Click a row to open the detail drawer, with IP, path, status, severity, reason, models, raw line, triage status, closing reason, who closed it, and when, and feedback buttons. Export CSV downloads the filtered lines, with a models column. It uses the live WebSocket feed, with reconnect. The same Models column, triage tabs, bulk buttons, and closing reason dropdown are in static/index.html.

Run it after the backend is running:

```
cd frontend
npm install
npm run dev
```

Open http://127.0.0.1:5173. To build it, run `npm run build` in frontend/.

## Real website test

A demo website is in demo_site.py. It serves a small site on port 18080 and writes Apache style logs to demo_logs/demo_access.log. It has pages for home, movies, search, login, and a download. A wrong login gives 401. A secret path gives 404. The error page gives 500. The download is 950000 bytes.

Run the full demo test with one command:

```
python run_demo_test.py
```

It starts the demo site, makes 45 real HTTP requests, then runs the detector on the demo log. The requests are 21 normal page loads, 14 failed logins from 203.0.113.99, 6 secret path scans from 198.51.100.7, 3 server errors, and 1 big download from 10.0.0.6. Normal requests come from 3 normal IPs, so they stay separate from the attacker IPs. The demo site reads X-Forwarded-For for the client IP, like a site behind a proxy.

Checked on 8 Dec 2026: 45 lines parsed, 0 skipped, 24 flagged. Rule flags: 24. Model flags: 1. Text model flags: 1. Security flags: 15. Baseline flags: 0. Autoencoder flags: 4. Brute force lines: 14. Admin path lines: 7. Server error lines: 3. Big download lines: 1. The 24 flagged lines are exactly the 24 attack and error lines. No normal page load was flagged.

To check a real website log, use fetch_website_logs.py. It can download a log file from a URL or read one from disk, then it runs the detector on it and writes output/anomalies.csv and output/report.txt.

```
python fetch_website_logs.py --url https://example.com/access.log
python fetch_website_logs.py --file /var/log/nginx/access.log
```

To check a live log on a Linux server, point tail_logs.py at the log file:

```
python tail_logs.py /var/log/nginx/access.log
```

## Files

- frontend/: React and Vite dashboard, with the run commands in frontend/README.md.
- backend.py: FastAPI app, upload, runs, feedback, metrics, WebSocket feed, triage, and bulk triage.
- detector.py: reads a log file and flags strange lines. check_df runs the full check.
- parsers.py: Apache, Nginx, JSON, HDFS, BGL, and CSV parsers.
- features.py: numbers the models use, and the reason for each flagged line.
- security.py: brute force, stuffing, spray, success after a burst, rare hour, big download.
- templates.py: groups lines into templates by masking numbers and IDs.
- text_model.py: TF-IDF model on message text.
- autoencoder.py: autoencoder model on the numeric features, flags lines with high rebuild error.
- baseline.py: per hour template counts, flags a jump to 5 times the earlier mean.
- redaction.py: replaces private data before it is stored.
- database.py: SQLite or Postgres storage for runs, anomalies, feedback, incidents, and triage status. It picks Postgres when DATABASE_URL is set, else SQLite.
- migrate.py: copies data from a SQLite logs.db file into Postgres.
- alerts.py: dedup and webhook alerts.
- retrain.py: trains one model per log format and records a test flag rate.
- tail_logs.py: watches a live log file.
- scheduler.py: daily retrain.
- config.py: settings from the environment and .env.
- logging_config.py: JSON logs to stdout and logs/app.log.
- evaluate.py: precision, recall, and F1 on HDFS and BGL.
- demo_site.py: a small demo website that logs real HTTP requests in Apache format.
- fetch_website_logs.py: downloads a log file from a URL or reads one from disk, then runs the detector on it.
- run_demo_test.py: starts the demo site, makes 45 real requests, and runs the detector on the demo log.
- tests/: 73 tests for parsers, redaction, baseline, incidents, triage, autoencoder, Postgres, the demo site, security, saved searches, email alerts, settings, and the backend. 72 pass with SQLite. The live Postgres test runs only when PG_TEST_URL is set.
- monitoring/: Prometheus config and a Grafana dashboard.
- static/index.html: the dashboard page.
