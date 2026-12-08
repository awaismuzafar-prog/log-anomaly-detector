# React dashboard

This is the React dashboard for the Log Anomaly Detector. The old page at static/index.html still works as a fallback.

## Run it

Start the backend first, in the project root:

```
python -m uvicorn backend:app --reload
```

Then in a second terminal, in the frontend folder:

```
npm install
npm run dev
```

Open http://127.0.0.1:5173 in a browser. Upload a log file and check the run.

The dev server proxies API calls to the backend on port 8000. The WebSocket feed at /ws also goes through the proxy, with reconnect.

## Build it

```
npm run build
```

This makes a dist folder with the built files. To preview the build:

```
npm run preview
```

## What it shows

Stat cards for total, flagged, flag rate, and critical. A bar chart of the top bad IPs, a donut chart by severity, and a line chart of flagged lines per run. A runs table, an Incidents section, and a flagged lines table with search by IP, path, status, or reason, filter by severity, and 50 rows per page. Each row has Real, Noise, and Unsure buttons. Click a row to open the detail drawer, with IP, path, status, severity, reason, raw line, and feedback buttons. Export CSV downloads the filtered lines.

The Incidents section groups flagged lines that share a rule, template, and IP within 60 minutes into one incident, with a count, first seen, last seen, and status. Expand an incident to see its alerts, acknowledge it, close it with a closing reason, or ungroup it.
