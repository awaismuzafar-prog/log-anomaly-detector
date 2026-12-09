import { Fragment, useCallback, useEffect, useRef, useState } from "react"
import { Bar, Doughnut, Line } from "react-chartjs-2"
const PAGE = 50
function esc(value) {
  return String(value ?? "")
}
export default function App() {
  const [runs, setRuns] = useState([])
  const [run, setRun] = useState(null)
  const [anomalies, setAnomalies] = useState([])
  const [stats, setStats] = useState(null)
  const [status, setStatus] = useState("Upload a log file to see your first anomalies.")
  const [live, setLive] = useState(false)
  const [search, setSearch] = useState("")
  const [filterIp, setFilterIp] = useState("")
  const [filterPath, setFilterPath] = useState("")
  const [filterStatus, setFilterStatus] = useState("")
  const [severity, setSeverity] = useState("")
  const [fromTime, setFromTime] = useState("")
  const [toTime, setToTime] = useState("")
  const [savedSearches, setSavedSearches] = useState([])
  const [searchName, setSearchName] = useState("")
  const [tuning, setTuning] = useState({ contamination: 0.05, big_size: 500000, retention_days: 30 })
  const [tuningMsg, setTuningMsg] = useState("")
  const [page, setPage] = useState(0)
  const [drawer, setDrawer] = useState(null)
  const [saved, setSaved] = useState("")
  const [incidents, setIncidents] = useState([])
  const [expanded, setExpanded] = useState(null)
  const [expandedAnomalies, setExpandedAnomalies] = useState([])
  const [closeReason, setCloseReason] = useState("")
  const [closedBy, setClosedBy] = useState("")
  const [apiKey, setApiKey] = useState(() => sessionStorage.getItem("apiKey") || "")
  const apiKeyRef = useRef("")
  useEffect(() => { apiKeyRef.current = apiKey }, [apiKey])
  const fromTimeRef = useRef("")
  const toTimeRef = useRef("")
  useEffect(() => { fromTimeRef.current = fromTime }, [fromTime])
  useEffect(() => { toTimeRef.current = toTime }, [toTime])
  const [triageTab, setTriageTab] = useState("all")
  const [triageSummary, setTriageSummary] = useState(null)
  const [selected, setSelected] = useState([])
  const fileRef = useRef(null)
  const closingReasons = ["True positive", "Benign true positive", "False positive", "Needs more data"]
  const wsRef = useRef(null)
  const loadRuns = useCallback(async () => {
    try {
      const res = await fetch("/runs?limit=20&offset=0", { headers: apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {} })
      const data = await res.json()
      setRuns(data)
      return data
    } catch (e) {
      setStatus("Could not load runs. Is the backend running on port 8000?")
      return []
    }
  }, [])
  const loadIncidents = useCallback(async (id) => {
    try {
      const res = await fetch(`/incidents?run_id=${id}&limit=100&offset=0`, { headers: apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {} })
      setIncidents(await res.json())
    } catch (e) {
      setIncidents([])
    }
  }, [])
  const loadTriageSummary = useCallback(async (id) => {
    try {
      const res = await fetch(`/triage/summary?run_id=${id}`, { headers: apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {} })
      setTriageSummary(await res.json())
    } catch (e) {
      setTriageSummary(null)
    }
  }, [])
  const loadSettings = useCallback(async () => {
    try {
      const res = await fetch("/settings", { headers: apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {} })
      if (res.ok) setTuning(await res.json())
    } catch (e) { void e }
  }, [])
  const loadSavedSearches = useCallback(async () => {
    try {
      const res = await fetch("/searches", { headers: apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {} })
      if (res.ok) setSavedSearches(await res.json())
    } catch (e) { void e }
  }, [])
  async function saveSearch() {
    if (!searchName.trim()) { setStatus("Give the search a name first."); return }
    try {
      const res = await fetch("/searches", { method: "POST", headers: Object.assign({ "Content-Type": "application/json" }, apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {}), body: JSON.stringify({ name: searchName, query: search, severity, triage_status: triageTab, from_time: fromTime, to_time: toTime }) })
      if (!res.ok) { setStatus("Error: could not save that search."); return }
      setSearchName("")
      setStatus("Search saved.")
      loadSavedSearches()
    } catch (e) { setStatus("Error: could not save that search.") }
  }
  async function applySearch(s) {
    setSearch(s.query || "")
    setSeverity(s.severity || "")
    setTriageTab(s.triage_status || "all")
    setFromTime(s.from_time || "")
    setToTime(s.to_time || "")
    setPage(0)
    if (run) {
      fromTimeRef.current = s.from_time || ""
      toTimeRef.current = s.to_time || ""
      showRun(run.id)
    }
  }
  async function deleteSearch(id) {
    try {
      const res = await fetch(`/searches/${id}`, { method: "DELETE", headers: apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {} })
      if (!res.ok) { setStatus("Error: could not delete that search."); return }
      setStatus("Search deleted.")
      loadSavedSearches()
    } catch (e) { setStatus("Error: could not delete that search.") }
  }
  async function saveTuning() {
    try {
      const res = await fetch("/settings", { method: "POST", headers: Object.assign({ "Content-Type": "application/json" }, apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {}), body: JSON.stringify({ contamination: Number(tuning.contamination), big_size: Number(tuning.big_size), retention_days: Number(tuning.retention_days) }) })
      if (!res.ok) { setTuningMsg("Could not save. Check the values."); return }
      const data = await res.json()
      setTuning(data)
      setTuningMsg("Saved. The next upload uses these values.")
    } catch (e) { setTuningMsg("Could not save. Is the backend running?") }
  }
  async function testEmail() {
    try {
      const res = await fetch("/alerts/test-email", { method: "POST", headers: apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {} })
      const data = await res.json()
      setTuningMsg(data.message || "Done.")
    } catch (e) { setTuningMsg("Could not test email. Is the backend running?") }
  }
  async function runCleanup() {
    try {
      const res = await fetch("/maintenance/cleanup", { method: "POST", headers: Object.assign({ "Content-Type": "application/json" }, apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {}), body: JSON.stringify({}) })
      const data = await res.json()
      setTuningMsg(`Cleanup done. Removed ${data.runs || 0} old runs.`)
      loadRuns()
    } catch (e) { setTuningMsg("Could not run cleanup. Is the backend running?") }
  }
  const showRun = useCallback(async (id) => {
    try {
      const params = new URLSearchParams({ limit: 1000, offset: 0 })
      if (fromTimeRef.current) params.set("from_time", fromTimeRef.current)
      if (toTimeRef.current) params.set("to_time", toTimeRef.current)
      const res = await fetch(`/runs/${id}?${params}`, { headers: apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {} })
      const data = await res.json()
      setRun(data.run)
      setAnomalies(data.anomalies)
      setPage(0)
      setExpanded(null)
      setSelected([])
      const sres = await fetch(`/runs/${id}/stats`, { headers: apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {} })
      setStats(await sres.json())
      loadIncidents(id)
      loadTriageSummary(id)
    } catch (e) {
      setStatus("Could not load that run.")
    }
  }, [loadIncidents, loadTriageSummary])
  useEffect(() => {
    loadSettings()
    loadSavedSearches()
    loadRuns().then((data) => {
      if (data.length) showRun(data[0].id)
    })
  }, [loadRuns, showRun, loadSettings, loadSavedSearches])
  useEffect(() => {
    let timer = null
    let closed = false
    async function tokenUrl() {
      if (!apiKeyRef.current) return `${window.location.protocol === "https:" ? "wss:" : "ws:"}//${window.location.host}/ws`
      try {
        const res = await fetch("/ws-token", { method: "POST", headers: { "X-API-Key": apiKeyRef.current } })
        if (res.ok) {
          const data = await res.json()
          return `${window.location.protocol === "https:" ? "wss:" : "ws:"}//${window.location.host}/ws?token=${encodeURIComponent(data.token)}`
        }
      } catch (e) { void e }
      return `${window.location.protocol === "https:" ? "wss:" : "ws:"}//${window.location.host}/ws`
    }
    async function connect() {
      if (closed) return
      const ws = new WebSocket(await tokenUrl())
      wsRef.current = ws
      ws.onopen = () => setLive(true)
      ws.onclose = () => {
        setLive(false)
        timer = setTimeout(connect, 3000)
      }
      ws.onerror = () => {
        try { ws.close() } catch (e) { void e }
      }
      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data)
          if (msg.type === "new_run") {
            setStatus(`Live: new run ${msg.run_id}, ${msg.flagged} flagged out of ${msg.total}.`)
            loadRuns()
            showRun(msg.run_id)
          }
        } catch (e) { void e }
      }
    }
    connect()
    return () => {
      closed = true
      if (timer) clearTimeout(timer)
      if (wsRef.current) wsRef.current.close()
    }
  }, [loadRuns, showRun])
  async function upload() {
    const file = fileRef.current && fileRef.current.files[0]
    if (!file) {
      setStatus("Pick a file first.")
      return
    }
    const form = new FormData()
    form.append("file", file)
    setStatus("Checking...")
    try {
      const res = await fetch("/upload", { method: "POST", body: form, headers: apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {} })
      const data = await res.json()
      if (data.run_id) {
        setStatus(`Done. Run ${data.run_id}: ${data.flagged} flagged out of ${data.total}. Alerts: ${data.alerts.length}. Emails sent: ${data.emails_sent || 0}.`)
        await loadRuns()
        await showRun(data.run_id)
      } else {
        setStatus("Error: " + (data.detail || "upload failed"))
      }
    } catch (e) {
      setStatus("Error: upload failed. Is the backend running?")
    }
  }
  async function toggleIncident(id) {
    if (expanded === id) { setExpanded(null); return }
    try {
      const res = await fetch(`/incidents/${id}`, { headers: apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {} })
      const data = await res.json()
      setExpanded(id)
      setExpandedAnomalies(data.anomalies || [])
    } catch (e) { setStatus("Could not load that incident.") }
  }
  async function incidentAction(id, action) {
    try {
      let url = `/incidents/${id}/${action}`
      let options = { method: "POST" }
      if (action === "close") {
        if (!closeReason) { setStatus("Pick a closing reason first."); return }
        options = { method: "POST", headers: Object.assign({ "Content-Type": "application/json" }, apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {}), body: JSON.stringify({ reason: closeReason, closed_by: closedBy }) }
      }
      const res = await fetch(url, options)
      if (!res.ok) { setStatus("Error: could not update the incident."); return }
      setStatus(`Incident ${id} ${action === "ungroup" ? "ungrouped" : action === "close" ? "closed" : "acknowledged"}.`)
      if (run) loadIncidents(run.id)
      if (action === "ungroup") setExpanded(null)
    } catch (e) { setStatus("Error: could not update the incident.") }
  }
  async function setAnomalyStatus(id, status) {
    if (status === "closed" && !closeReason) { setStatus("Pick a closing reason first."); return }
    try {
      const res = await fetch(`/anomalies/${id}/status`, { method: "POST", headers: Object.assign({ "Content-Type": "application/json" }, apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {}), body: JSON.stringify({ status, closing_reason: closeReason, closed_by: closedBy }) })
      if (!res.ok) { setStatus("Error: could not update that alert."); return }
      setStatus(`Alert ${id} ${status}.`)
      if (run) showRun(run.id)
    } catch (e) { setStatus("Error: could not update that alert.") }
  }
  async function bulkTriage(action) {
    if (!selected.length) { setStatus("Tick at least one alert first."); return }
    if (action === "close" && !closeReason) { setStatus("Pick a closing reason first."); return }
    try {
      const url = action === "close" ? "/triage/bulk-close" : "/triage/bulk-acknowledge"
      const res = await fetch(url, { method: "POST", headers: Object.assign({ "Content-Type": "application/json" }, apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {}), body: JSON.stringify({ ids: selected, closing_reason: closeReason, closed_by: closedBy }) })
      if (!res.ok) { setStatus("Error: could not update those alerts."); return }
      const data = await res.json()
      setStatus(`${data.updated} alerts ${action === "close" ? "closed" : "acknowledged"}.`)
      setSelected([])
      if (run) showRun(run.id)
    } catch (e) { setStatus("Error: could not update those alerts.") }
  }
  function toggleSelected(id) {
    setSelected((prev) => prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id])
  }
  async function feedback(id, verdict) {
    try {
      const res = await fetch(`/feedback/${id}?verdict=${verdict}`, { method: "POST", headers: apiKeyRef.current ? { "X-API-Key": apiKeyRef.current } : {} })
      if (res.ok) {
        setSaved(`Saved: anomaly ${id} is ${verdict}.`)
        setStatus(`Saved: anomaly ${id} is ${verdict}.`)
      } else {
        setStatus("Error: could not save feedback.")
      }
    } catch (e) {
      setStatus("Error: could not save feedback.")
    }
  }
  function exportCsv() {
    if (!anomalies.length) return
    const rows = [["ip", "path", "status", "severity", "reason", "models"], ...filtered.map((a) => [a.ip, a.path, a.status, a.severity, a.reason, a.models || ""])]
    const csv = rows.map((r) => r.map((x) => '"' + String(x).replace(/"/g, '""') + '"').join(",")).join("\n")
    const a = document.createElement("a")
    a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" }))
    a.download = "anomalies.csv"
    a.click()
  }
  const q = search.toLowerCase()
  const filtered = anomalies.filter((a) => {
    const hit = !q || [a.ip, a.path, a.status, a.reason].join(" ").toLowerCase().includes(q)
    const ipHit = !filterIp || String(a.ip || "").toLowerCase().includes(filterIp.toLowerCase())
    const pathHit = !filterPath || String(a.path || "").toLowerCase().includes(filterPath.toLowerCase())
    const statusHit = !filterStatus || String(a.status) === filterStatus
    const sev = !severity || a.severity === severity
    const tab = triageTab === "all" || (a.triage_status || "open") === triageTab
    return hit && ipHit && pathHit && statusHit && sev && tab
  })
  const triageCounts = triageSummary ? triageSummary.anomalies : { all: anomalies.length, open: 0, acknowledged: 0, closed: 0 }
  const pages = Math.max(1, Math.ceil(filtered.length / PAGE))
  const shown = filtered.slice(page * PAGE, page * PAGE + PAGE)
  const total = run ? run.total : 0
  const flagged = run ? run.flagged : 0
  const critical = anomalies.filter((a) => a.severity === "critical").length
  const rate = total ? Math.round((100 * flagged) / total) + "%" : "0%"
  const topIps = stats ? stats.top_ips : []
  const bySev = stats ? stats.by_severity : []
  const barData = {
    labels: topIps.map((x) => x.ip),
    datasets: [{ label: "Flagged lines", data: topIps.map((x) => x.n), backgroundColor: "#14b8a6", borderRadius: 6 }]
  }
  const donutData = {
    labels: bySev.map((x) => x.severity),
    datasets: [{ data: bySev.map((x) => x.n), backgroundColor: ["#ef4444", "#f59e0b", "#14b8a6", "#38bdf8"] }]
  }
  const lineData = {
    labels: [...runs].reverse().map((r) => `Run ${r.id}`),
    datasets: [
      { label: "Flagged", data: [...runs].reverse().map((r) => r.flagged), borderColor: "#ef4444", backgroundColor: "#ef4444", tension: 0.3 },
      { label: "Total", data: [...runs].reverse().map((r) => r.total), borderColor: "#0284c7", backgroundColor: "#14b8a6", tension: 0.3 }
    ]
  }
  return (
    <div>
      <header>
        <div>
          <h1>Log <span>Anomaly</span> Detector</h1>
          <p>Find attacks, errors, and strange lines in your logs, fast.</p>
        </div>
        <div className={live ? "live" : "live off"}>{live ? "LIVE" : "OFFLINE"}</div>
      </header>
      <main>
        <div className="upload">
          <input type="file" ref={fileRef} accept=".log,.txt,.jsonl,.json,.csv" />
          <input type="password" value={apiKey} onChange={(e) => { setApiKey(e.target.value); sessionStorage.setItem("apiKey", e.target.value) }} placeholder="API key, only if set" autoComplete="off" />
          <button className="btn btn-primary" onClick={upload}>Check log</button>
          <button className="btn btn-ghost" onClick={exportCsv}>Export CSV</button>
          <p id="status">{status}</p>
          {saved ? <p className="saved">{saved}</p> : null}
        </div>
        <div className="stats">
          <div className="stat blue"><div className="label">Total lines</div><div className="value">{total}</div><div className="sub">Lines checked in this run</div></div>
          <div className="stat red"><div className="label">Flagged</div><div className="value">{flagged}</div><div className="sub">Lines that looked strange</div></div>
          <div className="stat amber"><div className="label">Flag rate</div><div className="value">{rate}</div><div className="sub">Flagged out of total</div></div>
          <div className="stat"><div className="label">Critical</div><div className="value">{critical}</div><div className="sub">Needs a check now</div></div>
        </div>
        <div className="charts">
          <div className="chart-card"><h3>Top bad IPs</h3><p>Which IPs had the most flagged lines.</p><Bar data={barData} options={{ plugins: { legend: { display: false } } }} /></div>
          <div className="chart-card"><h3>Flagged by severity</h3><p>How serious are the flagged lines.</p><Doughnut data={donutData} options={{ cutout: "55%" }} /></div>
        </div>
        <div className="chart-card wide"><h3>Flagged lines over time</h3><p>Flagged and total lines per run.</p><Line data={lineData} />{stats && stats.by_model ? <p>Models in this run: {stats.by_model.map((x) => `${x.model} ${x.n}`).join(", ")}.</p> : null}</div>
        <div className="section">
          <h2>Model tuning</h2>
          <p>Change how strict the checks are. The next upload uses the new values.</p>
          <div className="filters">
            <label>Contamination (0.01 to 0.5). This setting applies to all three models, Isolation Forest, TF-IDF, and autoencoder: <input type="number" step="0.01" min="0.01" max="0.5" value={tuning.contamination} onChange={(e) => setTuning({ ...tuning, contamination: e.target.value })} /></label>
            <label>Big download threshold in bytes: <input type="number" step="1000" min="0" value={tuning.big_size} onChange={(e) => setTuning({ ...tuning, big_size: e.target.value })} /></label>
            <label>Keep runs for this many days (0 turns auto delete off): <input type="number" step="1" min="0" max="365" value={tuning.retention_days} onChange={(e) => setTuning({ ...tuning, retention_days: e.target.value })} /></label>
            <button className="btn btn-primary" onClick={saveTuning}>Save settings</button>
            <button className="fb" onClick={testEmail}>Test email alert</button>
            <button className="fb" onClick={runCleanup}>Delete old runs now</button>
          </div>
          {tuningMsg ? <p>{tuningMsg}</p> : null}
        </div>
        <div className="section">
          <h2>Runs</h2>
          {runs.length === 0 ? <p>No scans yet. Upload a log to see your first anomalies.</p> : null}
          <table>
            <thead><tr><th>ID</th><th>File</th><th>Format</th><th>Total</th><th>Flagged</th><th>Time</th><th></th></tr></thead>
            <tbody>
              {runs.map((r) => (
                <tr key={r.id}>
                  <td>{r.id}</td><td>{esc(r.filename)}</td><td>{esc(r.format)}</td><td>{r.total}</td><td>{r.flagged}</td><td>{esc(r.created_at)}</td>
                  <td><button className="fb" onClick={() => showRun(r.id)}>View</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="section">
          <h2>Incidents</h2>
          <p>{incidents.length ? `${incidents.length} incidents group the flagged lines in this run. Same rule, same IP, and same template within 60 minutes is one incident.` : "No incidents yet. Upload a log to group its flagged lines."}</p>
          <div className="filters">
            <label>Closing reason: <select value={closeReason} onChange={(e) => setCloseReason(e.target.value)}><option value="">Pick a reason</option>{closingReasons.map((r) => <option key={r} value={r}>{r}</option>)}</select></label>
            <label>Closed by: <input value={closedBy} onChange={(e) => setClosedBy(e.target.value)} placeholder="Your name" /></label>
          </div>
          <table>
            <thead><tr><th>ID</th><th>Rule</th><th>IP</th><th>Count</th><th>First seen</th><th>Last seen</th><th>Status</th><th></th></tr></thead>
            <tbody>
              {incidents.map((inc) => (
                <Fragment key={inc.id}>
                  <tr>
                    <td>{inc.id}</td><td>{esc(inc.rule)}</td><td className="mono">{esc(inc.ip)}</td><td>{inc.count}</td><td className="mono">{esc(inc.first_seen)}</td><td className="mono">{esc(inc.last_seen)}</td>
                    <td><span className="badge badge-medium">{esc(inc.status)}</span>{inc.status === "closed" && inc.closing_reason ? ` ${esc(inc.closing_reason)}` : ""}</td>
                    <td>
                      <button className="fb" onClick={() => toggleIncident(inc.id)}>{expanded === inc.id ? "Collapse" : "Expand"}</button>
                      <button className="fb" onClick={() => incidentAction(inc.id, "acknowledge")}>Acknowledge</button>
                      <button className="fb" onClick={() => incidentAction(inc.id, "close")}>Close</button>
                      <button className="fb" onClick={() => incidentAction(inc.id, "ungroup")}>Ungroup</button>
                    </td>
                  </tr>
                  {expanded === inc.id ? (
                    <tr key={`exp-${inc.id}`}>
                      <td colSpan="8">
                        <p>Grouped badge: {inc.count} similar alerts in this incident.</p>
                        <table>
                          <thead><tr><th>IP</th><th>Path</th><th>Status</th><th>Reason</th><th>Models</th></tr></thead>
                          <tbody>
                            {expandedAnomalies.map((a) => (
                              <tr key={a.id}><td className="mono">{esc(a.ip)}</td><td className="mono">{esc(a.path)}</td><td>{a.status}</td><td>{esc(a.reason)}</td><td>{esc(a.models || "")}</td></tr>
                            ))}
                          </tbody>
                        </table>
                      </td>
                    </tr>
                  ) : null}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
        <div className="section">
          <h2>Flagged lines</h2>
          <p>Triage: pick a reason before you close an alert. A close without a reason is refused.</p>
          <div className="filters">
            <label>Save this search as: <input value={searchName} onChange={(e) => setSearchName(e.target.value)} placeholder="Name for this search" /></label>
            <button className="fb" onClick={saveSearch}>Save search</button>
            {savedSearches.map((s) => (
              <span key={s.id}>
                <button className="fb" onClick={() => applySearch(s)}>{esc(s.name)}</button>
                <button className="fb" onClick={() => deleteSearch(s.id)}>Delete</button>
              </span>
            ))}
          </div>
          <div className="filters">
            {["all", "open", "acknowledged", "closed"].map((t) => (
              <button key={t} className="fb" onClick={() => { setTriageTab(t); setPage(0) }}>{t === "all" ? "All" : t[0].toUpperCase() + t.slice(1)} ({triageCounts[t] ?? 0})</button>
            ))}
          </div>
          <div className="filters">
            <label>Closing reason: <select value={closeReason} onChange={(e) => setCloseReason(e.target.value)}><option value="">Pick a reason</option>{closingReasons.map((r) => <option key={r} value={r}>{r}</option>)}</select></label>
            <label>Closed by: <input value={closedBy} onChange={(e) => setClosedBy(e.target.value)} placeholder="Your name" /></label>
            <button className="fb" onClick={() => bulkTriage("acknowledge")}>Bulk acknowledge ({selected.length})</button>
            <button className="fb" onClick={() => bulkTriage("close")}>Bulk close ({selected.length})</button>
          </div>
          <div className="filters">
            <label>Search: <input value={search} onChange={(e) => { setSearch(e.target.value); setPage(0) }} placeholder="IP, path, status, or reason" /></label>
            <label>IP: <input value={filterIp} onChange={(e) => { setFilterIp(e.target.value); setPage(0) }} placeholder="Filter by IP" /></label>
            <label>Path: <input value={filterPath} onChange={(e) => { setFilterPath(e.target.value); setPage(0) }} placeholder="Filter by path" /></label>
            <label>Status: <input value={filterStatus} onChange={(e) => { setFilterStatus(e.target.value); setPage(0) }} placeholder="Filter by status, like 500" /></label>
            <label>Severity: <select value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(0) }}><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option></select></label>
            <label>From: <input type="datetime-local" value={fromTime} onChange={(e) => { setFromTime(e.target.value); setPage(0) }} /></label>
            <label>To: <input type="datetime-local" value={toTime} onChange={(e) => { setToTime(e.target.value); setPage(0) }} /></label>
            <button className="fb" onClick={() => { if (run) showRun(run.id) }}>Apply time range</button>
            <button className="fb" onClick={() => { setFromTime(""); setToTime(""); fromTimeRef.current = ""; toTimeRef.current = ""; if (run) showRun(run.id) }}>Clear time range</button>
            <span>{filtered.length ? `Showing ${page * PAGE + 1} to ${Math.min(filtered.length, page * PAGE + PAGE)} of ${filtered.length}` : "No flagged lines match this filter."}</span>
          </div>
          <table>
            <thead><tr><th></th><th>IP</th><th>Path</th><th>Status</th><th>Severity</th><th>Reason</th><th>Models</th><th>Triage</th><th>Feedback</th></tr></thead>
            <tbody>
              {shown.map((a) => (
                <tr key={a.id} onClick={() => setDrawer(a)}>
                  <td onClick={(e) => e.stopPropagation()}><input type="checkbox" checked={selected.includes(a.id)} onChange={() => toggleSelected(a.id)} /></td>
                  <td className="mono">{esc(a.ip)}</td><td className="mono">{esc(a.path)}</td><td>{a.status}</td>
                  <td><span className={`badge badge-${a.severity}`}>{esc(a.severity)}</span></td><td>{esc(a.reason)}</td>
                  <td>{esc(a.models || "")}</td>
                  <td><span className="badge badge-medium">{esc(a.triage_status || "open")}</span>{a.triage_status === "closed" && a.closing_reason ? ` ${esc(a.closing_reason)}` : ""}</td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <button className="fb" onClick={() => feedback(a.id, "real")}>Real</button>
                    <button className="fb" onClick={() => feedback(a.id, "noise")}>Noise</button>
                    <button className="fb" onClick={() => feedback(a.id, "unsure")}>Unsure</button>
                    <button className="fb" onClick={() => setAnomalyStatus(a.id, "acknowledged")}>Acknowledge</button>
                    <button className="fb" onClick={() => setAnomalyStatus(a.id, "closed")}>Close</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="pager">
            <button className="fb" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button>
            <span>Page {page + 1} of {pages}</span>
            <button className="fb" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Next</button>
          </div>
        </div>
      </main>
      {drawer ? (
        <div className="drawer-back" onClick={() => setDrawer(null)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <h2>Alert detail</h2>
            <p><strong>IP:</strong> {esc(drawer.ip)}</p>
            <p><strong>Path:</strong> {esc(drawer.path)}</p>
            <p><strong>Status:</strong> {drawer.status}</p>
            <p><strong>Severity:</strong> <span className={`badge badge-${drawer.severity}`}>{esc(drawer.severity)}</span></p>
            <p><strong>Triage:</strong> {esc(drawer.triage_status || "open")}{drawer.closing_reason ? `, ${esc(drawer.closing_reason)}` : ""}{drawer.closed_by ? `, by ${esc(drawer.closed_by)}` : ""}{drawer.closed_at ? `, at ${esc(drawer.closed_at)}` : ""}</p>
            <p><strong>Reason:</strong> {esc(drawer.reason)}</p>
            <p><strong>Models:</strong> {esc(drawer.models || "")}</p>
            <p><strong>Raw line:</strong></p>
            <pre>{esc(drawer.line)}</pre>
            <div>
              <button className="btn btn-primary" onClick={() => feedback(drawer.id, "real")}>Real</button>
              <button className="btn btn-ghost" onClick={() => feedback(drawer.id, "noise")}>Noise</button>
              <button className="btn btn-ghost" onClick={() => feedback(drawer.id, "unsure")}>Unsure</button>
              <button className="btn btn-ghost" onClick={() => setAnomalyStatus(drawer.id, "acknowledged")}>Acknowledge</button>
              <button className="btn btn-ghost" onClick={() => setAnomalyStatus(drawer.id, "closed")}>Close alert</button>
              <button className="btn btn-ghost" onClick={() => setDrawer(null)}>Close</button>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  )
}
