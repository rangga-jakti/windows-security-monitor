"""
Dashboard Web Real-Time
Tampilkan alert secara real-time di browser via Flask + Server-Sent Events (SSE).

Buka di browser: http://localhost:5000

Fitur:
- Live alert feed (tanpa refresh, pakai SSE)
- Chart distribusi alert per kategori
- Tabel alert dengan filter kategori
- Badge counter per kategori
- Export CSV/JSON langsung dari dashboard
"""

import json
import os
import queue
import threading
from datetime import datetime
from flask import Flask, Response, render_template_string, jsonify, send_file

import settings as config

app = Flask(__name__)
# No sessions are used, but Flask wants a key. Take it from the
# environment or generate a fresh one per run, never hardcode it.
app.secret_key = os.environ.get("WSM_DASHBOARD_SECRET") or os.urandom(32)

# One queue per connected browser. A single shared queue would make
# open tabs steal each other's events.
_subscribers = set()
_subscribers_lock = threading.Lock()
_alert_history = []          # simpan semua alert di memory
_alert_history_lock = threading.Lock()
MAX_HISTORY = 500            # max alert di memory


def push_alert(category, title, details, timestamp=None):
    """Dipanggil dari alerts.py setiap ada alert baru."""
    if timestamp is None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    record = {
        "timestamp": timestamp,
        "category": category,
        "title": title,
        "details": details,
    }

    with _alert_history_lock:
        _alert_history.append(record)
        if len(_alert_history) > MAX_HISTORY:
            _alert_history.pop(0)

    with _subscribers_lock:
        subscribers = list(_subscribers)
    for subscriber in subscribers:
        try:
            subscriber.put_nowait(record)
        except queue.Full:
            pass


HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Monitor Dashboard</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Segoe UI', sans-serif; background: #0d1117; color: #c9d1d9; min-height: 100vh; }
  header { background: #161b22; border-bottom: 1px solid #30363d; padding: 16px 24px; display: flex; align-items: center; gap: 16px; }
  header h1 { font-size: 1.2rem; color: #58a6ff; }
  .status-dot { width: 10px; height: 10px; border-radius: 50%; background: #3fb950; animation: pulse 2s infinite; }
  @keyframes pulse { 0%,100%{opacity:1} 50%{opacity:0.4} }
  .container { max-width: 1400px; margin: 0 auto; padding: 24px; }
  .stats-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin-bottom: 24px; }
  .stat-card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; text-align: center; }
  .stat-card .count { font-size: 2rem; font-weight: bold; }
  .stat-card .label { font-size: 0.75rem; color: #8b949e; margin-top: 4px; }
  .Process .count { color: #f85149; }
  .Login .count { color: #f0883e; }
  .Service .count { color: #58a6ff; }
  .File .count { color: #d29922; }
  .Network .count { color: #3fb950; }
  .Registry .count { color: #bc8cff; }
  .USB .count { color: #39c5cf; }
  .Startup .count { color: #ff7b72; }
  .grid-2 { display: grid; grid-template-columns: 1fr 2fr; gap: 16px; margin-bottom: 24px; }
  @media(max-width:900px){ .grid-2 { grid-template-columns: 1fr; } }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; }
  .card h2 { font-size: 0.9rem; color: #8b949e; margin-bottom: 12px; text-transform: uppercase; letter-spacing: 0.05em; }
  .alert-feed { height: 400px; overflow-y: auto; }
  .alert-item { border-left: 3px solid #30363d; padding: 10px 12px; margin-bottom: 8px; border-radius: 0 6px 6px 0; background: #0d1117; font-size: 0.85rem; animation: fadeIn 0.3s ease; }
  @keyframes fadeIn { from{opacity:0;transform:translateY(-4px)} to{opacity:1;transform:translateY(0)} }
  .alert-item.Process { border-color: #f85149; }
  .alert-item.Login { border-color: #f0883e; }
  .alert-item.Service { border-color: #58a6ff; }
  .alert-item.File { border-color: #d29922; }
  .alert-item.Network { border-color: #3fb950; }
  .alert-item.Registry { border-color: #bc8cff; }
  .alert-item.USB { border-color: #39c5cf; }
  .alert-item.Startup { border-color: #ff7b72; }
  .alert-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px; }
  .badge { font-size: 0.7rem; padding: 2px 8px; border-radius: 12px; background: #30363d; }
  .alert-title { font-weight: 600; color: #e6edf3; }
  .alert-time { font-size: 0.75rem; color: #8b949e; }
  .alert-details { color: #8b949e; font-size: 0.8rem; margin-top: 4px; }
  .filter-row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
  .filter-btn { padding: 4px 12px; border-radius: 12px; border: 1px solid #30363d; background: transparent; color: #8b949e; cursor: pointer; font-size: 0.8rem; transition: all 0.2s; }
  .filter-btn.active, .filter-btn:hover { background: #58a6ff22; border-color: #58a6ff; color: #58a6ff; }
  .export-row { display: flex; gap: 8px; margin-top: 12px; }
  .export-btn { padding: 6px 14px; border-radius: 6px; border: 1px solid #30363d; background: #21262d; color: #c9d1d9; cursor: pointer; font-size: 0.8rem; text-decoration: none; }
  .export-btn:hover { border-color: #58a6ff; color: #58a6ff; }
</style>
</head>
<body>
<header>
  <div class="status-dot" id="statusDot"></div>
  <h1>🛡️ Windows Security Monitor Dashboard</h1>
  <span style="color:#8b949e;font-size:0.85rem;" id="lastUpdate">Menunggu alert...</span>
</header>
<div class="container">
  <!-- Stats Cards -->
  <div class="stats-row" id="statsRow">
    {% for cat in ['Process','Login','Service','File','Network','Registry','USB','Startup'] %}
    <div class="stat-card {{cat}}" id="card-{{cat}}">
      <div class="count" id="count-{{cat}}">0</div>
      <div class="label">{{cat}}</div>
    </div>
    {% endfor %}
  </div>

  <!-- Chart + Feed -->
  <div class="grid-2">
    <div class="card">
      <h2>Distribusi Alert</h2>
      <canvas id="donutChart"></canvas>
    </div>
    <div class="card">
      <h2>Live Alert Feed</h2>
      <div class="filter-row" id="filterRow">
        <button class="filter-btn active" onclick="setFilter('ALL')">Semua</button>
        {% for cat in ['Process','Login','Service','File','Network','Registry','USB','Startup'] %}
        <button class="filter-btn" onclick="setFilter('{{cat}}')">{{cat}}</button>
        {% endfor %}
      </div>
      <div class="alert-feed" id="alertFeed"></div>
      <div class="export-row">
        <a href="/export/json" class="export-btn" download>⬇ Export JSON</a>
        <a href="/export/csv" class="export-btn" download>⬇ Export CSV</a>
        <button class="export-btn" onclick="clearFeed()">🗑 Clear Feed</button>
      </div>
    </div>
  </div>
</div>

<script>
const counts = {Process:0,Login:0,Service:0,File:0,Network:0,Registry:0,USB:0,Startup:0};
const colors = {Process:'#f85149',Login:'#f0883e',Service:'#58a6ff',File:'#d29922',Network:'#3fb950',Registry:'#bc8cff',USB:'#39c5cf',Startup:'#ff7b72'};
let activeFilter = 'ALL';
let allAlerts = [];

// Chart
const ctx = document.getElementById('donutChart').getContext('2d');
const chart = new Chart(ctx, {
  type: 'doughnut',
  data: {
    labels: Object.keys(counts),
    datasets: [{ data: Object.values(counts), backgroundColor: Object.values(colors), borderWidth: 0 }]
  },
  options: { responsive: true, plugins: { legend: { position: 'bottom', labels: { color: '#8b949e', boxWidth: 12 } } } }
});

function updateChart() {
  chart.data.datasets[0].data = Object.values(counts);
  chart.update();
}

function setFilter(cat) {
  activeFilter = cat;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  event.target.classList.add('active');
  renderFeed();
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

function renderFeed() {
  const feed = document.getElementById('alertFeed');
  const filtered = activeFilter === 'ALL' ? allAlerts : allAlerts.filter(a => a.category === activeFilter);
  feed.innerHTML = filtered.slice().reverse().map(a => `
    <div class="alert-item ${escapeHtml(a.category)}">
      <div class="alert-header">
        <span class="badge">${escapeHtml(a.category)}</span>
        <span class="alert-time">${escapeHtml(a.timestamp)}</span>
      </div>
      <div class="alert-title">${escapeHtml(a.title)}</div>
      <div class="alert-details">${Object.entries(a.details).map(([k,v])=>`${escapeHtml(k)}: ${escapeHtml(v)}`).join(' | ')}</div>
    </div>
  `).join('');
}

function clearFeed() {
  allAlerts = [];
  Object.keys(counts).forEach(k => counts[k] = 0);
  updateChart();
  Object.keys(counts).forEach(k => document.getElementById('count-'+k).textContent = '0');
  renderFeed();
}

// SSE
const evtSource = new EventSource('/stream');
evtSource.onmessage = function(e) {
  const alert = JSON.parse(e.data);
  allAlerts.push(alert);
  if (allAlerts.length > 500) allAlerts.shift();
  if (counts[alert.category] !== undefined) {
    counts[alert.category]++;
    document.getElementById('count-'+alert.category).textContent = counts[alert.category];
    updateChart();
  }
  document.getElementById('lastUpdate').textContent = 'Update: ' + alert.timestamp;
  renderFeed();
};
evtSource.onerror = function() {
  document.getElementById('statusDot').style.background = '#f85149';
};

// Load history
fetch('/api/history').then(r=>r.json()).then(data => {
  allAlerts = data;
  data.forEach(a => { if(counts[a.category]!==undefined) counts[a.category]++; });
  updateChart();
  Object.keys(counts).forEach(k => document.getElementById('count-'+k).textContent = counts[k]);
  renderFeed();
});
</script>
</body>
</html>
"""


@app.route("/")
def index():
    return render_template_string(HTML_TEMPLATE)


@app.route("/stream")
def stream():
    """Server-Sent Events endpoint: kirim alert real-time ke browser."""
    def generate():
        subscriber = queue.Queue(maxsize=1000)
        with _subscribers_lock:
            _subscribers.add(subscriber)
        try:
            while True:
                try:
                    record = subscriber.get(timeout=30)
                    yield f"data: {json.dumps(record)}\n\n"
                except queue.Empty:
                    yield ": keepalive\n\n"
        finally:
            with _subscribers_lock:
                _subscribers.discard(subscriber)

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/api/history")
def api_history():
    with _alert_history_lock:
        return jsonify(list(_alert_history))


@app.route("/export/json")
def export_json():
    if os.path.exists(config.EXPORT_JSON_FILE):
        return send_file(config.EXPORT_JSON_FILE, as_attachment=True,
                         download_name="security_alerts.json")
    return "File belum ada", 404


@app.route("/export/csv")
def export_csv():
    if os.path.exists(config.EXPORT_CSV_FILE):
        return send_file(config.EXPORT_CSV_FILE, as_attachment=True,
                         download_name="security_alerts.csv")
    return "File belum ada", 404


def run_dashboard():
    """Jalankan Flask di thread terpisah."""
    import logging
    log = logging.getLogger("werkzeug")
    log.setLevel(logging.ERROR)  # suppress Flask access log
    app.run(host=config.DASHBOARD_HOST, port=config.DASHBOARD_PORT, threaded=True)
