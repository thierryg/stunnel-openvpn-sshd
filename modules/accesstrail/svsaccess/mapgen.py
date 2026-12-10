"""HTML access map / dashboard.

Security properties:
  * every value coming from logs or clients is inserted with textContent / DOM nodes,
    never innerHTML (client hostnames and OS strings are attacker-controlled);
  * embedded JSON escapes '<', '>' and '&' so it cannot close the <script> element;
  * a Content-Security-Policy restricts scripts to the page itself and the pinned
    Leaflet release (Subresource Integrity), and images to the configured tile server;
  * without network access (or with tiles="none") the page falls back to an offline
    equirectangular plot — no third party is contacted.
The page contains personal data: files are written 0600.
"""
import json

LEAFLET_VERSION = "1.9.4"
LEAFLET_CSS = "https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"
LEAFLET_JS = "https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"
LEAFLET_CSS_SRI = "sha256-p4NxAoJBhIIN+hmNHrzRCf9tD/miZyoHS5obTRR9BMY="
LEAFLET_JS_SRI = "sha256-20nQCchB9co0qIjJZRGuk2/Z9VM+kNiyxNV1lvTlZBo="
DEFAULT_TILES = "https://tile.openstreetmap.org/{z}/{x}/{y}.png"
TILES_ATTRIBUTION = "&copy; OpenStreetMap contributors"

PUBLIC_FIELDS = ("id", "service", "host", "status", "identity", "src_ip", "origin_ip", "vpn_ip", "start_ts", "end_ts",
                 "last_seen", "bytes_in", "bytes_out", "auth_method", "key_id", "cert_serial", "client_hostname",
                 "client_os", "client_version", "client_info_source", "reason", "via_id", "geo_scope", "country_code",
                 "country", "region", "city", "lat", "lon", "accuracy_km", "asn", "as_org")


def safe_json(obj):
    return json.dumps(obj, ensure_ascii=True).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _origin(url):
    if not url.startswith("https://"):
        return ""
    host = url[len("https://"):].split("/", 1)[0]
    return "https://" + host.replace("{s}", "*")


def render(sessions, alerts, title="Access map", tiles=DEFAULT_TILES, server=None, attribution="",
           live_api=None, generated=None, leaflet_dir=None):
    data = {
        "sessions": [{k: s.get(k) for k in PUBLIC_FIELDS} for s in sessions],
        "alerts": alerts,
        "server": server,          # {"lat":..,"lon":..,"name":..} or None
        "geoAttribution": attribution,
        "generated": generated,
        "live": live_api,          # relative API URL (live dashboard) or None
        "tiles": tiles if tiles and tiles != "none" else None,
        "tilesAttribution": TILES_ATTRIBUTION,
    }
    if leaflet_dir:
        css_tag = '<link rel="stylesheet" href="%s/leaflet.css">' % leaflet_dir
        js_tag = '<script src="%s/leaflet.js"></script>' % leaflet_dir
        script_src = "'self'"
    elif data["tiles"]:
        css_tag = '<link rel="stylesheet" href="%s" integrity="%s" crossorigin="">' % (LEAFLET_CSS, LEAFLET_CSS_SRI)
        js_tag = '<script src="%s" integrity="%s" crossorigin=""></script>' % (LEAFLET_JS, LEAFLET_JS_SRI)
        script_src = "https://unpkg.com"
    else:
        css_tag = js_tag = ""
        script_src = ""
    img_src = "data:" + (" " + _origin(tiles) if data["tiles"] else "")
    csp = ("default-src 'none'; script-src 'unsafe-inline' %s; style-src 'unsafe-inline' %s; img-src %s; "
           "connect-src 'self'; base-uri 'none'; form-action 'none'" % (script_src, script_src, img_src))
    return (TEMPLATE
            .replace("@@CSP@@", csp)
            .replace("@@TITLE@@", _html_escape(title))
            .replace("@@LEAFLET_CSS@@", css_tag)
            .replace("@@LEAFLET_JS@@", js_tag)
            .replace("@@DATA@@", safe_json(data)))


def _html_escape(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;"))


TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="@@CSP@@">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<meta name="referrer" content="no-referrer">
<title>@@TITLE@@</title>
@@LEAFLET_CSS@@
<style>
  :root { --ok:#2e7d32; --closed:#1565c0; --fail:#c62828; --bg:#f6f7f9; --fg:#1d2433; --mut:#5b6475; --line:#d9dde5; }
  * { box-sizing: border-box; }
  body { margin:0; font:14px/1.4 system-ui, -apple-system, "Segoe UI", sans-serif; color:var(--fg); background:var(--bg); }
  header { padding:12px 18px; background:#fff; border-bottom:1px solid var(--line); display:flex; flex-wrap:wrap; gap:16px; align-items:baseline; }
  h1 { font-size:18px; margin:0 12px 0 0; }
  .kpi { display:flex; gap:18px; flex-wrap:wrap; }
  .kpi div { font-size:12px; color:var(--mut); } .kpi b { display:block; font-size:20px; color:var(--fg); font-variant-numeric:tabular-nums; }
  main { display:grid; grid-template-columns: minmax(0, 3fr) minmax(320px, 2fr); gap:12px; padding:12px; }
  @media (max-width: 1000px) { main { grid-template-columns: 1fr; } }
  #map { height: 62vh; min-height:380px; border:1px solid var(--line); border-radius:6px; background:#dfe7ef; }
  section { background:#fff; border:1px solid var(--line); border-radius:6px; padding:10px; overflow:auto; max-height:62vh; }
  h2 { font-size:14px; margin:4px 0 8px; }
  .controls { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:8px; }
  input, select { font:inherit; padding:4px 6px; border:1px solid var(--line); border-radius:4px; }
  input[type=search] { flex:1; min-width:160px; }
  table { border-collapse:collapse; width:100%; font-size:12.5px; }
  th, td { text-align:left; padding:4px 6px; border-bottom:1px solid #eceef2; white-space:nowrap; }
  th { position:sticky; top:0; background:#fff; cursor:pointer; }
  tr:hover td { background:#f2f6fc; }
  .st { display:inline-block; width:9px; height:9px; border-radius:50%; margin-right:5px; vertical-align:middle; }
  .st.open { background:var(--ok); } .st.closed { background:var(--closed); } .st.failed { background:var(--fail); }
  .sev-high { color:var(--fail); font-weight:600; } .sev-medium { color:#b26a00; font-weight:600; } .sev-low { color:var(--mut); }
  .note { color:var(--mut); font-size:12px; padding:6px 12px 14px; }
  .legend { display:flex; gap:12px; font-size:12px; color:var(--mut); margin-top:6px; }
  #tablewrap { grid-column: 1 / -1; max-height:none; }
  #alerts td:last-child { white-space: normal; min-width: 260px; }
  .pop dt { color:var(--mut); font-size:11px; } .pop dd { margin:0 0 4px; }
</style>
</head>
<body>
<header>
  <h1>@@TITLE@@</h1>
  <div class="kpi">
    <div><b id="k-active">-</b>active sessions</div>
    <div><b id="k-total">-</b>sessions shown</div>
    <div><b id="k-ids">-</b>identities</div>
    <div><b id="k-countries">-</b>countries</div>
    <div><b id="k-fail">-</b>failed attempts</div>
    <div><b id="k-alerts">-</b>alerts</div>
  </div>
  <div class="note" id="gen"></div>
</header>
<main>
  <div>
    <div id="map" role="img" aria-label="Map of access origins"></div>
    <div class="legend"><span><span class="st open"></span>active</span><span><span class="st closed"></span>closed</span><span><span class="st failed"></span>failed</span><span><span class="st" style="background:#fff;border:2px solid #1d2433"></span>server</span><span id="mapmode"></span></div>
  </div>
  <section>
    <h2>Alerts</h2>
    <table><thead><tr><th>Time</th><th>Rule</th><th>Identity</th><th>Message</th></tr></thead><tbody id="alerts"></tbody></table>
  </section>
  <section id="tablewrap">
    <h2>Sessions</h2>
    <div class="controls">
      <input type="search" id="q" placeholder="Filter: identity, IP, country, city, hostname, OS, AS…" aria-label="Filter">
      <select id="fsvc" aria-label="Service"><option value="">all services</option><option>ssh</option><option>openvpn</option><option>wireguard</option><option>stunnel</option></select>
      <select id="fst" aria-label="Status"><option value="">all statuses</option><option value="open">active</option><option value="closed">closed</option><option value="failed">failed</option></select>
    </div>
    <table>
      <thead><tr>
        <th data-k="status">Status</th><th data-k="service">Service</th><th data-k="identity">Who</th>
        <th data-k="start_ts">From</th><th data-k="end_ts">To</th><th data-k="duration">Duration</th>
        <th data-k="origin_ip">Origin IP</th><th data-k="place">Location</th><th data-k="as_org">Network (AS)</th>
        <th data-k="client_hostname">Client host</th><th data-k="client_os">Client OS</th><th data-k="vpn_ip">VPN IP</th>
        <th data-k="via_id">Via</th><th data-k="reason">Detail</th>
      </tr></thead>
      <tbody id="rows"></tbody>
    </table>
  </section>
</main>
<p class="note" id="attrib"></p>
@@LEAFLET_JS@@
<script id="svs-data" type="application/json">@@DATA@@</script>
<script>
"use strict";
let DATA = JSON.parse(document.getElementById("svs-data").textContent);
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => { const e = document.createElement(tag); if (text !== undefined && text !== null) e.textContent = String(text); if (cls) e.className = cls; return e; };
const fmtTs = (t) => t ? new Date(t * 1000).toISOString().replace("T", " ").replace(".000Z", "Z") : "";
const fmtDur = (s) => { if (s == null) return ""; const d = Math.floor(s/86400), h = Math.floor(s%86400/3600), m = Math.floor(s%3600/60); return (d ? d+"d " : "") + (h ? h+"h " : "") + m + "m " + (s%60) + "s"; };
const place = (s) => s.geo_scope && s.geo_scope !== "public" ? (s.country || s.geo_scope) : [s.city, s.region, s.country].filter(Boolean).join(", ");
const now = () => Math.floor(Date.now() / 1000);
const duration = (s) => s.status === "failed" ? null : ((s.end_ts || (s.status === "open" ? now() : s.last_seen)) - s.start_ts);
let sortKey = "start_ts", sortDir = -1, map = null, layer = null, svg = null;

function matches(s, q) {
  if (!q) return true;
  const hay = [s.identity, s.origin_ip, s.src_ip, s.vpn_ip, s.country, s.country_code, s.city, s.region, s.as_org, s.asn,
               s.client_hostname, s.client_os, s.client_version, s.service, s.host, s.reason, s.key_id].join(" ").toLowerCase();
  return q.toLowerCase().split(/\s+/).every((w) => hay.includes(w));
}
function filtered() {
  const q = $("q").value.trim(), svc = $("fsvc").value, st = $("fst").value;
  return DATA.sessions.filter((s) => (!svc || s.service === svc) && (!st || s.status === st) && matches(s, q));
}
function renderKpis(rows) {
  $("k-active").textContent = rows.filter((s) => s.status === "open").length;
  $("k-total").textContent = rows.length;
  $("k-ids").textContent = new Set(rows.filter((s) => s.status !== "failed").map((s) => s.identity)).size;
  $("k-countries").textContent = new Set(rows.map((s) => s.country_code).filter(Boolean)).size;
  $("k-fail").textContent = rows.filter((s) => s.status === "failed").length;
  $("k-alerts").textContent = DATA.alerts.length;
}
function renderTable(rows) {
  const tb = $("rows"); tb.replaceChildren();
  const key = (s) => sortKey === "duration" ? duration(s) : sortKey === "place" ? place(s) : s[sortKey];
  rows.slice().sort((a, b) => { const x = key(a), y = key(b); return (x == null) - (y == null) || (x > y ? 1 : x < y ? -1 : 0) * sortDir; })
    .slice(0, 2000).forEach((s) => {
      const tr = el("tr"); const st = el("td"); st.append(el("span", null, "st " + s.status), document.createTextNode(s.status === "open" ? "active" : s.status)); tr.append(st);
      const viaTxt = s.via_id ? "#" + s.via_id : "";
      [s.service, s.identity, fmtTs(s.start_ts), s.status === "open" ? "(active)" : fmtTs(s.end_ts), fmtDur(duration(s)),
       s.origin_ip || s.src_ip, place(s), s.asn ? "AS" + s.asn + " " + (s.as_org || "") : "", s.client_hostname,
       s.client_os, s.vpn_ip, viaTxt, s.reason || s.auth_method].forEach((v) => tr.append(el("td", v)));
      tr.title = "session #" + s.id + (s.client_info_source ? " — client info source: " + s.client_info_source + " (declared by the client)" : "");
      tb.append(tr);
    });
}
function renderAlerts() {
  const tb = $("alerts"); tb.replaceChildren();
  DATA.alerts.slice().sort((a, b) => b.ts - a.ts).slice(0, 200).forEach((a) => {
    const tr = el("tr"); tr.append(el("td", fmtTs(a.ts)), el("td", a.rule, "sev-" + a.severity), el("td", a.identity), el("td", a.message)); tb.append(tr);
  });
  if (!DATA.alerts.length) { const tr = el("tr"); const td = el("td", "No alert in the selected period."); td.colSpan = 4; tr.append(td); tb.append(tr); }
}
function groups(rows) {
  const g = new Map();
  rows.filter((s) => s.lat != null && s.lon != null).forEach((s) => {
    const k = s.lat.toFixed(2) + "," + s.lon.toFixed(2);
    if (!g.has(k)) g.set(k, { lat: s.lat, lon: s.lon, items: [] });
    g.get(k).items.push(s);
  });
  return [...g.values()];
}
const color = (items) => items.some((s) => s.status === "open") ? "#2e7d32" : items.every((s) => s.status === "failed") ? "#c62828" : "#1565c0";
function popup(gr) {
  const box = el("div", null, "pop"); const s0 = gr.items[0];
  box.append(el("strong", place(s0) || "unknown location")); box.append(el("div", (s0.asn ? "AS" + s0.asn + " " : "") + (s0.as_org || "")));
  const dl = el("dl");
  gr.items.slice(0, 12).forEach((s) => {
    dl.append(el("dt", fmtTs(s.start_ts) + " → " + (s.status === "open" ? "active" : fmtTs(s.end_ts))));
    dl.append(el("dd", [s.identity, s.service, s.origin_ip, s.client_hostname, s.client_os, s.status].filter(Boolean).join(" · ")));
  });
  if (gr.items.length > 12) dl.append(el("dd", "… " + (gr.items.length - 12) + " more"));
  box.append(dl); return box;
}
function renderMap(rows) {
  const gs = groups(rows);
  if (map) {
    layer.clearLayers();
    gs.forEach((gr) => {
      const r = Math.min(6 + Math.sqrt(gr.items.length) * 3, 26);
      L.circleMarker([gr.lat, gr.lon], { radius: r, color: color(gr.items), weight: 2, fillOpacity: 0.45 }).bindPopup(popup(gr)).addTo(layer);
      if (DATA.server) L.polyline([[gr.lat, gr.lon], [DATA.server.lat, DATA.server.lon]], { color: color(gr.items), weight: 1, opacity: 0.35 }).addTo(layer);
    });
    if (DATA.server) L.circleMarker([DATA.server.lat, DATA.server.lon], { radius: 7, color: "#1d2433", weight: 3, fillColor: "#ffffff", fillOpacity: 1 })
      .bindTooltip(DATA.server.name || "server", { permanent: true, direction: "right", offset: [8, 0] }).addTo(layer);
    return;
  }
  // offline fallback: equirectangular projection with graticule, no basemap
  const NS = "http://www.w3.org/2000/svg";
  if (!svg) {
    svg = document.createElementNS(NS, "svg"); svg.setAttribute("viewBox", "-180 -90 360 180"); svg.setAttribute("width", "100%"); svg.setAttribute("height", "100%");
    svg.setAttribute("preserveAspectRatio", "xMidYMid meet"); $("map").append(svg);
  }
  svg.replaceChildren();
  for (let x = -180; x <= 180; x += 30) { const l = document.createElementNS(NS, "line"); l.setAttribute("x1", x); l.setAttribute("x2", x); l.setAttribute("y1", -90); l.setAttribute("y2", 90); l.setAttribute("stroke", "#b8c4d2"); l.setAttribute("stroke-width", x === 0 ? 0.4 : 0.2); svg.append(l); }
  for (let y = -90; y <= 90; y += 30) { const l = document.createElementNS(NS, "line"); l.setAttribute("x1", -180); l.setAttribute("x2", 180); l.setAttribute("y1", y); l.setAttribute("y2", y); l.setAttribute("stroke", "#b8c4d2"); l.setAttribute("stroke-width", y === 0 ? 0.4 : 0.2); svg.append(l); }
  if (DATA.server) {
    const c = document.createElementNS(NS, "circle"); c.setAttribute("cx", DATA.server.lon); c.setAttribute("cy", -DATA.server.lat);
    c.setAttribute("r", 2.2); c.setAttribute("fill", "#fff"); c.setAttribute("stroke", "#1d2433"); c.setAttribute("stroke-width", 0.9);
    const t = document.createElementNS(NS, "title"); t.textContent = DATA.server.name || "server"; c.append(t); svg.append(c);
  }
  gs.forEach((gr) => {
    const c = document.createElementNS(NS, "circle"); c.setAttribute("cx", gr.lon); c.setAttribute("cy", -gr.lat);
    c.setAttribute("r", Math.min(1.5 + Math.sqrt(gr.items.length), 6)); c.setAttribute("fill", color(gr.items)); c.setAttribute("fill-opacity", "0.6");
    const t = document.createElementNS(NS, "title"); t.textContent = place(gr.items[0]) + " — " + gr.items.map((s) => s.identity + " (" + s.service + ")").slice(0, 8).join(", "); c.append(t); svg.append(c);
  });
}
function renderAll() { const rows = filtered(); renderKpis(rows); renderTable(rows); renderMap(rows); }
function init() {
  if (DATA.tiles && typeof L !== "undefined") {
    map = L.map("map", { worldCopyJump: true }).setView([30, 10], 2);
    L.tileLayer(DATA.tiles, { maxZoom: 12, attribution: DATA.tilesAttribution }).addTo(map);
    layer = L.layerGroup().addTo(map);
    $("mapmode").textContent = "";
  } else {
    $("mapmode").textContent = "offline map (no basemap: grid 30°)";
  }
  $("gen").textContent = (DATA.live ? "live — refreshed every 30 s" : "generated " + (DATA.generated || "")) ;
  $("attrib").textContent = [DATA.geoAttribution, "Geolocation is approximate. Client hostname/OS are declared by the client and are not proof of identity."].filter(Boolean).join(" — ");
  ["q", "fsvc", "fst"].forEach((id) => $(id).addEventListener("input", renderAll));
  document.querySelectorAll("th[data-k]").forEach((th) => th.addEventListener("click", () => { const k = th.dataset.k; sortDir = sortKey === k ? -sortDir : -1; sortKey = k; renderAll(); }));
  renderAlerts(); renderAll();
  if (DATA.live) setInterval(refresh, 30000);
}
async function refresh() {
  try {
    const r = await fetch(DATA.live, { credentials: "same-origin", cache: "no-store" });
    if (!r.ok) return;
    const d = await r.json(); DATA.sessions = d.sessions; DATA.alerts = d.alerts; renderAlerts(); renderAll();
  } catch (e) { /* keep last data */ }
}
init();
</script>
</body>
</html>
"""
