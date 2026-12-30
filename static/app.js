// Dashboard. Text from logs is attacker-controlled, so we ONLY use textContent (never innerHTML).
const $ = (id) => document.getElementById(id);
let job = null;

function tag(name, text, cls) {
  const e = document.createElement(name);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}
function table(el, head, rows) {
  el.replaceChildren();
  const h = tag("tr"); head.forEach((t) => h.append(tag("th", t))); el.append(h);
  rows.forEach((r) => { const tr = tag("tr"); r.forEach((c) => tr.append(tag("td", String(c), c === "high" || c === "medium" ? c : ""))); el.append(tr); });
  if (!rows.length) el.append(tag("tr", "None"));
}
function bars(el, pairs) {
  el.replaceChildren();
  const max = Math.max(1, ...pairs.map((p) => p[1]));
  pairs.forEach(([name, n]) => {
    const row = tag("div", undefined, "row"), b = tag("i");
    b.style.width = (n / max) * 200 + "px";
    row.append(tag("span", name), b, tag("b", n)); el.append(row);
  });
  if (!pairs.length) el.append(tag("p", "Nothing found", "small"));
}
function line(el, pts) {  // simple SVG line chart
  el.replaceChildren();
  if (!pts.length) { el.append(tag("p", "Nothing found", "small")); return; }
  const W = 600, H = 160, max = Math.max(1, ...pts.map((p) => p.count));
  const x = (i) => 30 + (pts.length < 2 ? 270 : (i * 540) / (pts.length - 1));
  const y = (v) => H - 25 - (v / max) * (H - 50);
  const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  const add = (t, a, txt) => { const n = document.createElementNS(ns, t); for (const k in a) n.setAttribute(k, a[k]); if (txt) n.textContent = txt; svg.append(n); };
  add("polyline", { fill: "none", stroke: "#2f5bea", "stroke-width": 2, points: pts.map((p, i) => `${x(i)},${y(p.count)}`).join(" ") });
  pts.forEach((p, i) => { add("circle", { cx: x(i), cy: y(p.count), r: 4, fill: "#2f5bea" }); add("text", { x: x(i), y: H - 6, "text-anchor": "middle", "font-size": 11 }, p.hour.slice(11, 13) + ":00"); add("text", { x: x(i), y: y(p.count) - 8, "text-anchor": "middle", "font-size": 11 }, p.count); });
  el.append(svg);
}

function show(r) {
  const s = r.summary;
  $("tiles").replaceChildren();
  [["Lines read", s.lines_total], ["Detections", s.detections], ["Attacker IPs", s.unique_attackers], ["Malformed", s.malformed]]
    .forEach(([k, v]) => { const t = tag("div", undefined, "tile"); t.append(tag("b", v), tag("span", k, "small")); $("tiles").append(t); });
  line($("line"), r.timeline);
  bars($("types"), Object.entries(r.by_type));
  table($("top"), ["IP", "Country", "Hits", "Types"], r.top_attackers.map((a) => [a.ip, a.country, a.detections, Object.keys(a.types).join(", ")]));
  bars($("geo"), r.countries.map((c) => [c.country, c.detections]));
  table($("det"), ["Line", "Time", "IP", "Type", "Severity", "Request"], r.detections.map((d) => [d.line, d.time.slice(0, 19).replace("T", " "), d.ip, d.type, d.severity, d.target]));
  table($("bad"), ["Line", "Content"], r.quarantine.map((q) => [q.line, q.text]));
  $("note").textContent = r.note + " Log period: " + s.log_time_first + " to " + s.log_time_last + ". Checked at " + s.processed_at + ".";
  $("out").hidden = false;
}

async function start(request) {            // 1) submit -> 2) poll -> 3) show report
  $("out").hidden = true; $("msg").textContent = "Submitting...";
  const res = await request, data = await res.json();
  if (!res.ok) { $("msg").textContent = data.error; return; }
  for (;;) {
    const j = await (await fetch("/api/jobs/" + data.job_id)).json();
    $("msg").textContent = `${j.status}: ${j.lines_processed} lines (${j.malformed_count} malformed)`;
    if (j.status === "failed") { $("msg").textContent = "Failed: " + j.error; return; }
    if (j.status === "done") break;
    await new Promise((r) => setTimeout(r, 700));
  }
  job = data.job_id;
  show(await (await fetch(`/api/jobs/${job}/report`)).json());
}
$("demo").onclick = () => start(fetch("/api/jobs/demo", { method: "POST" }));
$("go").onclick = () => {
  const f = $("file").files[0];
  if (!f) { $("msg").textContent = "Choose a file first."; return; }
  const fd = new FormData(); fd.append("file", f);
  start(fetch("/api/jobs", { method: "POST", body: fd }));
};
$("ej").onclick = () => job && (location.href = `/api/jobs/${job}/export?format=json`);
$("ec").onclick = () => job && (location.href = `/api/jobs/${job}/export?format=csv`);
