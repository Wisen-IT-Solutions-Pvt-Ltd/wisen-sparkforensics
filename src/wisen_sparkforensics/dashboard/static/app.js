// wisen-sparkforensics dashboard. All text is inserted with textContent (never innerHTML) so evidence cannot inject markup.
"use strict";
const $ = (s) => document.querySelector(s);
let token = sessionStorage.getItem("sf-token") || "";
let current = null;
let view = "overview";
const SEV = { critical: "#b3261e", high: "#d9480f", medium: "#e8a400", low: "#2f7bbf", info: "#8a8f98" };

function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v; else if (k === "text") e.textContent = v; else e.setAttribute(k, v);
  }
  for (const c of children) if (c !== null && c !== undefined) e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return e;
}
const svgEl = (tag, attrs = {}) => { const e = document.createElementNS("http://www.w3.org/2000/svg", tag); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v); return e; };
const pct = (x) => (x === null || x === undefined ? "n/a" : Math.round(x * 100) + "%");
const bytes = (n) => { if (n === null || n === undefined) return "n/a"; const u = ["B", "KiB", "MiB", "GiB", "TiB"]; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return n.toFixed(i ? 1 : 0) + " " + u[i]; };
const time = (ms) => (ms ? new Date(ms).toISOString().replace("T", " ").slice(0, 23) : "-");
const sevPill = (s) => el("span", { class: "pill sev-" + s, text: s });

async function api(path) {
  const r = await fetch(path, { headers: token ? { Authorization: "Bearer " + token } : {} });
  if (r.status === 401) {
    $("#tokenDialog").showModal();
    await new Promise((res) => $("#tokenDialog").addEventListener("close", res, { once: true }));
    token = $("#tokenInput").value; sessionStorage.setItem("sf-token", token);
    return api(path);
  }
  if (!r.ok) throw new Error(path + ": HTTP " + r.status);
  return r.json();
}

function table(cols, rows) {
  const t = el("table");
  t.append(el("tr", {}, ...cols.map((c) => el("th", { text: c[0] }))));
  for (const r of rows) t.append(el("tr", {}, ...cols.map((c) => { const v = c[1](r); return el("td", {}, v instanceof Node ? v : String(v ?? "")); })));
  return t;
}

async function loadIncidents() {
  const list = await api("/api/incidents");
  const sel = $("#incident");
  sel.replaceChildren(...list.map((i) => el("option", { value: i.id, text: `${i.severity.toUpperCase()} ${i.title}` })));
  if (!list.length) { $("#view").replaceChildren(el("p", { class: "muted", text: "No incidents. Start with: sparkforensics dashboard --incident incident.json" })); return; }
  sel.onchange = () => show(sel.value);
  await show(list[0].id);
}

async function show(id) { current = id; await render(); }

async function render() {
  const v = $("#view");
  v.replaceChildren(el("p", { class: "muted", text: "Loading..." }));
  try { v.replaceChildren(await VIEWS[view](current)); } catch (e) { v.replaceChildren(el("p", { text: "Error: " + e.message })); }
}

const VIEWS = {
  async overview(id) {
    const d = await api(`/api/incidents/${id}`); const r = d.report; const c = r.classification;
    const root = el("div");
    root.append(el("h2", { text: r.meta.title }), el("p", {}, sevPill(c.severity), " ", el("b", { text: c.primary_label }), " ", el("span", { class: "muted", text: `status ${r.meta.status} · signature ${r.meta.signature}` })));
    root.append(el("p", { text: r["executive-summary"] }));
    const g = el("div", { class: "grid" });
    const imp = c.impact;
    for (const [k, val] of [["failed jobs", `${imp.failed_jobs}/${imp.total_jobs}`], ["failed stages", imp.failed_stages], ["failed task attempts", imp.failed_task_attempts],
      ["lost executors", imp.lost_executors], ["evidence records", r.provenance.evidence_records], ["hypotheses", r.hypotheses.length]])
      g.append(el("div", { class: "stat" }, el("div", { class: "muted", text: k }), el("div", { class: "v", text: val })));
    root.append(g, el("h2", { text: "Affected components" }), el("p", { text: (r.components || []).join(", ") || "none recorded" }));
    root.append(el("h2", { text: "Root cause hypotheses" }));
    for (const h of r.hypotheses.slice(0, 5)) root.append(el("div", { class: "card" }, el("b", { text: `${h.rank}. ${h.title}` }), " ", el("span", { class: "pill", text: `${h.status} ${pct(h.confidence)}` }), el("div", { text: h.description })));
    if (!r.hypotheses.length) root.append(el("p", { text: "Inconclusive: no hypothesis reached 'possible'." }));
    root.append(el("h2", { text: "Recommended actions" }));
    for (const x of r.remediation.slice(0, 6)) root.append(el("div", { class: "card" }, el("b", { text: x.title }), el("div", { text: x.proposal }), el("div", { class: "muted", text: x.caveat })));
    root.append(el("h2", { text: "Evidence coverage" }), table([["source", (x) => x.source], ["status", (x) => x.status], ["detail", (x) => x.detail]], d.coverage));
    root.append(el("h2", { text: "Limitations" }), el("ul", {}, ...r.limitations.map((l) => el("li", { text: `${l.code}: ${l.message}` }))));
    return root;
  },
  async timeline(id) {
    const d = await api(`/api/incidents/${id}/timeline`);
    const evs = d.events.filter((e) => e.time_ms);
    const root = el("div", {}, el("h2", { text: `Execution timeline (${d.events.length} events)` }));
    if (!evs.length) { root.append(el("p", { text: "No timestamped events." })); return root; }
    const start = Math.min(...evs.map((e) => e.time_ms)), end = Math.max(...evs.map((e) => e.end_ms || e.time_ms)), span = Math.max(1, end - start);
    const lanes = [...new Set(evs.map((e) => e.lane))].slice(0, 30), W = 1150, L = 170, H = 30 + lanes.length * 22;
    const svg = svgEl("svg", { width: W, height: H, role: "img", "aria-label": "timeline" });
    lanes.forEach((ln, i) => { const t = svgEl("text", { x: 4, y: 42 + i * 22 }); t.textContent = ln.slice(0, 26); svg.append(t); });
    for (let i = 0; i <= 5; i++) { const x = L + ((W - L - 20) * i) / 5; const t = svgEl("text", { x, y: 12 }); t.textContent = `+${Math.round((span * i) / 5000)}s`; svg.append(svgEl("line", { x1: x, y1: 18, x2: x, y2: H, stroke: "#8884" }), t); }
    for (const e of evs) {
      const li = lanes.indexOf(e.lane); if (li < 0) continue;
      const x = L + ((e.time_ms - start) / span) * (W - L - 20), w = Math.max(2, e.end_ms ? ((e.end_ms - e.time_ms) / span) * (W - L - 20) : 2);
      const r = svgEl("rect", { x, y: 33 + li * 22, width: w, height: 12, fill: SEV[e.severity], opacity: 0.85 });
      if (e.quality !== "observed") r.setAttribute("stroke-dasharray", "2,2"), r.setAttribute("stroke", "#000");
      const tt = svgEl("title"); tt.textContent = `${time(e.time_ms)} ${e.label} (${e.quality})`; r.append(tt); svg.append(r);
    }
    root.append(svg);
    for (const n of d.notes) root.append(el("p", { class: "muted", text: n }));
    if (d.critical_path.length) root.append(el("h3", { text: "Critical path" }), el("p", { text: d.critical_path.map((s) => `${s.node} (${((s.duration_ms || 0) / 1000).toFixed(1)} s)`).join(" → ") }));
    root.append(el("h3", { text: "Failures and key events" }), table([["time", (e) => time(e.time_ms)], ["q", (e) => e.quality], ["lane", (e) => e.lane], ["severity", (e) => sevPill(e.severity)], ["event", (e) => e.label]],
      d.events.filter((e) => ["critical", "high", "medium"].includes(e.severity)).slice(0, 300)));
    return root;
  },
  async rootcause(id) {
    const d = await api(`/api/incidents/${id}`); const ev = Object.fromEntries([...d.report.supporting, ...d.report.contradictory].map((e) => [e.id, e]));
    const root = el("div", {}, el("h2", { text: "Root cause explorer" }));
    for (const h of d.hypotheses) {
      const c = el("div", { class: "card" }, el("h3", { text: `${h.rank}. ${h.title}` }), el("span", { class: "pill", text: `${h.status} · ${pct(h.confidence)} · ${h.category}${h.initiating ? " · initiating" : ""}` }), el("p", { text: h.description }));
      if (h.explained_by.length) c.append(el("div", { class: "muted", text: "explained by " + h.explained_by.join(", ") }));
      if (h.alternatives.length) c.append(el("div", { class: "muted", text: "alternatives: " + h.alternatives.join(", ") }));
      c.append(el("b", { text: "Supporting evidence" }), el("ul", {}, ...h.supporting_evidence.slice(0, 8).map((e) => el("li", { text: `${e} ${ev[e] ? ev[e].summary : ""}` }))));
      if (h.contradictory_evidence.length) c.append(el("b", { text: "Contradictory evidence" }), el("ul", {}, ...h.contradictory_evidence.map((e) => el("li", { text: `${e} ${ev[e] ? ev[e].summary : ""}` }))));
      c.append(el("details", {}, el("summary", { text: "Confidence calculation" }), el("ul", {}, ...h.confidence_explanation.map((x) => el("li", { text: x })))));
      if (h.contributing_factors.length) c.append(el("div", { class: "muted", text: "contributing factors: " + h.contributing_factors.join(", ") }));
      root.append(c);
    }
    return root;
  },
  async executors(id) {
    const d = await api(`/api/incidents/${id}/executors`);
    const root = el("div", {}, el("h2", { text: `Executors (${d.executors.length})` }));
    if (d.note) root.append(el("p", { class: "muted", text: d.note }));
    root.append(table([["id", (e) => e.id], ["host", (e) => e.host], ["added", (e) => time(e.added_ms)], ["removed", (e) => time(e.removed_ms)], ["removal", (e) => e.removal_kind ? `${e.removal_kind}${e.expected === true ? " (expected)" : e.expected === false ? " (failure)" : ""}` : ""],
      ["tasks", (e) => e.tasks], ["failed", (e) => e.failed], ["lost with", (e) => e.lost_tasks], ["GC", (e) => pct(e.gc_ratio)], ["heap peak", (e) => bytes(e.heap_peak)], ["reason", (e) => e.removed_reason || ""]], d.executors));
    return root;
  },
  async memory(id) {
    const d = await api(`/api/incidents/${id}/memory`);
    const root = el("div", {}, el("h2", { text: "Memory investigation" }));
    if (d.note) { root.append(el("p", { class: "muted", text: d.note })); return root; }
    const c = d.config;
    root.append(el("div", { class: "grid" }, ...[["executor heap", bytes(c.executor_heap)], ["overhead", bytes(c.executor_overhead)], ["container estimate", bytes(d.container_estimate)], ["driver heap", bytes(c.driver_heap)], ["disk spill", bytes(d.total_disk_spill)], ["peaks recorded", d.has_peaks ? "yes" : "no"]]
      .map(([k, v]) => el("div", { class: "stat" }, el("div", { class: "muted", text: k }), el("div", { class: "v", text: v })))));
    root.append(el("h3", { text: "Executor peaks" }), table([["executor", (e) => e.executor_id], ["heap peak", (e) => bytes(e.heap_peak)], ["heap %", (e) => pct(e.heap_ratio)], ["python RSS", (e) => bytes(e.python_rss_peak)], ["JVM RSS", (e) => bytes(e.jvm_rss_peak)], ["direct", (e) => bytes(e.direct_peak)]], d.executors));
    const sp = d.stages.filter((s) => s.spill_disk > 0).sort((a, b) => b.spill_disk - a.spill_disk).slice(0, 20); const mx = Math.max(1, ...sp.map((s) => s.spill_disk));
    root.append(el("h3", { text: "Spill by stage" }), table([["stage", (s) => s.stage], ["disk spill", (s) => bytes(s.spill_disk)], ["", (s) => { const b = el("div", { class: "bar" }); b.style.width = Math.round((s.spill_disk / mx) * 300) + "px"; return b; }]], sp));
    root.append(el("h3", { text: "Memory findings" }), el("ul", {}, ...d.findings.map((f) => el("li", { text: `${f.rule_id} ${f.title}: ${f.summary}` }))));
    return root;
  },
  async graph(id) {
    const d = await api(`/api/incidents/${id}/graph`);
    const root = el("div", {}, el("h2", { text: "Dependencies and failure propagation" }));
    root.append(el("h3", { text: "Jobs" }), table([["job", (j) => j.id], ["result", (j) => j.result], ["stages", (j) => j.stages.join(", ")]], d.jobs));
    root.append(el("h3", { text: "Stages" }), table([["stage", (s) => `${s.id}.${s.attempt}`], ["status", (s) => s.status], ["parents", (s) => s.parents.join(", ")], ["jobs", (s) => s.jobs.join(", ")], ["name", (s) => s.name]], d.stages));
    root.append(el("h3", { text: "Failure propagation" }), table([["from", (e) => e.from], ["relation", (e) => e.relation], ["to", (e) => e.to]], d.propagation.slice(0, 500)));
    return root;
  },
  async comparison(id) {
    const d = await api(`/api/incidents/${id}/comparison`);
    const root = el("div", {}, el("h2", { text: "Historical comparison" }));
    if (!d.comparisons.length) root.append(el("p", { class: "muted", text: "No baseline was provided (sparkforensics investigate eventlog ... --baseline good-run)." }));
    for (const c of d.comparisons) {
      for (const w of c.warnings) root.append(el("p", { class: "muted", text: "warning: " + w }));
      root.append(table([["relevance", (x) => x.relevance.toFixed(2)], ["area", (x) => x.area], ["change", (x) => x.description]], c.changes.slice(0, 80)));
    }
    return root;
  },
  async evidence(id) {
    const root = el("div", {}, el("h2", { text: "Evidence explorer" }));
    const q = el("input", { placeholder: "search", "aria-label": "search" }), src = el("select", { "aria-label": "source" }), cat = el("select", { "aria-label": "category" });
    const out = el("div");
    const go = async () => {
      const p = new URLSearchParams(); if (q.value) p.set("q", q.value); if (src.value) p.set("source", src.value); if (cat.value) p.set("category", cat.value);
      const d = await api(`/api/incidents/${id}/evidence?` + p.toString());
      if (src.options.length === 0) { src.append(el("option", { value: "", text: "all sources" }), ...d.sources.map((s) => el("option", { value: s, text: s }))); cat.append(el("option", { value: "", text: "all categories" }), ...d.categories.map((s) => el("option", { value: s, text: s }))); }
      out.replaceChildren(el("p", { class: "muted", text: `${d.total} record(s)` }), table([["id", (e) => e.id], ["origin", (e) => e.origin], ["source", (e) => e.source_type], ["location", (e) => e.source_location], ["time", (e) => time(e.event_time_ms)], ["category", (e) => e.category], ["summary", (e) => e.summary], ["integrity", (e) => (e.integrity_ok ? "ok" : "MISMATCH")]], d.records));
    };
    q.onchange = go; src.onchange = go; cat.onchange = go;
    root.append(el("div", {}, q, " ", src, " ", cat), out);
    await go();
    return root;
  },
  async kb(id) {
    const root = el("div", {}, el("h2", { text: "Incident knowledge base" }));
    const [similar, recurring, hist] = await Promise.all([api(`/api/kb/similar/${id}`), api("/api/kb/recurring"), api(`/api/kb/history/${id}`)]);
    const cols = [["id", (r) => r.id], ["created", (r) => (r.created_at || "").slice(0, 19)], ["severity", (r) => r.severity], ["root cause", (r) => r.root_cause], ["resolution", (r) => r.resolution_status], ["confirmed", (r) => r.confirmed_root_cause || ""], ["score", (r) => (r.score || 0).toFixed(2)]];
    root.append(el("h3", { text: "Similar incidents" }), similar.length ? table(cols, similar) : el("p", { class: "muted", text: "none" }));
    root.append(el("h3", { text: "Recurring failures" }), table([["count", (r) => r.n], ["signature", (r) => r.signature], ["title", (r) => r.title], ["first", (r) => r.first.slice(0, 10)], ["last", (r) => r.last.slice(0, 10)]], recurring));
    root.append(el("h3", { text: "Resolution history" }), table([["when", (r) => r.created_at], ["action", (r) => r.action], ["outcome", (r) => r.outcome]], hist.remediations));
    const q = el("input", { placeholder: "search all incidents" }), res = el("div");
    q.onchange = async () => res.replaceChildren(table(cols, await api("/api/kb/search?q=" + encodeURIComponent(q.value))));
    root.append(el("h3", { text: "Search" }), q, res);
    return root;
  },
};

for (const b of document.querySelectorAll("#tabs button")) b.onclick = () => { document.querySelectorAll("#tabs button").forEach((x) => x.classList.remove("active")); b.classList.add("active"); view = b.dataset.view; if (current) render(); };
loadIncidents().catch((e) => $("#view").replaceChildren(el("p", { text: "Error: " + e.message })));
