// Java Vulnerability Scanner - page logic (no libraries). Talks to the Flask API in webapp.py.
"use strict";
const $ = (id) => document.getElementById(id);
const el = (tag, attrs = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v; else if (k === "text") e.textContent = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined && v !== false) e.setAttribute(k, v);
  }
  for (const c of kids.flat()) if (c !== null && c !== undefined) e.append(c.nodeType ? c : document.createTextNode(String(c)));
  return e;
};
const SEVC = { ERROR: "var(--err)", HIGH: "var(--high)", MEDIUM: "var(--med)", LOW: "var(--low)", INFO: "var(--info)" };
const state = { tab: "paste", files: [], scan: null, filter: "all", current: null };

// ---------------------------------------------------------------- theme
$("themeBtn").addEventListener("click", () => {
  const dark = document.documentElement.classList.toggle("dark");
  try { localStorage.setItem("theme", dark ? "dark" : "light"); } catch (e) { /* ignore */ }
});

// ---------------------------------------------------------------- tabs
document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => {
  state.tab = b.dataset.tab;
  document.querySelectorAll(".tab").forEach((x) => x.setAttribute("aria-selected", String(x === b)));
  document.querySelectorAll(".tabpanel").forEach((p) => p.classList.toggle("hidden", p.id !== "panel-" + state.tab));
}));

// ---------------------------------------------------------------- samples
fetch("api/samples").then((r) => r.json()).then((list) => {
  for (const s of list) {
    $("samples").append(el("button", { class: "chip", type: "button", text: s.title, onclick: (e) => {
      $("code").value = s.code; $("code").dataset.name = s.name;
      document.querySelectorAll("#samples .chip").forEach((c) => c.classList.toggle("on", c === e.target));
    } }));
  }
}).catch(() => {});
$("code").addEventListener("input", () => { delete $("code").dataset.name; });
document.querySelectorAll("[data-repo]").forEach((b) => b.addEventListener("click", () => { $("repo").value = b.dataset.repo; }));

// ---------------------------------------------------------------- upload
const drop = $("drop"), input = $("files");
const showFiles = () => {
  $("filelist").replaceChildren(...state.files.map((f) => el("div", { text: `${f.name} (${Math.max(1, Math.round(f.size / 1024))} KB)` })));
};
input.addEventListener("change", () => { state.files = [...input.files]; showFiles(); });
["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
drop.addEventListener("drop", (e) => { state.files = [...e.dataTransfer.files].filter((f) => /\.(java|zip)$/i.test(f.name)); showFiles(); });

// ---------------------------------------------------------------- scan
let stepTimer = null;
function steps(active, final) {
  document.querySelectorAll(".step").forEach((s) => {
    const n = +s.dataset.step;
    s.classList.toggle("active", !final && n === active);
    s.classList.toggle("done", final ? true : n < active);
    s.classList.remove("bad");
  });
}
function showError(msg) { $("errorBox").textContent = msg; $("errorBox").classList.remove("hidden"); }

$("scanBtn").addEventListener("click", async () => {
  $("errorBox").classList.add("hidden");
  const compile = $("compile").checked ? "1" : "0", threshold = $("threshold").value;
  let req;
  if (state.tab === "paste") {
    if (!$("code").value.trim()) return showError("Paste some Java code first, or pick a sample.");
    const fd = new FormData(); fd.append("code", $("code").value); fd.append("compile", compile); fd.append("threshold", threshold);
    if ($("code").dataset.name) fd.append("name", $("code").dataset.name);
    req = fetch("api/scan", { method: "POST", body: fd });
  } else if (state.tab === "upload") {
    if (!state.files.length) return showError("Choose .java files or a .zip first.");
    const fd = new FormData(); state.files.forEach((f) => fd.append("files", f, f.name)); fd.append("compile", compile); fd.append("threshold", threshold);
    req = fetch("api/scan", { method: "POST", body: fd });
  } else {
    if (!$("repo").value.trim()) return showError("Paste a GitHub repository link first.");
    req = fetch("api/github", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: $("repo").value.trim(), compile, threshold }) });
  }
  const btn = $("scanBtn"); btn.disabled = true; btn.querySelector("span").textContent = "Scanning…";
  let k = 1; steps(1); clearInterval(stepTimer); stepTimer = setInterval(() => { if (k < 3) steps(++k); }, 900);
  try {
    const r = await req; let j = {};
    try { j = await r.json(); } catch (e) { j = { error: r.status === 502 || r.status === 503 ? "The server is waking up (free hosting sleeps when idle). Try again in a minute." : "The server sent an unexpected answer." }; }
    if (!r.ok || j.error) throw new Error(j.error || "Scan failed.");
    clearInterval(stepTimer); steps(4, true);
    if (j.status === "FAIL") document.querySelector('.step[data-step="4"]').classList.add("bad");
    render(j);
  } catch (e) {
    clearInterval(stepTimer); steps(0); showError(e.message === "Failed to fetch" ? "Could not reach the server. Check your connection and try again." : e.message);
  } finally { btn.disabled = false; btn.querySelector("span").textContent = "Scan code"; }
});

// ---------------------------------------------------------------- results
function render(j) {
  state.scan = j; state.current = null;
  $("results").classList.remove("hidden");
  const st = j.stats, errors = (j.syntax_errors || 0) + (j.compile_errors || 0);
  const autoFix = Object.values(j.fixable).reduce((a, b) => a + b.auto, 0);
  const sentence = j.status === "PASS"
    ? `No high or medium risk found in ${j.files_scanned} file${j.files_scanned > 1 ? "s" : ""}.`
    : `${j.flagged} of ${j.files_scanned} file${j.files_scanned > 1 ? "s" : ""} failed: ${st.findings} finding${st.findings === 1 ? "" : "s"}${errors ? `, including ${errors} error${errors > 1 ? "s" : ""} that stop the code compiling` : ""}.`;
  $("verdict").className = "verdict " + j.status;
  $("verdict").replaceChildren(el("div", { class: "big", text: j.status }),
    el("div", {}, el("p", { text: sentence }), el("p", { class: "when", text: `${j.source} · scanned in ${j.seconds} s · model ${j.model}` })));
  $("notes").replaceChildren(...(j.notes || []).map((n) => el("li", { text: n }))); $("notes").classList.toggle("hidden", !(j.notes || []).length);
  const stat = (v, k, cls = "") => el("div", { class: "stat " + cls }, el("div", { class: "v", text: v }), el("div", { class: "k", text: k }));
  $("stats").replaceChildren(stat(j.files_scanned, "files scanned"), stat(j.flagged, "files failed", j.flagged ? "red" : "green"),
    stat(st.findings, "findings", st.findings ? "red" : "green"), stat(errors, "syntax / compile errors", errors ? "purple" : "green"),
    stat(autoFix, "automatic fixes ready", autoFix ? "green" : ""));
  renderErrors(j); renderDonut(st.by_severity); renderTypes(st.by_type); renderRisk(j.results);
  const dl = (fmt, label) => el("a", { class: "btn ghost", href: `report/${j.scan_id}.${fmt}`, download: "" }, label);
  $("downloads").replaceChildren(dl("pdf", "PDF report"), dl("json", "JSON"), dl("sarif", "SARIF"), dl("md", "Markdown"));
  renderFiles();
  const first = j.results.find((r) => r.flagged) || j.results[0];
  if (first) openFile(first.file, false);
  $("results").scrollIntoView({ behavior: "smooth", block: "start" });
}

function renderErrors(j) {
  const box = $("errcheck"), cc = j.compile_check || {};
  const items = [];
  for (const r of j.results) for (const f of r.findings) if (f.kind === "syntax" || f.kind === "compile") items.push([r.file, f]);
  const libs = new Set(); for (const r of j.results) for (const f of r.findings) if (f.kind === "library") libs.add(f.finding.replace(/^library not available here: /, "").replace(/ \(.*$/, ""));
  const kids = [el("p", { class: "small muted", text: cc.note || "" })];
  if (!items.length) kids.push(el("p", { class: "ok-line", text: "✓ No syntax or compile errors" + (cc.used ? "" : " (syntax checked)") }));
  else kids.push(el("ul", { class: "errlist" }, items.slice(0, 40).map(([file, f]) => el("li", { onclick: () => openFile(file, true, f.line) },
    el("span", { class: "badge b-ERROR", text: f.kind === "syntax" ? "SYNTAX" : "COMPILE" }),
    el("span", {}, el("b", { text: `${file.split("/").pop()}:${f.line} ` }), f.finding.replace(/^(syntax|compile) error: /, ""))))));
  if (items.length) kids.push(el("p", { class: "small", text: "Click an error to see the correction. Use “Apply all automatic fixes & check” to correct the file." }));
  if (libs.size) kids.push(el("p", { class: "small muted", text: `Libraries not on the server (not compile-checked, not an error): ${[...libs].slice(0, 6).join(", ")}${libs.size > 6 ? "…" : ""}` }));
  box.replaceChildren(...kids);
}

function renderDonut(sevIn) {
  const sev = {}; for (const k of ["ERROR", "HIGH", "MEDIUM", "LOW"]) sev[k] = sevIn[k] || 0;   // fixed order (JSON keys arrive sorted)
  const total = Object.values(sev).reduce((a, b) => a + b, 0);
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg"); svg.setAttribute("viewBox", "0 0 42 42"); svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", Object.entries(sev).map(([k, v]) => `${k} ${v}`).join(", "));
  const circ = (attrs) => { const c = document.createElementNS("http://www.w3.org/2000/svg", "circle"); for (const [k, v] of Object.entries(attrs)) c.setAttribute(k, v); svg.append(c); return c; };
  circ({ cx: 21, cy: 21, r: 15.9155, fill: "none", stroke: "var(--soft)", "stroke-width": 6 });
  let off = 25;
  for (const [k, v] of Object.entries(sev)) {
    if (!v) continue;
    const p = (v / total) * 100;
    circ({ cx: 21, cy: 21, r: 15.9155, fill: "none", stroke: SEVC[k], "stroke-width": 6, "stroke-dasharray": `${p} ${100 - p}`, "stroke-dashoffset": off });
    off -= p;
  }
  const t = document.createElementNS("http://www.w3.org/2000/svg", "text");
  t.setAttribute("x", 21); t.setAttribute("y", 23.5); t.setAttribute("text-anchor", "middle"); t.setAttribute("font-size", 8); t.setAttribute("font-weight", 700); t.setAttribute("fill", "currentColor");
  t.textContent = total; svg.append(t);
  const names = { ERROR: "Errors (do not compile)", HIGH: "High", MEDIUM: "Medium", LOW: "Low" };
  $("donut").replaceChildren(svg, el("ul", { class: "legend" }, Object.entries(sev).map(([k, v]) => el("li", {}, el("span", { class: "dot", style: `background:${SEVC[k]}` }), `${names[k]}: `, el("b", { text: v })))));
}

function bars(box, rows, color) {
  const max = Math.max(1, ...rows.map((r) => r[1]));
  box.replaceChildren(...(rows.length ? rows.map(([name, v, c, title]) => el("div", { class: "bar", title: title || name },
    el("span", { class: "name", text: name }), el("span", { class: "track" }, el("span", { class: "fill", style: `width:${(v / max) * 100}%;${c || color ? `background:${c || color}` : ""}` })),
    el("span", { class: "n", text: typeof v === "number" && v <= 1 && !Number.isInteger(v) ? v.toFixed(2) : v }))) : [el("p", { class: "muted small", text: "Nothing found." })]));
}
const renderTypes = (types) => bars($("types"), types.slice(0, 10));
function renderRisk(results) {
  const rows = [...results].sort((a, b) => b.risk - a.risk).slice(0, 12).map((r) => [r.file.split("/").pop(), r.risk, r.level === "HIGH" ? "var(--high)" : r.level === "MEDIUM" ? "var(--med)" : "var(--pass)", r.file]);
  bars($("riskbars"), rows);
}

// ---------------------------------------------------------------- file table
document.querySelectorAll("#filters .chip").forEach((c) => c.addEventListener("click", () => {
  state.filter = c.dataset.f; document.querySelectorAll("#filters .chip").forEach((x) => x.classList.toggle("on", x === c)); renderFiles();
}));
$("search").addEventListener("input", renderFiles);
const realFindings = (r) => r.findings.filter((f) => f.kind !== "library");
function renderFiles() {
  const j = state.scan; if (!j) return;
  const q = $("search").value.trim().toLowerCase();
  const rows = j.results.filter((r) => {
    if (q && !r.file.toLowerCase().includes(q)) return false;
    if (state.filter === "fail") return r.flagged;
    if (state.filter === "errors") return r.syntax_errors || r.compile_errors;
    if (state.filter === "clean") return !realFindings(r).length;
    return true;
  });
  $("filerows").replaceChildren(...rows.map((r) => {
    const fx = j.fixable[r.file] || { auto: 0, manual: 0 };
    const res = r.flagged ? "FAIL" : r.review ? "REVIEW" : "PASS";
    const col = r.level === "HIGH" ? "var(--high)" : r.level === "MEDIUM" ? "var(--med)" : "var(--pass)";
    return el("tr", { class: "file" + (state.current === r.file ? " sel" : ""), tabindex: 0, onclick: () => openFile(r.file, true), onkeydown: (e) => { if (e.key === "Enter") openFile(r.file, true); } },
      el("td", {}, el("span", { class: "badge b-" + res, text: res })),
      el("td", { class: "fname", text: r.file }),
      el("td", {}, el("div", { class: "risk" }, el("span", { class: "track" }, el("span", { class: "fill", style: `width:${r.risk * 100}%;background:${col}` })), el("span", { class: "small", text: r.risk.toFixed(2) }))),
      el("td", { text: realFindings(r).length }),
      el("td", { class: "small", text: fx.auto || fx.manual ? `${fx.auto} auto · ${fx.manual} manual` : "-" }));
  }));
  if (!rows.length) $("filerows").append(el("tr", {}, el("td", { colspan: 5, class: "empty", text: "No files match." })));
}

// ---------------------------------------------------------------- code view + fixes
const KW = new Set("abstract assert boolean break byte case catch char class const continue default do double else enum extends final finally float for goto if implements import instanceof int interface long native new package private protected public return short static strictfp super switch synchronized this throw throws transient try void volatile while var record yield true false null".split(" "));
function highlight(line, inBlock) {
  const out = []; let i = 0, block = inBlock;
  const push = (cls, t) => out.push(cls ? el("span", { class: cls, text: t }) : document.createTextNode(t));
  while (i < line.length) {
    if (block) { const e = line.indexOf("*/", i); const end = e < 0 ? line.length : e + 2; push("tok-com", line.slice(i, end)); i = end; if (e >= 0) block = false; continue; }
    const rest = line.slice(i);
    let m;
    if (rest.startsWith("//")) { push("tok-com", rest); break; }
    if (rest.startsWith("/*")) { block = true; continue; }
    if ((m = rest.match(/^"(?:[^"\\]|\\.)*"?/)) || (m = rest.match(/^'(?:[^'\\]|\\.)*'?/))) { push("tok-str", m[0]); i += m[0].length; continue; }
    if ((m = rest.match(/^@\w+/))) { push("tok-ann", m[0]); i += m[0].length; continue; }
    if ((m = rest.match(/^\d[\d_.xXa-fA-FlLfFdD]*/))) { push("tok-num", m[0]); i += m[0].length; continue; }
    if ((m = rest.match(/^[A-Za-z_$][\w$]*/))) { push(KW.has(m[0]) ? "tok-kw" : /^[A-Z]/.test(m[0]) ? "tok-type" : "", m[0]); i += m[0].length; continue; }
    push("", line[i]); i++;
  }
  return [out, block];
}

async function openFile(name, scroll, focusLine) {
  const j = state.scan; state.current = name; renderFiles();
  $("fileTitle").textContent = name; $("fixresult").classList.add("hidden");
  $("codebox").replaceChildren(el("div", { class: "empty", text: "Loading…" })); $("findings").replaceChildren();
  const r = await fetch(`api/scan/${j.scan_id}/file?name=${encodeURIComponent(name)}`);
  const d = await r.json();
  if (!r.ok) { $("codebox").replaceChildren(el("div", { class: "empty", text: d.error || "Could not load the file." })); return; }
  const bySev = {}; const rank = { ERROR: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  for (const f of d.result.findings) { const s = f.severity || "MEDIUM"; if (!(f.line in bySev) || rank[s] < rank[bySev[f.line]]) bySev[f.line] = s; }
  const table = el("table"); let block = false;
  d.code.split("\n").forEach((line, k) => {
    const no = k + 1, [nodes, b2] = highlight(line, block); block = b2;
    const sev = bySev[no];
    const tr = el("tr", { id: "L" + no, class: sev && sev !== "INFO" ? "hl" : "", style: sev ? `--sevc:${SEVC[sev]}` : null }, el("td", { class: "n", text: no }), el("td", { class: "c" }, nodes));
    if (sev && sev !== "INFO") tr.lastChild.append(el("span", { class: "marker", style: `background:${SEVC[sev]}`, text: sev }));
    table.append(tr);
  });
  $("codebox").replaceChildren(table);
  const fx = j.fixable[name] || { auto: 0, manual: 0 };
  $("fixbar").classList.toggle("hidden", !(fx.auto || fx.manual));
  $("fixsummary").textContent = `${fx.auto} automatic, ${fx.manual} manual`;
  $("downloadFixed").href = `api/scan/${j.scan_id}/fixed?download=1&name=${encodeURIComponent(name)}`;
  $("downloadFixed").classList.toggle("hidden", !fx.auto);
  $("checkFixed").classList.toggle("hidden", !fx.auto);
  const items = d.fixes.filter((x) => x.finding.kind !== "library");
  const libs = d.fixes.filter((x) => x.finding.kind === "library");
  if (!items.length) $("findings").append(el("div", { class: "empty" }, el("div", { class: "ok-line", text: "✓ No problems found in this file" }),
    el("p", { class: "small", text: `ML risk score ${d.result.risk.toFixed(2)} (${d.result.level}).` })));
  for (const { finding: f, fix } of items) $("findings").append(findingCard(f, fix));
  if (libs.length) $("findings").append(el("p", { class: "small muted", text: "Not compile-checked (library not on the server): " + libs.map((x) => x.finding.finding.replace(/^library not available here: /, "").replace(/ \(.*$/, "")).join(", ") }));
  if (focusLine) goLine(focusLine);
  if (scroll) $("fileCard").scrollIntoView({ behavior: "smooth", block: "start" });
}

function goLine(no) {
  document.querySelectorAll(".codebox tr.focus").forEach((t) => t.classList.remove("focus"));
  const tr = $("L" + no); if (!tr) return;
  tr.classList.add("focus"); const box = $("codebox"); box.scrollTop = Math.max(0, tr.offsetTop - box.clientHeight / 3);
}

function findingCard(f, fix) {
  const sev = f.severity || "MEDIUM";
  const card = el("div", { class: "finding", style: `--sevc:${SEVC[sev]}` },
    el("div", { class: "head" }, el("span", { class: "badge b-" + sev, text: sev }), el("span", { class: "title", text: f.finding }),
      fix ? el("span", { class: "tag " + (fix.auto ? "auto" : "manual"), text: fix.auto ? "auto-fix" : "manual fix" }) : null),
    el("div", { class: "meta" }, el("a", { href: "#L" + f.line, text: `line ${f.line}`, onclick: (e) => { e.preventDefault(); goLine(f.line); } }), f.cwe ? ` · ${f.cwe}` : ""),
    el("p", { text: (fix && fix.note) || f.fix }));
  if (fix && fix.after) {
    const all = fix.before.map(([, t]) => t).concat(fix.after).filter((t) => t.trim() && t !== "...");
    const cut = Math.min(...all.map((t) => t.match(/^\s*/)[0].length));   // drop the shared indentation
    const ded = (t) => (t.trim() ? t.slice(cut) : t);
    fix = { ...fix, before: fix.before.map(([n, t]) => [n, ded(t)]), after: fix.after.map(ded) };
    const diff = el("div", { class: "diff hidden" },
      el("div", { class: "before" }, el("div", { class: "lbl", text: "BEFORE" }), el("pre", { text: fix.before.map(([n, t]) => `${String(n).padStart(4)}  ${t}`).join("\n") })),
      el("div", { class: "after" }, el("div", { class: "lbl", text: fix.auto ? "AFTER (automatic)" : "AFTER (suggested, adapt by hand)" }), el("pre", { text: fix.after.join("\n") })));
    const btn = el("button", { class: "link", type: "button", text: "Show fix ▸", onclick: () => { const h = diff.classList.toggle("hidden"); btn.textContent = h ? "Show fix ▸" : "Hide fix ▾"; goLine(f.line); } });
    card.append(btn, diff);
  }
  return card;
}

$("checkFixed").addEventListener("click", async () => {
  const j = state.scan, name = state.current; if (!j || !name) return;
  const box = $("fixresult"); box.classList.remove("hidden"); box.textContent = "Applying the automatic fixes and scanning the result…";
  const r = await fetch(`api/scan/${j.scan_id}/fixed?compile=${$("compile").checked ? 1 : 0}&name=${encodeURIComponent(name)}`);
  const d = await r.json();
  if (!r.ok) { box.textContent = d.error || "Failed."; return; }
  const parts = [el("b", { text: `${d.applied} automatic fix${d.applied === 1 ? "" : "es"} applied. ` })];
  parts.push(d.syntax_errors.length ? el("span", { style: "color:var(--fail)", text: `${d.syntax_errors.length} syntax error(s) could not be corrected automatically (line ${d.syntax_errors.map((e) => e.line).join(", ")}). ` }) : el("span", { class: "ok-line", text: "✓ Syntax OK. " }));
  if (d.compile) parts.push(d.compile.used ? (d.compile.errors.length ? el("span", { style: "color:var(--fail)", text: `${d.compile.errors.length} compile error(s). ` }) : el("span", { class: "ok-line", text: "✓ Compiles. " })) : el("span", { class: "muted", text: d.compile.note + " " }));
  parts.push(d.remaining.length ? el("span", { text: `${d.remaining.length} security finding(s) still need a manual fix (lines ${d.remaining.map((x) => x.line).join(", ")}).` }) : el("span", { class: "ok-line", text: "✓ No high or medium findings left." }));
  if (d.compile && d.compile.errors.length) {
    parts.push(el("div", { class: "small", style: "margin-top:8px" }, el("b", { text: "Still to correct by hand:" }),
      el("ul", { class: "notes" }, d.compile.errors.map((e) => el("li", {}, el("b", { text: `line ${e.line}: ` }), e.message, e.fix ? el("div", { class: "muted", text: "→ " + e.fix }) : null)))));
  }
  parts.push(el("div", { style: "margin-top:10px" }, el("button", { class: "btn ghost", type: "button", text: "Scan the fixed file", onclick: () => {
    document.querySelector('.tab[data-tab="paste"]').click(); $("code").value = d.fixed; $("code").dataset.name = name;
    window.scrollTo({ top: 0, behavior: "smooth" }); $("scanBtn").click();
  } })));
  box.replaceChildren(...parts);
});
