import { loadEngine, entropy, copyBlocks } from "./engine.js";
import { lang, setLang, t, num, RULES, issueText } from "./i18n.js";

/* ---------- DOM helpers: values are always set as text, never as HTML ---------- */

function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === false || value == null) continue;
    if (key === "class") el.className = value;
    // CSSOM, not the style attribute: the page CSP forbids inline style attributes.
    else if (key === "style") Object.assign(el.style, value);
    else if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key in el && typeof value !== "string") el[key] = value;
    else el.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat()) {
    if (child == null || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}
const $ = id => document.getElementById(id);
const svgNS = "http://www.w3.org/2000/svg";

/* ---------- Guilloché rosette (hypotrochoid), the one decorative element ---------- */

function rosette(svg, layers) {
  svg.replaceChildren();
  for (const { R, r, d, scale } of layers) {
    const points = [];
    const turns = r / gcd(R, r);
    const steps = 1400;
    for (let i = 0; i <= steps; i++) {
      const t = (i / steps) * 2 * Math.PI * turns;
      const x = (R - r) * Math.cos(t) + d * Math.cos(((R - r) / r) * t);
      const y = (R - r) * Math.sin(t) - d * Math.sin(((R - r) / r) * t);
      points.push(`${(x * scale).toFixed(2)},${(y * scale).toFixed(2)}`);
    }
    const path = document.createElementNS(svgNS, "path");
    path.setAttribute("d", `M${points.join("L")}`);
    path.setAttribute("fill", "none");
    path.setAttribute("stroke-width", "0.35");
    svg.append(path);
  }
}
function gcd(a, b) { return b ? gcd(b, a % b) : a; }
const MARK = [{ R: 96, r: 25, d: 37, scale: 0.42 }];
const SEAL = [{ R: 96, r: 25, d: 37, scale: 0.42 }, { R: 84, r: 33, d: 24, scale: 0.5 }];


/* ---------- Rules vocabulary ---------- */

const familyOf = key => key?.startsWith("plugin:") ? "plugin" : (RULES.find(([v]) => v === key)?.[1]) ?? "keep";
const ruleLabel = key => key?.startsWith("plugin:") ? t("plugin", key.slice(7)) : RULES.find(([v]) => v === key)?.[2][lang] ?? key;
const ruleNote = key => key?.startsWith("plugin:") ? t("plugin_note") : RULES.find(([v]) => v === key)?.[3][lang] ?? "";

/** Editable options per rule: [name, kind, label key]. */
const PARAMS = {
  constant: [["value", "text", "p_value"]],
  token: [["domain", "domain", "p_domain"]],
  scramble: [["domain", "domain", "p_domain"], ["only", "only", "p_only"]],
  digits: [["domain", "domain", "p_domain"], ["tail_digits", "int", "p_tail"], ["on_invalid", "invalid", "p_invalid"]],
  noise: [["domain", "domain", "p_domain"], ["min_pct", "int", "p_min"], ["max_pct", "int", "p_max"], ["decimals", "int", "p_decimals"], ["key", "column", "p_key"], ["on_invalid", "invalid", "p_invalid"]],
  round: [["step", "text", "p_step"], ["on_invalid", "invalid", "p_invalid"]],
  date_shift: [["domain", "domain", "p_domain"], ["max_days", "int", "p_days"], ["key", "column", "p_key"], ["on_invalid", "invalid", "p_invalid"]],
  "fake:company_name": [["domain", "domain", "p_domain"]],
  "fake:text": [["domain", "domain", "p_domain"]],
  categorical: [["domain", "domain", "p_domain"], ["values", "list", "p_values"]],
};

function ruleKey(rule) {
  if (!rule) return "";
  if (rule.action === "plugin") return `plugin:${rule.name}`;
  return rule.action === "fake" ? `fake:${rule.kind}` : rule.action;
}

function ruleFromKey(key, previous, column) {
  const domain = previous?.domain ?? column;
  switch (key) {
    case "keep": case "set_null": case "default": case "redact": return { action: key };
    case "constant": return { action: "constant", value: previous?.value ?? "" };
    case "token": return { action: "token", domain };
    case "scramble": return { action: "scramble", domain, only: "digits" };
    case "digits": return { action: "digits", domain };
    case "noise": return { action: "noise", domain, min_pct: -10, max_pct: 10 };
    case "round": return { action: "round", step: "1000" };
    case "date_shift": return { action: "date_shift", domain, max_days: 15 };
    case "categorical": return { action: "categorical", domain, values: ["A", "B", "C"] };
    default:
      // A plugin rule can only be kept as it was: its module is pinned by SHA-256 on the server.
      if (key.startsWith("plugin:")) return previous;
      return { action: "fake", kind: key.split(":")[1], domain };
  }
}

const severity = s => t(`sev_${s}`) === `sev_${s}` ? s : t(`sev_${s}`);

function findingText(f, k) {
  const col = f.column ? `${f.table}.${f.column}` : f.table;
  switch (f.code) {
    case "linkage_key": return t("f_linkage", col, f.distinct_pct ?? "?");
    case "below_k": {
      const share = f.total ? ((100 * f.rows) / f.total).toFixed(1) : "?";
      return t("f_below_k", num(f.rows), num(f.total), share, (f.quasi_identifiers ?? []).join(", "), k, num(f.unique));
    }
    case "saturated": return t("f_saturated");
    default: return f.message;
  }
}

/* ---------- State ---------- */

const state = {
  engine: null,
  version: "",
  catalog: null,       // catalog text
  catalogDoc: null,    // parsed catalog
  tables: {},          // { table: { column: rule } }
  risk: null,          // { k, quasi_identifiers }
  yaml: "",
  input: null,
  inputName: "",
  showSource: true,
  preview: null,
  plan: null,
};

/* ---------- Engine calls ---------- */

function call(request) {
  return state.engine.call(request);
}

let lastStatus = null;
function setStatus(text, isError = false) {
  lastStatus = { text, isError };
  const el = $("policy-status");
  el.textContent = text;
  el.classList.toggle("error", isError);
}

function cleanTables() {
  const out = {};
  for (const [table, cols] of Object.entries(state.tables)) {
    const kept = Object.fromEntries(Object.entries(cols).filter(([, rule]) => rule));
    if (Object.keys(kept).length) out[table] = kept;
  }
  return out;
}

function cleanRisk() {
  if (!state.risk) return null;
  const qi = Object.fromEntries(Object.entries(state.risk.quasi_identifiers ?? {}).filter(([t, cols]) => cols.length && state.tables[t]));
  return { k: state.risk.k, quasi_identifiers: qi };
}

/** Rules changed in the editor: regenerate YAML through the engine. */
function commitRules() {
  const tables = cleanTables();
  if (!Object.keys(tables).length) {
    state.yaml = "";
    $("yaml").value = "";
    setStatus(t("choose_rule"));
    refresh();
    return;
  }
  try {
    state.yaml = call({ op: "render", tables, risk: cleanRisk() }).policy;
    $("yaml").value = state.yaml;
    setStatus(summaryText());
  } catch (error) {
    setStatus(error.message, true);
  }
  refresh();
}

/** YAML edited or opened: parse it back into the editor model. */
function adoptYaml(text) {
  state.yaml = text;
  try {
    const parsed = call({ op: "parse", policy: text });
    state.tables = parsed.tables;
    state.risk = parsed.risk;
    setStatus(summaryText());
  } catch (error) {
    setStatus(error.message, true);
    $("download").disabled = true;
    return;
  }
  renderRules();
  refresh();
}

function summaryText() {
  const tables = Object.keys(cleanTables()).length;
  const columns = Object.values(cleanTables()).reduce((n, cols) => n + Object.keys(cols).length, 0);
  return t("valid_policy", tables, columns);
}

/* ---------- Rules editor ---------- */

function catalogColumns(table) {
  return state.catalogDoc?.tables?.[table] ?? null;
}

function foreignKey(table, column) {
  return state.catalogDoc?.foreign_keys?.find(k => k.table === table && k.column === column);
}

function renderRules() {
  const root = $("rules");
  const tableNames = [...new Set([...Object.keys(state.catalogDoc?.tables ?? {}), ...Object.keys(state.tables)])].sort();
  if (!tableNames.length) {
    root.replaceChildren(h("p", { class: "note" }, t("no_tables")));
    return;
  }
  const riskOn = !!state.risk;
  const settings = h("div", { class: "risk-settings", title: t("risk_title") },
    h("label", {}, h("input", { type: "checkbox", checked: riskOn, onchange: e => {
      state.risk = e.target.checked ? { k: 5, quasi_identifiers: {} } : null;
      renderRules(); commitRules();
    } }), t("risk_save")),
    h("input", { type: "number", min: 2, max: 1000, value: state.risk?.k ?? 5, disabled: !riskOn, "aria-label": "k", onchange: e => {
      state.risk.k = Math.max(2, Math.min(1000, Number(e.target.value) || 5)); commitRules();
    } }),
  );
  const sections = tableNames.map(table => {
    const meta = catalogColumns(table);
    const columns = [...new Set([...Object.keys(meta ?? {}), ...Object.keys(state.tables[table] ?? {})])];
    const covered = columns.filter(c => state.tables[table]?.[c]).length;
    return h("section", { class: "table-rules" },
      h("h3", {}, h("span", { class: "data" }, table), h("small", {}, t("covered", covered, columns.length))),
      columns.map(column => columnRow(table, column, meta?.[column])),
    );
  });
  root.replaceChildren(settings, ...sections);
}

function columnRow(table, column, meta) {
  const rule = state.tables[table]?.[column] ?? null;
  const key = ruleKey(rule);
  const update = next => {
    state.tables[table] ??= {};
    state.tables[table][column] = next;
    renderRules();
    commitRules();
  };
  const metaText = [];
  if (meta) {
    metaText.push(meta.text_capacity == null ? t("non_text") : meta.text_capacity >= 2147483647 ? t("text") : `${t("text")}(${meta.text_capacity})`);
    metaText.push(meta.nullable ? t("nullable") : t("not_null"));
    if (meta.generated) metaText.push(t("generated"));
  }
  const fk = foreignKey(table, column);
  if (fk) metaText.push(`→ ${fk.references_table}.${fk.references_column}`);

  const select = h("select", { "aria-label": t("rule_for", `${table}.${column}`), title: ruleNote(key), onchange: e => update(e.target.value ? ruleFromKey(e.target.value, rule, column) : null) },
    h("option", { value: "", selected: !key }, t("no_rule")),
    key.startsWith("plugin:") ? h("option", { value: key, selected: true }, ruleLabel(key)) : null,
    RULES.map(([value, , label]) => h("option", { value, selected: value === key }, label[lang])));

  const controls = [select];
  const columns = Object.keys(catalogColumns(table) ?? state.tables[table] ?? {});
  for (const [name, kind, label] of PARAMS[key] ?? []) {
    const value = rule?.[name];
    const set = v => { const next = { ...rule, [name]: v }; if (v === undefined || v === "") delete next[name]; update(next); };
    let input;
    if (kind === "invalid") input = h("select", { onchange: e => set(e.target.value) }, ["reject", "set_null", "redact"].map(v => h("option", { value: v, selected: (value ?? "reject") === v }, t(`inv_${v}`))));
    else if (kind === "only") input = h("select", { onchange: e => set(e.target.value || undefined) }, h("option", { value: "", selected: !value }, t("only_all")), ["digits", "letters"].map(v => h("option", { value: v, selected: value === v }, t(`only_${v}`))));
    else if (kind === "column") input = h("select", { onchange: e => set(e.target.value || undefined) }, h("option", { value: "" }, t("itself")), columns.filter(c => c !== column).map(c => h("option", { value: c, selected: value === c }, c)));
    else if (kind === "int") input = h("input", { type: "number", value: value ?? "", onchange: e => set(e.target.value === "" ? undefined : Number(e.target.value)) });
    else if (kind === "list") input = h("input", { type: "text", value: (value ?? []).join(", "), onchange: e => set(e.target.value.split(",").map(x => x.trim()).filter(Boolean)) });
    else input = h("input", { type: "text", value: value ?? "", spellcheck: false, onchange: e => set(e.target.value.trim()) });
    controls.push(h("label", {}, t(label), input));
  }
  if (key.startsWith("plugin:")) controls.push(h("p", { class: "note" }, t("plugin_note")));

  let qi = null;
  if (state.risk && rule) {
    const list = state.risk.quasi_identifiers?.[table] ?? [];
    qi = h("label", { class: "qi", title: t("qi_title") },
      h("input", { type: "checkbox", checked: list.includes(column), onchange: e => {
        const next = new Set(state.risk.quasi_identifiers?.[table] ?? []);
        e.target.checked ? next.add(column) : next.delete(column);
        state.risk.quasi_identifiers = { ...state.risk.quasi_identifiers, [table]: [...next] };
        commitRules();
      } }), t("qi"));
  }

  return h("div", { class: `column-rule${rule ? "" : " uncovered"}` },
    h("span", { class: `swatch f-${familyOf(key)}` }),
    h("div", {}, h("div", { class: "column-name" }, column), metaText.length ? h("div", { class: "column-meta" }, metaText.join(", ")) : null),
    qi,
    h("div", { class: "column-controls" }, controls));
}

/* ---------- Results ---------- */

let refreshTimer;
function refresh() {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(runAll, 120);
}

function runAll() {
  $("download").disabled = !state.yaml;
  runPlan();
  runPreview();
  renderResults();
}

function renderResults() {
  renderPreview();
  renderPlan();
  renderRisk();
}

function runPlan() {
  state.plan = null;
  if (!state.catalog || !state.yaml) return;
  try { state.plan = call({ op: "plan", policy: state.yaml, catalog: state.catalog }); }
  catch (error) { state.plan = { error: error.message }; }
}

function runPreview() {
  state.preview = null;
  if (!state.input || !state.yaml) return;
  // A COPY-only stream starts with its first COPY header; anything else is a pg_dump script.
  const pgDump = !state.input.trimStart().startsWith("COPY ");
  try {
    state.preview = call({ op: "preview", policy: state.yaml, input: state.input, pg_dump: pgDump, entropy: entropy() });
    state.preview.pgDump = pgDump;
  } catch (error) {
    state.preview = { committed: false, error: error.message };
  }
}

function emptyState() {
  const seal = document.createElementNS(svgNS, "svg");
  seal.setAttribute("viewBox", "-50 -50 100 100");
  seal.setAttribute("class", "rosette");
  seal.setAttribute("aria-hidden", "true");
  rosette(seal, SEAL);
  return h("div", { class: "empty" }, seal,
    h("h3", {}, t("empty_title")),
    h("p", {}, t("empty_body")),
    h("div", { class: "actions" },
      h("button", { type: "button", class: "primary", onclick: loadSample }, t("load_sample")),
      h("span", { class: "note" }, t("empty_or"))));
}

function renderPreview() {
  const root = $("preview");
  if (!state.yaml && !state.input) { root.replaceChildren(emptyState()); return; }
  if (!state.input) { root.replaceChildren(h("p", { class: "note" }, t("open_data_hint"))); return; }
  if (!state.yaml) { root.replaceChildren(h("p", { class: "note" }, t("add_rules_preview"))); return; }
  const p = state.preview;
  const parts = [];
  if (!p.committed) {
    const usesPlugin = Object.values(state.tables).some(cols => Object.values(cols).some(r => r?.action === "plugin"));
    if (usesPlugin) parts.push(h("p", { class: "note" }, t("plugin_note")));
    parts.push(h("div", { class: "rejected", role: "alert" }, h("strong", {}, t("run_stops")), p.error,
      h("div", { class: "note" }, t("rollback"))));
  } else {
    parts.push(h("div", { class: "run-summary" },
      h("strong", {}, t("masked", num(p.summary.rows), p.summary.tables)),
      h("span", { class: "muted" }, `${state.inputName}${p.pgDump ? t("pg_dump") : t("copy_stream")}`),
      p.summary.passthrough_lines ? h("span", { class: "muted" }, t("passthrough", num(p.summary.passthrough_lines))) : null,
      h("label", { class: "toggle" }, h("input", { type: "checkbox", checked: state.showSource, onchange: e => {
        state.showSource = e.target.checked; root.classList.toggle("hide-source", !state.showSource);
      } }), t("show_source"))));
  }
  root.classList.toggle("hide-source", !state.showSource);
  const before = new Map(copyBlocks(state.input).map(b => [b.table, b]));
  for (const block of copyBlocks(p.output ?? "")) {
    const source = before.get(block.table);
    const rules = state.tables[block.table] ?? {};
    const headers = block.columns.map(c => {
      const key = ruleKey(rules[c]);
      return h("th", { class: `f-${familyOf(key)}`, scope: "col" }, c, key && key !== "keep" ? h("span", { class: `chip f-${familyOf(key)}` }, ruleLabel(key)) : null);
    });
    const body = block.rows.map((row, r) => h("tr", {}, row.map((value, i) => {
      const was = source?.rows[r]?.[source.columns.indexOf(block.columns[i])];
      const key = ruleKey(rules[block.columns[i]]);
      const changed = key && key !== "keep" && was !== value;
      return h("td", { class: `${changed ? "changed " : ""}f-${familyOf(key)}`, title: value ?? "NULL" },
        value == null ? h("span", { class: "null" }, "NULL") : value,
        changed ? h("span", { class: "was" }, was == null ? "NULL" : was) : null);
    })));
    parts.push(h("section", { class: "block" },
      h("h3", {}, h("span", { class: "data" }, block.table), h("small", {}, t("rows", num(block.total)))),
      h("div", { class: "grid-wrap" }, h("table", { class: "grid" }, h("thead", {}, h("tr", {}, headers)), h("tbody", {}, body))),
      block.total > block.rows.length ? h("p", { class: "more" }, t("showing", block.rows.length, num(block.total))) : null));
  }
  root.replaceChildren(...parts);
}

function renderPlan() {
  const root = $("plan");
  const count = $("plan-count");
  count.textContent = ""; count.className = "count";
  if (!state.catalog) {
    root.replaceChildren(h("p", { class: "note" }, t("plan_hint")),
      h("pre", {}, h("code", {}, "psql -X -At -v cloak_schema=public -f postgres/catalog.sql > catalog.json")));
    return;
  }
  if (!state.plan) { root.replaceChildren(h("p", { class: "note" }, t("plan_add_rules"))); return; }
  if (state.plan.error) { root.replaceChildren(h("p", { class: "error-text" }, state.plan.error)); return; }
  const issues = state.plan.report.issues;
  if (issues.length) { count.textContent = issues.length; count.classList.add("high"); }
  root.replaceChildren(
    h("p", { class: `verdict ${issues.length ? "bad" : "good"}` }, issues.length
      ? t("blocking", issues.length)
      : t("ready", state.plan.report.tables, state.plan.report.columns)),
    h("ul", { class: "issues" }, issues.map(issue => h("li", {},
      h("span", { class: "where" }, issue.column ? `${issue.table}.${issue.column}` : issue.table),
      h("p", {}, issueText(issue.code))))));
}

function renderRisk() {
  const root = $("risk");
  const count = $("risk-count");
  count.textContent = ""; count.className = "count";
  const risk = state.preview?.risk;
  if (!risk) {
    root.replaceChildren(h("p", { class: "note" }, t("risk_hint")));
    return;
  }
  const serious = risk.findings.filter(f => f.severity !== "info");
  if (serious.length) {
    count.textContent = serious.length;
    count.classList.add(serious.some(f => f.severity === "high") ? "high" : "medium");
  }
  const parts = [h("p", { class: `verdict ${serious.length ? "bad" : "good"}` },
    serious.length ? t("findings", serious.length, risk.k) : t("no_findings", risk.k))];
  if (risk.findings.length) {
    parts.push(h("ul", { class: "issues" }, risk.findings.map(f => h("li", { class: f.severity },
      h("span", { class: "where" }, `${severity(f.severity)} · ${f.column ? `${f.table}.${f.column}` : f.table}`),
      h("p", {}, findingText(f, risk.k))))));
  }
  for (const tb of risk.tables) {
    const figures = [];
    if (tb.k_min != null) {
      figures.push([t("smallest_group"), tb.k_min, tb.k_min < risk.k], [t("below_k"), num(tb.records_below_k), tb.records_below_k > 0],
        [t("unique_rows"), num(tb.unique_records), tb.unique_records > 0], [t("groups"), num(tb.classes), false]);
    }
    figures.push([t("rows_label"), num(tb.rows), false]);
    parts.push(h("section", { class: "risk-table" },
      h("h3", { class: "data" }, tb.table),
      h("dl", { class: "figures" }, figures.map(([label, value, bad]) => h("div", {}, h("dt", {}, label), h("dd", { class: bad ? "bad" : "" }, value)))),
      h("p", { class: "note" }, tb.quasi_identifiers.length
        ? t("grouped_by", tb.quasi_identifiers.join(", "), tb.quasi_identifier_source)
        : t("no_qi")),
      tb.columns.length ? h("div", { class: "distinct" }, tb.columns.flatMap(c => {
        const share = c.non_null ? c.distinct / c.non_null : 0;
        const pct = Math.round(share * 100);
        return [
          h("span", { class: "name" }, c.column),
          h("div", { class: `bar-track${c.linkage_key ? " linkage" : ""}`, role: "img", "aria-label": t("distinct", pct) },
            h("div", { class: "bar-fill", style: { width: `${(share * 100).toFixed(1)}%` } })),
          h("span", { class: "pct" }, t("distinct", pct)),
        ];
      })) : null));
  }
  parts.push(h("p", { class: "note" }, t("distinct_note")));
  root.replaceChildren(...parts);
}

/* ---------- Verify ---------- */

const verifyFiles = { report: null, key: null };
function runVerify() {
  const root = $("verify-result");
  if (!verifyFiles.report) { root.replaceChildren(); return; }
  try {
    const result = call({ op: "verify", report: verifyFiles.report, pubkey: verifyFiles.key ?? undefined });
    const p = result.payload ?? {};
    const fp = p.run?.key_fingerprint ? t("fingerprint", p.run.key_fingerprint) : "";
    root.replaceChildren(
      h("p", { class: "verdict good" }, result.trust === "trusted" ? t("sig_trusted") : t("sig_embedded")),
      h("dl", { class: "facts" },
        [["v_status", p.status === "committed" ? t("committed") : p.status], ["v_started", p.run?.started_at], ["v_finished", p.run?.finished_at], ["v_input", p.run?.input_format],
         ["v_key", (p.run?.key_mode === "ephemeral" ? t("ephemeral") : p.run?.key_mode) + fp],
         ["v_rows", p.totals?.rows != null ? num(p.totals.rows) : null], ["v_tables", p.totals?.tables],
         ["v_policy", p.policy?.sha256], ["v_catalog", p.catalog?.sha256 ?? t("none")],
         ["v_output", p.output ? t("bytes", num(p.output.bytes), p.output.blake3) : null],
         ["v_risk", p.risk ? p.risk.findings.map(f => `${severity(f.severity)} ${f.code}`).join(", ") || t("none") : t("not_measured")],
        ].filter(([, v]) => v != null).flatMap(([k, v]) => [h("dt", {}, t(k)), h("dd", {}, v)])));
  } catch (error) {
    root.replaceChildren(h("p", { class: "verdict bad" }, error.message));
  }
}

/* ---------- Files ---------- */

async function readFile(input) {
  const file = input.files?.[0];
  input.value = "";
  if (!file) return null;
  return { name: file.name, text: await file.text() };
}

function adoptCatalog(text) {
  try {
    state.catalogDoc = call({ op: "catalog", catalog: text });
    state.catalog = text;
  } catch (error) {
    setStatus(t("catalog_error", error.message), true);
    return;
  }
  if (!state.yaml) adoptYaml(call({ op: "discover", catalog: text }).policy);
  renderRules();
  refresh();
}

function loadSample() {
  const sample = call({ op: "samples" });
  state.catalog = sample.catalog;
  state.catalogDoc = call({ op: "catalog", catalog: sample.catalog });
  state.input = sample.input;
  state.inputName = "examples/tedarik/source.sql";
  $("yaml").value = sample.policy;
  adoptYaml(sample.policy);
}

/* ---------- Language ---------- */

/** Static text in index.html: data-i18n names the string, data-i18n-attr an attribute to fill instead. */
function applyStatic() {
  for (const el of document.querySelectorAll("[data-i18n]")) {
    const text = t(el.dataset.i18n);
    if (el.dataset.i18nAttr) el.setAttribute(el.dataset.i18nAttr, text);
    else {
      // Keep child elements (file inputs, counters); replace only the leading text node.
      const node = [...el.childNodes].find(n => n.nodeType === Node.TEXT_NODE && n.textContent.trim());
      if (node) node.textContent = el.children.length ? `${text} ` : text;
      else el.prepend(document.createTextNode(el.children.length ? `${text} ` : text));
    }
  }
  for (const b of document.querySelectorAll("#lang button")) b.setAttribute("aria-pressed", String(b.dataset.lang === lang));
  if (state.version) $("engine-status").textContent = t("engine", state.version);
}

function switchLang(next) {
  if (next === lang) return;
  setLang(next);
  applyStatic();
  if (!state.engine) return;
  renderRules();
  if (lastStatus && !lastStatus.isError && state.yaml) setStatus(summaryText());
  else if (lastStatus && !lastStatus.isError) setStatus(t("choose_rule"));
  renderResults();
  runVerify();
}

/* ---------- Wiring ---------- */

function selectTab(tab) {
  const list = tab.closest("[role=tablist]");
  for (const other of list.querySelectorAll("[role=tab]")) {
    const selected = other === tab;
    other.setAttribute("aria-selected", String(selected));
    other.tabIndex = selected ? 0 : -1;
    $(other.getAttribute("aria-controls")).hidden = !selected;
  }
}

function wire() {
  for (const tab of document.querySelectorAll("[role=tab]")) {
    tab.addEventListener("click", () => selectTab(tab));
    tab.addEventListener("keydown", e => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const tabs = [...tab.closest("[role=tablist]").querySelectorAll("[role=tab]")];
      const next = tabs[(tabs.indexOf(tab) + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
      selectTab(next); next.focus();
    });
  }
  for (const b of document.querySelectorAll("#lang button")) b.addEventListener("click", () => switchLang(b.dataset.lang));
  $("privacy-open").addEventListener("click", () => $("privacy-notice").showModal());
  $("load-sample").addEventListener("click", loadSample);
  $("open-catalog").addEventListener("change", async e => { const f = await readFile(e.target); if (f) adoptCatalog(f.text); });
  $("open-policy").addEventListener("change", async e => {
    const f = await readFile(e.target);
    if (f) { $("yaml").value = f.text; adoptYaml(f.text); }
  });
  $("open-data").addEventListener("change", async e => {
    const f = await readFile(e.target);
    if (f) { state.input = f.text; state.inputName = f.name; refresh(); }
  });
  let typing;
  $("yaml").addEventListener("input", e => { clearTimeout(typing); typing = setTimeout(() => adoptYaml(e.target.value), 350); });
  $("download").addEventListener("click", () => {
    const url = URL.createObjectURL(new Blob([state.yaml], { type: "application/yaml" }));
    h("a", { href: url, download: "cloak.yaml" }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  $("verify-report").addEventListener("change", async e => { const f = await readFile(e.target); if (f) { verifyFiles.report = f.text; runVerify(); } });
  $("verify-key").addEventListener("change", async e => { const f = await readFile(e.target); if (f) { verifyFiles.key = f.text.trim(); runVerify(); } });
}

async function main() {
  document.documentElement.lang = lang;
  rosette($("mark"), MARK);
  applyStatic();
  wire();
  try {
    state.engine = await loadEngine();
    state.version = call({ op: "version" }).version;
    $("engine-status").textContent = t("engine", state.version);
  } catch (error) {
    $("engine-status").textContent = t("engine_failed", error.message);
    $("engine-status").classList.add("error");
    for (const b of document.querySelectorAll(".files button, .files input")) b.disabled = true;
    return;
  }
  renderRules();
  runAll();
}

main();
