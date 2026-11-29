import { loadEngine, entropy, copyBlocks } from "./engine.js";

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

const RULES = [
  ["keep", "Keep as is", "keep"],
  ["set_null", "Set to NULL", "erase"],
  ["default", "Use column default", "erase"],
  ["redact", "Redact", "erase"],
  ["constant", "Constant value", "erase"],
  ["token", "Keyed hash (64 hex)", "token"],
  ["scramble", "Scramble code (bijective)", "fpe"],
  ["digits", "Permute digits (FF1)", "fpe"],
  ["noise", "Numeric noise", "numeric"],
  ["round", "Round to step", "numeric"],
  ["date_shift", "Shift date", "numeric"],
  ["fake:company_name", "Fake company name", "fake"],
  ["fake:text", "Filler text", "fake"],
  ["categorical", "Pick from list", "fake"],
];
const familyOf = label => (RULES.find(([v]) => v === label)?.[2]) ?? "keep";

/** Editable options per rule: [name, kind, label]. */
const PARAMS = {
  constant: [["value", "text", "value"]],
  token: [["domain", "domain", "domain"]],
  scramble: [["domain", "domain", "domain"], ["only", "only", "only"]],
  digits: [["domain", "domain", "domain"], ["tail_digits", "int", "last"], ["on_invalid", "invalid", "if invalid"]],
  noise: [["domain", "domain", "domain"], ["min_pct", "int", "min %"], ["max_pct", "int", "max %"], ["key", "column", "key"], ["on_invalid", "invalid", "if invalid"]],
  round: [["step", "text", "step"], ["on_invalid", "invalid", "if invalid"]],
  date_shift: [["domain", "domain", "domain"], ["max_days", "int", "± days"], ["key", "column", "key"], ["on_invalid", "invalid", "if invalid"]],
  "fake:company_name": [["domain", "domain", "domain"]],
  "fake:text": [["domain", "domain", "domain"]],
  categorical: [["domain", "domain", "domain"], ["values", "list", "values"]],
};

function ruleKey(rule) {
  if (!rule) return "";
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
    default: return { action: "fake", kind: key.split(":")[1], domain };
  }
}

const ISSUES = {
  uncovered_table: "This table has no rules. Add it to the policy or the run stops at its COPY block.",
  uncovered_column: "This column has no rule. Every column needs one.",
  stale_table: "The policy names a table that is not in the catalog.",
  stale_column: "The policy names a column that is not in the catalog.",
  generated_column_requires_default: "Generated or identity column: choose “Use column default”.",
  null_on_required_column: "The column is NOT NULL, so it cannot be set to NULL.",
  default_requires_column_default: "The column has no DEFAULT and is NOT NULL.",
  token_requires_text_capacity_64: "A hash needs a text column with room for 64 characters.",
  redact_requires_text_capacity_10: "Redaction needs a text column with room for [redacted].",
  constant_exceeds_text_capacity: "The constant is longer than the column allows.",
  numeric_rule_on_non_numeric_column: "A numeric rule on a column that is not numeric.",
  date_rule_on_non_date_column: "A date shift on a column that is not a date or timestamp.",
  digits_requires_text_column: "Digit permutation needs a text column.",
  scramble_requires_text_column: "Scrambling needs a text column.",
  fake_requires_text_column: "Fake values need a text column.",
  fake_may_exceed_text_capacity: "The longest fake value would not fit this column's length.",
  categorical_value_exceeds_text_capacity: "A list value is longer than the column allows.",
  foreign_key_rule_mismatch: "Both sides of this foreign key need the same rule and domain, or joins break.",
};

/* ---------- State ---------- */

const state = {
  engine: null,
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

function setStatus(text, isError = false) {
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
    setStatus("Choose a rule for at least one column.");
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
  return `Valid policy: ${tables} ${tables === 1 ? "table" : "tables"}, ${columns} columns.`;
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
    root.replaceChildren(h("p", { class: "note" }, "Open a catalog to list every column, open an existing policy, or load the sample."));
    return;
  }
  const riskOn = !!state.risk;
  const settings = h("div", { class: "risk-settings", title: "Risk is always measured in the preview. Saving the settings makes cloak stream use the same k and quasi-identifiers." },
    h("label", {}, h("input", { type: "checkbox", checked: riskOn, onchange: e => {
      state.risk = e.target.checked ? { k: 5, quasi_identifiers: {} } : null;
      renderRules(); commitRules();
    } }), " Save risk settings in the policy, k ="),
    h("input", { type: "number", min: 2, max: 1000, value: state.risk?.k ?? 5, disabled: !riskOn, "aria-label": "k", onchange: e => {
      state.risk.k = Math.max(2, Math.min(1000, Number(e.target.value) || 5)); commitRules();
    } }),
  );
  const sections = tableNames.map(table => {
    const meta = catalogColumns(table);
    const columns = [...new Set([...Object.keys(meta ?? {}), ...Object.keys(state.tables[table] ?? {})])];
    const covered = columns.filter(c => state.tables[table]?.[c]).length;
    return h("section", { class: "table-rules" },
      h("h3", {}, h("span", { class: "data" }, table), h("small", {}, `${covered} of ${columns.length} columns`)),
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
    metaText.push(meta.text_capacity == null ? "non-text" : meta.text_capacity >= 2147483647 ? "text" : `text(${meta.text_capacity})`);
    metaText.push(meta.nullable ? "nullable" : "not null");
    if (meta.generated) metaText.push("generated");
  }
  const fk = foreignKey(table, column);
  if (fk) metaText.push(`references ${fk.references_table}.${fk.references_column}`);

  const select = h("select", { "aria-label": `Rule for ${table}.${column}`, onchange: e => update(e.target.value ? ruleFromKey(e.target.value, rule, column) : null) },
    h("option", { value: "", selected: !key }, "No rule"),
    RULES.map(([value, label]) => h("option", { value, selected: value === key }, label)));

  const controls = [select];
  const columns = Object.keys(catalogColumns(table) ?? state.tables[table] ?? {});
  for (const [name, kind, label] of PARAMS[key] ?? []) {
    const value = rule?.[name];
    const set = v => { const next = { ...rule, [name]: v }; if (v === undefined || v === "") delete next[name]; update(next); };
    let input;
    if (kind === "invalid") input = h("select", { onchange: e => set(e.target.value) }, ["reject", "set_null", "redact"].map(v => h("option", { value: v, selected: (value ?? "reject") === v }, v.replace("_", " "))));
    else if (kind === "only") input = h("select", { onchange: e => set(e.target.value || undefined) }, h("option", { value: "" }, "all"), ["digits", "letters"].map(v => h("option", { value: v, selected: value === v }, v)));
    else if (kind === "column") input = h("select", { onchange: e => set(e.target.value || undefined) }, h("option", { value: "" }, "itself"), columns.filter(c => c !== column).map(c => h("option", { value: c, selected: value === c }, c)));
    else if (kind === "int") input = h("input", { type: "number", value: value ?? "", onchange: e => set(e.target.value === "" ? undefined : Number(e.target.value)) });
    else if (kind === "list") input = h("input", { type: "text", value: (value ?? []).join(", "), onchange: e => set(e.target.value.split(",").map(x => x.trim()).filter(Boolean)) });
    else input = h("input", { type: "text", value: value ?? "", spellcheck: false, onchange: e => set(e.target.value.trim()) });
    controls.push(h("label", {}, label, input));
  }

  let qi = null;
  if (state.risk && rule) {
    const list = state.risk.quasi_identifiers?.[table] ?? [];
    qi = h("label", { class: "qi", title: "Count this column as a quasi-identifier in the risk analysis" },
      h("input", { type: "checkbox", checked: list.includes(column), onchange: e => {
        const next = new Set(state.risk.quasi_identifiers?.[table] ?? []);
        e.target.checked ? next.add(column) : next.delete(column);
        state.risk.quasi_identifiers = { ...state.risk.quasi_identifiers, [table]: [...next] };
        commitRules();
      } }), "quasi-id");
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
    h("h3", {}, "Mask a database before it reaches staging"),
    h("p", {}, "Write column rules, see every masked value next to its source, and measure what could still identify a person. The CloakDB engine runs here in WebAssembly; nothing you open leaves this page."),
    h("div", { class: "actions" },
      h("button", { type: "button", class: "primary", onclick: loadSample }, "Load sample"),
      h("span", { class: "note" }, "or open a catalog, policy or COPY/pg_dump file above")));
}

function renderPreview() {
  const root = $("preview");
  if (!state.yaml && !state.input) { root.replaceChildren(emptyState()); return; }
  if (!state.input) {
    root.replaceChildren(h("p", { class: "note" }, "Open a COPY file or a plain pg_dump script to preview the masked output. Synthetic data is best; real data never leaves this page, but your screen is still a screen."));
    return;
  }
  if (!state.yaml) { root.replaceChildren(h("p", { class: "note" }, "Add rules to see the masked output.")); return; }
  const p = state.preview;
  const parts = [];
  if (!p.committed) {
    parts.push(h("div", { class: "rejected", role: "alert" }, h("strong", {}, "The run stops here. "), p.error,
      h("div", { class: "note" }, "CloakDB writes COMMIT only after the whole input validates, so a real load would roll back.")));
  } else {
    parts.push(h("div", { class: "run-summary" },
      h("strong", {}, `${p.summary.rows.toLocaleString()} rows in ${p.summary.tables} tables masked`),
      h("span", { class: "muted" }, `${state.inputName}${p.pgDump ? ", pg_dump script" : ", COPY stream"}`),
      p.summary.passthrough_lines ? h("span", { class: "muted" }, `${p.summary.passthrough_lines} SQL lines passed through`) : null,
      h("label", { class: "toggle" }, h("input", { type: "checkbox", checked: state.showSource, onchange: e => {
        state.showSource = e.target.checked; root.classList.toggle("hide-source", !state.showSource);
      } }), "Show source values")));
  }
  root.classList.toggle("hide-source", !state.showSource);
  const before = new Map(copyBlocks(state.input).map(b => [b.table, b]));
  for (const block of copyBlocks(p.output ?? "")) {
    const source = before.get(block.table);
    const rules = state.tables[block.table] ?? {};
    const headers = block.columns.map(c => {
      const key = ruleKey(rules[c]);
      return h("th", { class: `f-${familyOf(key)}`, scope: "col" }, c, key && key !== "keep" ? h("span", { class: `chip f-${familyOf(key)}` }, key.replace(":", " ")) : null);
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
      h("h3", {}, h("span", { class: "data" }, block.table), h("small", {}, `${block.total.toLocaleString()} rows`)),
      h("div", { class: "grid-wrap" }, h("table", { class: "grid" }, h("thead", {}, h("tr", {}, headers)), h("tbody", {}, body))),
      block.total > block.rows.length ? h("p", { class: "more" }, `Showing the first ${block.rows.length} of ${block.total.toLocaleString()} rows.`) : null));
  }
  root.replaceChildren(...parts);
}

function renderPlan() {
  const root = $("plan");
  const count = $("plan-count");
  count.textContent = ""; count.className = "count";
  if (!state.catalog) {
    root.replaceChildren(h("p", { class: "note" }, "Open a catalog to check the policy against the real schema: coverage both ways, nullability, column lengths, generated columns and foreign keys. Export one without reading any rows:"),
      h("pre", {}, h("code", {}, "psql -X -At -v cloak_schema=public -f postgres/catalog.sql > catalog.json")));
    return;
  }
  if (!state.plan) { root.replaceChildren(h("p", { class: "note" }, "Add rules to check them against the catalog.")); return; }
  if (state.plan.error) { root.replaceChildren(h("p", { class: "error-text" }, state.plan.error)); return; }
  const issues = state.plan.report.issues;
  if (issues.length) { count.textContent = issues.length; count.classList.add("high"); }
  root.replaceChildren(
    h("p", { class: `verdict ${issues.length ? "bad" : "good"}` }, issues.length
      ? `${issues.length} blocking ${issues.length === 1 ? "issue" : "issues"}; cloak stream --catalog would refuse to start`
      : `Ready: ${state.plan.report.tables} tables and ${state.plan.report.columns} columns covered`),
    h("ul", { class: "issues" }, issues.map(issue => h("li", {},
      h("span", { class: "where" }, issue.column ? `${issue.table}.${issue.column}` : issue.table),
      h("p", {}, ISSUES[issue.code] ?? issue.code)))));
}

function renderRisk() {
  const root = $("risk");
  const count = $("risk-count");
  count.textContent = ""; count.className = "count";
  const risk = state.preview?.risk;
  if (!risk) {
    root.replaceChildren(h("p", { class: "note" }, "Risk is measured on the masked preview. Open data and add rules to see which kept columns can link staging rows back to people, and how many rows are rare enough to single someone out."));
    return;
  }
  const serious = risk.findings.filter(f => f.severity !== "info");
  if (serious.length) {
    count.textContent = serious.length;
    count.classList.add(serious.some(f => f.severity === "high") ? "high" : "medium");
  }
  const parts = [h("p", { class: `verdict ${serious.length ? "bad" : "good"}` },
    serious.length ? `${serious.length} ${serious.length === 1 ? "finding" : "findings"} at k = ${risk.k}` : `No findings at k = ${risk.k}`)];
  if (risk.findings.length) {
    parts.push(h("ul", { class: "issues" }, risk.findings.map(f => h("li", { class: f.severity },
      h("span", { class: "where" }, f.column ? `${f.table}.${f.column}` : f.table), h("p", {}, f.message)))));
  }
  for (const t of risk.tables) {
    const figures = [];
    if (t.k_min != null) {
      figures.push(["smallest group", t.k_min, t.k_min < risk.k], ["rows below k", t.records_below_k.toLocaleString(), t.records_below_k > 0],
        ["unique rows", t.unique_records.toLocaleString(), t.unique_records > 0], ["groups", t.classes.toLocaleString(), false]);
    }
    figures.push(["rows", t.rows.toLocaleString(), false]);
    parts.push(h("section", { class: "risk-table" },
      h("h3", { class: "data" }, t.table),
      h("dl", { class: "figures" }, figures.map(([label, value, bad]) => h("div", {}, h("dt", {}, label), h("dd", { class: bad ? "bad" : "" }, value)))),
      h("p", { class: "note" }, t.quasi_identifiers.length
        ? `Grouped by ${t.quasi_identifiers.join(", ")} (${t.quasi_identifier_source}).`
        : "No quasi-identifiers in this table: mark kept columns as quasi-id in the rules to group by them."),
      t.columns.length ? h("div", { class: "distinct" }, t.columns.flatMap(c => {
        const share = c.non_null ? c.distinct / c.non_null : 0;
        return [
          h("span", { class: "name" }, c.column),
          h("div", { class: `bar-track${c.linkage_key ? " linkage" : ""}`, role: "img", "aria-label": `${Math.round(share * 100)}% distinct` },
            h("div", { class: "bar-fill", style: { width: `${(share * 100).toFixed(1)}%` } })),
          h("span", { class: "pct" }, `${Math.round(share * 100)}% distinct`),
        ];
      })) : null));
  }
  parts.push(h("p", { class: "note" }, "Kept columns are shown by how distinct their values are. A kept column that is almost unique per row is a linkage key: whoever can read production can join on it. Values are hashed, never stored."));
  root.replaceChildren(...parts);
}

/* ---------- Verify ---------- */

const verifyFiles = { report: null, key: null };
async function runVerify() {
  const root = $("verify-result");
  if (!verifyFiles.report) return;
  try {
    const result = call({ op: "verify", report: verifyFiles.report, pubkey: verifyFiles.key ?? undefined });
    const p = result.payload ?? {};
    root.replaceChildren(
      h("p", { class: "verdict good" }, result.trust === "trusted"
        ? "Signature valid, signed by the key you supplied"
        : "Signature valid against the key inside the report. Add the public key to check who signed it."),
      h("dl", { class: "facts" },
        [["status", p.status], ["started", p.run?.started_at], ["finished", p.run?.finished_at], ["input", p.run?.input_format],
         ["key", p.run?.key_mode + (p.run?.key_fingerprint ? ` (fingerprint ${p.run.key_fingerprint})` : "")],
         ["rows", p.totals?.rows?.toLocaleString()], ["tables", p.totals?.tables],
         ["policy sha256", p.policy?.sha256], ["catalog sha256", p.catalog?.sha256 ?? "none"],
         ["output", p.output ? `${p.output.bytes.toLocaleString()} bytes, blake3 ${p.output.blake3}` : null],
         ["risk findings", p.risk ? p.risk.findings.map(f => `${f.severity} ${f.code}`).join(", ") || "none" : "not measured"],
        ].filter(([, v]) => v != null).flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])));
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
    setStatus(`Catalog: ${error.message}`, true);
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
  rosette($("mark"), MARK);
  wire();
  try {
    state.engine = await loadEngine();
    const { version } = call({ op: "version" });
    $("engine-status").textContent = `Engine ${version}, WebAssembly`;
  } catch (error) {
    $("engine-status").textContent = error.message;
    $("engine-status").classList.add("error");
    for (const b of document.querySelectorAll(".files button, .files input")) b.disabled = true;
    return;
  }
  renderRules();
  runAll();
}

main();
