// CloakDB web application. Plain ES module, no dependencies, no build step.
// Every value from the server or a database reaches the DOM as text.

/* ---------- DOM helpers ---------- */

function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === false || value == null) continue;
    if (key === "class") el.className = value;
    else if (key === "style") Object.assign(el.style, value);
    else if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key in el && typeof value !== "string") el[key] = value;
    else el.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child == null || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}
const $ = id => document.getElementById(id);
const svgNS = "http://www.w3.org/2000/svg";

function rosette(svg, layers) {
  svg.replaceChildren();
  const gcd = (a, b) => (b ? gcd(b, a % b) : a);
  for (const { R, r, d, scale } of layers) {
    const turns = r / gcd(R, r);
    const pts = [];
    for (let i = 0; i <= 1400; i++) {
      const t = (i / 1400) * 2 * Math.PI * turns;
      pts.push(`${(((R - r) * Math.cos(t) + d * Math.cos(((R - r) / r) * t)) * scale).toFixed(2)},${(((R - r) * Math.sin(t) - d * Math.sin(((R - r) / r) * t)) * scale).toFixed(2)}`);
    }
    const path = document.createElementNS(svgNS, "path");
    path.setAttribute("d", `M${pts.join("L")}`);
    path.setAttribute("fill", "none");
    path.setAttribute("stroke-width", "0.35");
    svg.append(path);
  }
  return svg;
}
function seal(size = "") {
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("viewBox", "-50 -50 100 100");
  svg.setAttribute("class", `rosette ${size}`);
  svg.setAttribute("aria-hidden", "true");
  return rosette(svg, [{ R: 96, r: 25, d: 37, scale: 0.42 }]);
}

function toast(message, isError = false) {
  const item = h("div", { class: isError ? "error" : "" }, message);
  $("toast").append(item);
  setTimeout(() => item.remove(), isError ? 7000 : 3500);
}

/* ---------- API ---------- */

class AuthError extends Error {}

async function api(method, path, body) {
  const headers = { accept: "application/json" };
  if (body !== undefined) headers["content-type"] = "application/json";
  const response = await fetch(`/api${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "same-origin" });
  const data = await response.json().catch(() => ({}));
  if (response.status === 401 && path !== "/session") throw new AuthError(data.error ?? "Oturum gerekli.");
  if (!response.ok) throw new Error(ERRORS[data.error] ?? data.error ?? `HTTP ${response.status}`);
  return data;
}

// Turkish wording for the server's most common refusals.
const ERRORS = {
  "the job's current version is not approved": "Bu iş sürümü onaylanmadı; onaylanana kadar çalıştırılamaz.",
  "this job is already running": "Bu iş zaten çalışıyor.",
  "you made the last change to this job; someone else must approve it": "Son değişikliği siz yaptınız; başka biri onaylamalı.",
  "the job changed while you were reviewing it; reload and review again": "Siz incelerken iş değişti; sayfayı yenileyip yeniden inceleyin.",
  "your role does not allow this": "Rolünüz bu işleme izin vermiyor.",
  "wrong setup code": "Kurulum kodu yanlış.",
  "this is the last active admin": "Bu, son etkin yönetici; kaldırılamaz ya da düşürülemez.",
  "current password is wrong": "Mevcut parola yanlış.",
  "password must be at least 12 characters": "Parola en az 12 karakter olmalı.",
  "too many failed attempts; try again in 15 minutes": "Çok fazla hatalı deneme; 15 dakika sonra yeniden deneyin.",
  "a rejection needs a note of 1 to 500 characters": "Reddetmek için 1-500 karakterlik bir gerekçe yazın.",
};

/* ---------- Session and roles ---------- */

let me = null;
const ROLES = { admin: "Yönetici", developer: "Geliştirici", approver: "Onaylayıcı", viewer: "İzleyici" };
const ROLE_NOTES = {
  admin: "Her şey: kullanıcılar, bağlantılar, ayarlar, işler, onay.",
  developer: "İş oluşturur, düzenler, planlar ve çalıştırır. Bağlantıları test eder.",
  approver: "İş sürümlerini onaylar ya da reddeder. Değiştiremez, çalıştıramaz.",
  viewer: "Her şeyi görür, hiçbir şeyi değiştiremez.",
};
const isAdmin = () => me?.role === "admin";
const canEdit = () => me?.role === "admin" || me?.role === "developer";
const canApprove = () => me?.role === "admin" || me?.role === "approver";

function renderWho() {
  const box = $("who");
  for (const link of document.querySelectorAll(".side nav a[data-admin]")) link.hidden = !isAdmin();
  if (!me) { box.replaceChildren(); return; }
  box.replaceChildren(
    h("strong", {}, me.name), h("span", {}, ROLES[me.role] ?? me.role),
    h("div", { class: "who-actions" },
      me.name !== "api" && h("a", { href: "#/account" }, "Parolam"),
      h("button", { type: "button", class: "link", onclick: async () => {
        await api("DELETE", "/session").catch(() => {});
        me = null; renderWho(); showLogin();
      } }, "Çıkış")));
}

function authShell(title, intro, ...content) {
  document.body.classList.add("signed-out");
  $("main").replaceChildren(h("section", { class: "auth" }, seal("big"), h("h1", {}, title), h("p", { class: "note" }, intro), ...content));
}

function showLogin(message) {
  const name = h("input", { type: "text", autocomplete: "username", required: true, spellcheck: false });
  const password = h("input", { type: "password", autocomplete: "current-password", required: true });
  const result = h("p", { class: "note error-text", role: "alert" }, message ?? "");
  const form = h("form", { onsubmit: async e => {
    e.preventDefault();
    try {
      const r = await api("POST", "/session", { name: name.value, password: password.value });
      me = { name: r.user.name, role: r.user.role };
      enter();
    } catch (err) { result.textContent = err.message === "wrong user name or password" ? "Kullanıcı adı ya da parola yanlış." : err.message; password.value = ""; password.focus(); }
  } },
    h("label", { class: "field" }, "Kullanıcı adı", name),
    h("label", { class: "field" }, "Parola", password),
    h("button", { type: "submit", class: "primary" }, "Giriş yap"),
    result);
  authShell("Giriş", "CloakDB'ye kullanıcı adınız ve parolanızla girin.", form);
  name.focus();
}

function showSetup() {
  const code = h("input", { type: "text", required: true, spellcheck: false, autocomplete: "off", placeholder: "XXXX-XXXX-XXXX" });
  const name = h("input", { type: "text", required: true, spellcheck: false, autocomplete: "username", value: "admin" });
  const password = h("input", { type: "password", required: true, autocomplete: "new-password", minlength: 12 });
  const result = h("p", { class: "note error-text", role: "alert" });
  const form = h("form", { onsubmit: async e => {
    e.preventDefault();
    try {
      const r = await api("POST", "/setup", { code: code.value, name: name.value, password: password.value });
      me = { name: r.user.name, role: r.user.role };
      enter();
      toast("İlk yönetici oluşturuldu.");
    } catch (err) { result.textContent = err.message; }
  } },
    h("label", { class: "field" }, "Kurulum kodu (sunucu konsolunda yazıyor)", code),
    h("label", { class: "field" }, "Yönetici kullanıcı adı", name),
    h("label", { class: "field" }, "Parola (en az 12 karakter)", password),
    h("button", { type: "submit", class: "primary" }, "Yöneticiyi oluştur"),
    result);
  authShell("İlk kurulum", "Henüz kullanıcı yok. Sunucuyu başlattığınızda konsola yazılan tek kullanımlık kurulum kodu ile ilk yöneticiyi oluşturun. Kod, sunucuya ağ üzerinden erişen birinin onu sahiplenmesini önler.", form);
  code.focus();
}

function enter() {
  document.body.classList.remove("signed-out");
  renderWho();
  route();
}

/* ---------- Formatting ---------- */

const STATUS = { running: "Çalışıyor", succeeded: "Başarılı", failed: "Başarısız", cancelled: "İptal edildi", queued: "Sırada" };
const statusChip = s => h("span", { class: `status ${s}` }, STATUS[s] ?? s);
const approvalChip = a => !a || a.state === "not_required" ? h("span", { class: "muted" }, "gerekmiyor")
  : a.state === "approved" ? h("span", { class: "status succeeded", title: `${a.approved_by}, ${when(a.approved_at)}` }, "Onaylı")
  : h("span", { class: "status cancelled" }, a.rejected_by ? "Reddedildi" : "Onay bekliyor");
const when = iso => iso ? new Date(iso).toLocaleString("tr-TR", { dateStyle: "short", timeStyle: "medium" }) : "";
const num = n => Number(n ?? 0).toLocaleString("tr-TR");
function duration(a, b) {
  if (!a) return "";
  const s = Math.max(0, Math.round(((b ? new Date(b) : new Date()) - new Date(a)) / 1000));
  return s < 60 ? `${s} sn` : `${Math.floor(s / 60)} dk ${s % 60} sn`;
}

const ISSUES = {
  uncovered_table: "Bu tablo politikada yok. Eklenmezse iş başlamaz.",
  uncovered_column: "Bu kolon için dönüştürücü seçilmedi.",
  stale_table: "Politikadaki tablo kaynak şemada yok.",
  stale_column: "Politikadaki kolon kaynak şemada yok.",
  generated_column_requires_default: "Üretilen (generated/identity) kolonlar için “Kolon varsayılanı” seçilmeli.",
  null_on_required_column: "Kolon NOT NULL; NULL yapılamaz.",
  default_requires_column_default: "Kolonun hedefte DEFAULT değeri yok ve NOT NULL.",
  token_requires_text_capacity_64: "Özet 64 karakter; kolon metin olmalı ve en az 64 karakter almalı.",
  redact_requires_text_capacity_10: "Karartma için kolon en az 10 karakterlik metin olmalı.",
  constant_exceeds_text_capacity: "Sabit değer kolon uzunluğunu aşıyor.",
  numeric_rule_on_non_numeric_column: "Sayısal dönüştürücü sayısal olmayan bir kolona verildi.",
  date_rule_on_non_date_column: "Tarih kaydırma tarih/zaman olmayan bir kolona verildi.",
  digits_requires_text_column: "Rakam permütasyonu metin kolon ister.",
  scramble_requires_text_column: "Kod karıştırma metin kolon ister.",
  fake_requires_text_column: "Sahte değer metin kolon ister.",
  fake_may_exceed_text_capacity: "Üretilecek en uzun değer kolon uzunluğunu aşabilir.",
  categorical_value_exceeds_text_capacity: "Listedeki bir değer kolon uzunluğunu aşıyor.",
  foreign_key_rule_mismatch: "Yabancı anahtarın iki ucu aynı dönüştürücü ve alan adını kullanmalı; yoksa JOIN'ler bozulur.",
  destination_table_missing: "Tablo hedef veritabanında yok. Hedef şemayı kaynakla aynı DDL ile oluşturun.",
  destination_column_missing: "Kolon hedef tabloda yok.",
  destination_column_generated: "Kolon hedefte üretilen (generated) bir kolon; değer yazılamaz. Kuralı “Kolon varsayılanı” yapın ya da hedefi düzeltin.",
  destination_type_mismatch: "Kolonun hedefteki tipi kaynaktakinden farklı.",
  destination_capacity_smaller: "Kolon hedefte kaynaktakinden kısa; uzun değerler yüklenemez.",
  destination_required_column_not_loaded: "Hedefte NOT NULL ve DEFAULT'u olmayan bu kolona değer yazılmıyor; yükleme başarısız olur.",
};

function changeText(c) {
  const b = c.before ?? "?", a = c.after ?? "?";
  switch (c.kind) {
    case "table_added": return "Yeni tablo.";
    case "table_removed": return "Tablo kaldırıldı.";
    case "column_added": return `Yeni kolon (${a}).`;
    case "column_removed": return `Kolon kaldırıldı (${b}).`;
    case "type_changed": return `Tip değişti: ${b} → ${a}. Seçili dönüştürücünün yeni tipe uyduğunu kontrol edin.`;
    case "nullability_changed": return `${b} → ${a}.`;
    case "generated_changed": return "Üretilen kolon niteliği değişti.";
    case "default_changed": return "DEFAULT değeri eklendi ya da kaldırıldı.";
    case "foreign_key_added": return `Yeni yabancı anahtar → ${a}. İki uç aynı dönüştürücüyü kullanmalı.`;
    case "foreign_key_removed": return `Yabancı anahtar kaldırıldı (${b}).`;
    default: return c.kind;
  }
}
const REVIEW = new Set(["type_changed", "nullability_changed", "generated_changed", "foreign_key_added", "foreign_key_removed"]);

function findingText(f, k) {
  const col = f.column ? `${f.table}.${f.column}` : f.table;
  switch (f.code) {
    case "linkage_key":
      return `${col} aynen aktarılıyor ve değerlerinin %${f.distinct_pct ?? "?"} kadarı tekil. Üretim verisine erişebilen biri staging satırlarını bu kolon üzerinden gerçek kayıtlara geri bağlayabilir. Kolonu maskeleyin (kod karıştır, anahtarlı özet) ya da riski bilerek kabul edin.`;
    case "below_k": {
      const share = f.total ? ((100 * f.rows) / f.total).toFixed(1) : "?";
      return `${num(f.rows)} / ${num(f.total)} satır (%${share}), yarı-tanımlayıcıları (${(f.quasi_identifiers ?? []).join(", ")}) aynı olan ${k} satırdan küçük gruplarda; ${num(f.unique)} satır tamamen tekil. Bu kolonlardan birini genelleştirin (yuvarla, listeden seç) ya da maskeleyin.`;
    }
    case "saturated":
      return "Tekil değer sınırına ulaşıldı; sayılar alt sınırdır.";
    default:
      return f.message;
  }
}

/* ---------- Router ---------- */

let cleanup = [];
function onLeave(fn) { cleanup.push(fn); }

async function route() {
  for (const fn of cleanup.splice(0)) fn();
  const parts = (location.hash.replace(/^#\/?/, "") || "jobs").split("/");
  const section = parts[0];
  for (const link of document.querySelectorAll(".side nav a")) {
    link.toggleAttribute("aria-current", link.dataset.section === section);
    if (link.dataset.section === section) link.setAttribute("aria-current", "page");
  }
  const main = $("main");
  main.replaceChildren(h("p", { class: "muted" }, "Yükleniyor"));
  try {
    const view = {
      connections: () => connectionsPage(),
      jobs: () => parts[1] ? jobEditor(parts[1]) : jobsPage(),
      runs: () => parts[1] ? runPage(parts[1]) : runsPage(),
      transformers: () => transformersPage(),
      audit: () => auditPage(),
      users: () => usersPage(),
      settings: () => settingsPage(),
      account: () => accountPage(),
    }[section] ?? jobsPage;
    main.replaceChildren(...[await view()].flat());
  } catch (error) {
    if (error instanceof AuthError) { me = null; renderWho(); showLogin("Oturumunuz sona erdi; yeniden giriş yapın."); return; }
    main.replaceChildren(h("section", { class: "panel" }, h("p", { class: "verdict bad" }, error.message)));
  }
  main.focus({ preventScroll: true });
}

/* ---------- Connections ---------- */

async function connectionsPage() {
  const list = await api("GET", "/connections");
  const form = isAdmin() ? connectionForm() : h("p", { class: "note" }, "Bağlantıları yalnızca yöneticiler ekler ve siler.");
  const rows = list.map(c => h("tr", {},
    h("td", {}, h("strong", {}, c.name)),
    h("td", {}, KINDS[c.kind] ?? c.kind),
    h("td", { class: "data" }, c.url_hint),
    h("td", {}, when(c.created_at)),
    h("td", {}, h("div", { class: "actions" },
      h("button", { type: "button", onclick: async e => {
        e.target.disabled = true;
        try { const r = await api("POST", `/connections/${c.id}/test`); toast(`Bağlantı çalışıyor: ${KINDS[c.kind] ?? c.kind} ${r.server_version}, ${tlsText(r.tls)}.`); }
        catch (err) { toast(err.message, true); }
        e.target.disabled = false;
      } }, "Test et"),
      isAdmin() && h("button", { type: "button", class: "danger", onclick: async () => {
        if (!confirm(`“${c.name}” bağlantısı silinsin mi?`)) return;
        try { await api("DELETE", `/connections/${c.id}`); toast("Bağlantı silindi."); route(); } catch (err) { toast(err.message, true); }
      } }, "Sil")))));
  return [
    h("div", { class: "head" }, h("div", {}, h("h1", {}, "Bağlantılar"),
      h("p", {}, "Kaynak (üretim) ve hedef (staging, test) veritabanları: PostgreSQL, MySQL ya da MariaDB. Bir iş aynı türden iki bağlantı arasında çalışır. Bağlantı dizeleri sunucuda AES-256-GCM ile şifreli saklanır; parolalar arayüze geri gönderilmez."))),
    list.length
      ? h("table", { class: "list" }, h("thead", {}, h("tr", {}, h("th", {}, "Ad"), h("th", {}, "Tür"), h("th", {}, "Uç nokta"), h("th", {}, "Eklendi"), h("th", {}, ""))), h("tbody", {}, rows))
      : h("div", { class: "empty" }, seal(), h("h2", {}, "Henüz bağlantı yok"), h("p", {}, "Önce kaynak veritabanını, sonra maskelenmiş verinin yazılacağı hedefi ekleyin.")),
    form,
  ];
}

const KINDS = { postgres: "PostgreSQL", mysql: "MySQL / MariaDB" };
const tlsText = tls => tls ? `şifreli (${tls})` : "şifresiz";

function connectionForm() {
  const name = h("input", { type: "text", required: true, placeholder: "Üretim ERP", autocomplete: "off" });
  const url = h("input", { type: "password", required: true, placeholder: "postgres://kullanici:parola@sunucu:5432/veritabani", autocomplete: "off", spellcheck: false });
  const ca = h("textarea", { rows: 5, spellcheck: false, placeholder: "-----BEGIN CERTIFICATE-----", "aria-label": "CA sertifikası" });
  const result = h("p", { class: "note" }, "Kaynak için salt okunur bir kullanıcı önerilir. Hedef kullanıcısının tablolara yazma (ve isteğe bağlı TRUNCATE) yetkisi olmalı.");
  const body = () => ({ url: url.value, ca_pem: ca.value.trim() ? ca.value : undefined });
  return h("section", { class: "panel" }, h("h2", {}, "Yeni bağlantı"),
    h("div", { class: "fields" },
      h("label", { class: "field" }, "Ad", name),
      h("label", { class: "field" }, "Bağlantı dizesi", url)),
    h("details", { class: "tls" },
      h("summary", {}, "TLS ve sertifika"),
      h("p", { class: "note" }, "Bağlantı dizesi postgres://… ya da mysql://kullanici:parola@sunucu:3306/veritabani (mariadb:// da olur). TLS, sslmode ile seçilir: disable, prefer (PostgreSQL'de varsayılan), require, verify-ca, verify-full. MySQL'de varsayılan disable'dır; prefer ve verify-ca yoktur. TLS kullanıldığında sunucu sertifikası her zaman doğrulanır; require da verify-full gibi davranır. Kurum içi bir sertifika otoritesi kullanılıyorsa CA sertifikasını buraya yapıştırın ya da sslrootcert ile sunucudaki PEM dosyasını gösterin. Kendinden imzalı bir sunucu sertifikası (Debian/Ubuntu paketlerinin varsayılan snakeoil sertifikası gibi) doğrudan yapıştırılabilir."),
      h("label", { class: "field" }, "CA sertifikası (PEM, isteğe bağlı)", ca)),
    h("div", { class: "actions" },
      h("button", { type: "button", onclick: async () => {
        try { const r = await api("POST", "/connections/test", body()); result.textContent = `Bağlandı: ${r.endpoint}, sunucu ${r.server_version}, ${tlsText(r.tls)}.`; result.className = "note"; }
        catch (err) { result.textContent = err.message; result.className = "note error-text"; }
      } }, "Bağlantıyı test et"),
      h("button", { type: "button", class: "primary", onclick: async () => {
        try { await api("POST", "/connections", { name: name.value, ...body() }); toast("Bağlantı kaydedildi."); route(); }
        catch (err) { toast(err.message, true); }
      } }, "Kaydet")),
    result);
}

/* ---------- Jobs ---------- */

async function jobsPage() {
  const [jobs, connections, runs] = await Promise.all([api("GET", "/jobs"), api("GET", "/connections"), api("GET", "/runs?limit=200")]);
  const cname = id => connections.find(c => c.id === id)?.name ?? "?";
  const last = id => runs.find(r => r.job_id === id);
  const head = h("div", { class: "head" },
    h("div", {}, h("h1", {}, "İşler"), h("p", {}, "Her iş bir kaynaktan bir hedefe, kurallarla maskelenmiş bir kopya üretir. Kaynak tek bir anlık görüntüden okunur, hedef tek bir transaction'da yazılır.")),
    canEdit() && h("a", { class: "button primary", href: "#/jobs/new" }, "Yeni iş"));
  if (!jobs.length) {
    return [head, h("div", { class: "empty" }, seal(),
      h("h2", {}, connections.length < 2 ? "Önce iki bağlantı ekleyin" : "İlk işinizi oluşturun"),
      h("p", {}, connections.length < 2 ? "Bir iş için bir kaynak ve bir hedef bağlantısı gerekir." : "Kaynak şemadan otomatik bir kural taslağı çıkarılır; kolonları gözden geçirip çalıştırırsınız."),
      h("a", { class: "button primary", href: connections.length < 2 ? "#/connections" : "#/jobs/new" }, connections.length < 2 ? "Bağlantı ekle" : "Yeni iş"))];
  }
  return [head, h("table", { class: "list" },
    h("thead", {}, h("tr", {}, h("th", {}, "İş"), h("th", {}, "Kaynak → hedef"), h("th", {}, "Şema"), h("th", {}, "Zamanlama"), h("th", {}, "Onay"), h("th", {}, "Son çalıştırma"), h("th", {}, ""))),
    h("tbody", {}, jobs.map(j => {
      const r = last(j.id);
      return h("tr", {},
        h("td", {}, h("a", { href: `#/jobs/${j.id}` }, j.name)),
        h("td", {}, `${cname(j.source_id)} → ${cname(j.destination_id)}`),
        h("td", { class: "data" }, j.schema_name),
        h("td", {}, j.next_run ? [h("span", { class: "data" }, j.options.schedule), h("br"), h("span", { class: "muted" }, `sonraki: ${when(j.next_run)}`)] : h("span", { class: "muted" }, "elle")),
        h("td", {}, approvalChip(j.approval)),
        h("td", {}, r ? [statusChip(r.status), " ", h("a", { href: `#/runs/${r.id}`, class: "muted" }, when(r.started_at))] : h("span", { class: "muted" }, "hiç çalışmadı")),
        h("td", {}, canEdit() && h("button", { type: "button", disabled: j.approval?.state === "pending", title: j.approval?.state === "pending" ? "Bu sürüm onay bekliyor" : null, onclick: () => startRun(j.id) }, "Çalıştır")));
    })))];
}

async function startRun(jobId) {
  try { const r = await api("POST", `/jobs/${jobId}/runs`); location.hash = `#/runs/${r.id}`; }
  catch (err) { toast(err.message, true); }
}

/* ---------- Job editor ---------- */

let catalogCache = null;
const FAMILY_OF = {};
const PLUGIN_SHA = {};

function ruleKey(rule) {
  if (!rule) return "";
  if (rule.action === "plugin") return `plugin:${rule.name}`;
  return rule.action === "fake" ? `fake:${rule.kind}` : rule.action;
}

function ruleFrom(key, prev, column) {
  const domain = prev?.domain ?? column;
  switch (key) {
    case "keep": case "set_null": case "default": case "redact": return { action: key };
    case "constant": return { action: "constant", value: prev?.value ?? "" };
    case "token": return { action: "token", domain };
    case "scramble": return { action: "scramble", domain, only: "digits" };
    case "digits": return { action: "digits", domain };
    case "noise": return { action: "noise", domain, min_pct: -10, max_pct: 10 };
    case "round": return { action: "round", step: "1000" };
    case "date_shift": return { action: "date_shift", domain, max_days: 15 };
    case "categorical": return { action: "categorical", domain, values: ["A", "B", "C"] };
    default: {
      const [family, name] = key.split(":");
      if (family === "plugin") return { action: "plugin", name, sha256: PLUGIN_SHA[key], domain };
      return { action: "fake", kind: name, domain };
    }
  }
}

async function jobEditor(id) {
  const [connections, transformers] = await Promise.all([api("GET", "/connections"), api("GET", "/transformers")]);
  for (const t of transformers) { FAMILY_OF[t.id] = t.family; if (t.sha256) PLUGIN_SHA[t.id] = t.sha256; }
  if (connections.length < 2) {
    return h("div", { class: "empty" }, seal(), h("h2", {}, "İki bağlantı gerekli"), h("p", {}, "Bir iş için kaynak ve hedef bağlantıları ekleyin."), h("a", { class: "button primary", href: "#/connections" }, "Bağlantılara git"));
  }
  const isNew = id === "new";
  const job = isNew
    ? { name: "", source_id: connections[0].id, destination_id: connections[1].id, schema_name: "public", policy: "", options: { truncate: true, follow_foreign_keys: true, filters: {} } }
    : await api("GET", `/jobs/${id}`);
  const savedOptions = structuredClone(job.options ?? {});
  job.options = { filters: {}, truncate: false, follow_foreign_keys: true, ...job.options };
  const model = { tables: {}, risk: null };
  if (job.policy) Object.assign(model, await api("POST", "/policy/parse", { policy: job.policy }));
  catalogCache = null;

  const root = h("div");
  const status = h("p", { class: "note" });
  const yaml = h("textarea", { rows: 18, spellcheck: false, value: job.policy, "aria-label": "Politika YAML" });
  const rulesBox = h("div");
  const filtersBox = h("div");
  const planBox = h("div", { class: "plan-box" });
  const filtersTitle = h("h2");
  const filtersNote = h("p", { class: "note" });
  const schedulePreview = h("p", { class: "note" });
  const scheduleInput = h("input", { type: "text", value: job.options.schedule ?? "", placeholder: "ör. 30 2 * * 1-5  (hafta içi her gece 02:30)", spellcheck: false,
    oninput: () => { clearTimeout(scheduleTimer); scheduleTimer = setTimeout(previewSchedule, 300); } });
  let scheduleTimer;
  async function previewSchedule() {
    const expr = scheduleInput.value.trim();
    if (expr) job.options.schedule = expr; else delete job.options.schedule;
    if (!expr) { schedulePreview.textContent = "Dakika saat gün ay haftanın-günü. Saatler sunucunun saat diliminde okunur; sunucu kapalıyken kaçan çalıştırmalar sonradan yapılmaz. Önceki çalıştırma sürüyorsa o dakika atlanır."; schedulePreview.className = "note"; return; }
    try {
      const r = await api("GET", `/schedule/preview?expr=${encodeURIComponent(expr)}`);
      schedulePreview.textContent = `Sonraki çalıştırmalar (UTC${r.utc_offset}): ${r.next.map(t => t.slice(0, 16).replace("T", " ")).join(", ")}`;
      schedulePreview.className = "note";
    } catch (err) { schedulePreview.textContent = err.message; schedulePreview.className = "note error-text"; }
  }
  previewSchedule();

  const generating = () => !!job.options.generate;
  const conn = which => h("select", { onchange: e => { job[which] = e.target.value; if (generating()) job.source_id = job.destination_id; catalogCache = null; } },
    connections.map(c => h("option", { value: c.id, selected: c.id === job[which] }, `${c.name} (${c.url_hint})`)));
  const sourceField = h("label", { class: "field", hidden: generating() }, "Kaynak", conn("source_id"));
  const name = h("input", { type: "text", value: job.name, placeholder: "ERP → staging", oninput: e => { job.name = e.target.value; } });
  const schema = h("input", { type: "text", value: job.schema_name, title: "PostgreSQL'de okunacak şema. MySQL'de bağlantının veritabanı kullanılır; buradaki ad yalnızca politikadaki tablo önekidir.", oninput: e => { job.schema_name = e.target.value.trim(); catalogCache = null; } });

  async function loadCatalog() {
    if (!catalogCache) catalogCache = await api("GET", `/connections/${job.source_id}/catalog?schema=${encodeURIComponent(job.schema_name)}`);
    return catalogCache;
  }

  async function commitModel() {
    const tables = {};
    for (const [t, cols] of Object.entries(model.tables)) {
      const kept = Object.fromEntries(Object.entries(cols).filter(([, r]) => r));
      if (Object.keys(kept).length) tables[t] = kept;
    }
    try {
      const r = await api("POST", "/policy/render", { tables, risk: model.risk });
      job.policy = r.policy; yaml.value = r.policy;
      status.textContent = `Geçerli politika: ${Object.keys(tables).length} tablo.`; status.className = "note";
    } catch (err) { status.textContent = err.message; status.className = "note error-text"; }
    renderFilters();
  }

  function paramInputs(table, column, rule, columns) {
    const set = patch => { model.tables[table][column] = { ...rule, ...patch }; for (const [k, v] of Object.entries(patch)) if (v === undefined || v === "") delete model.tables[table][column][k]; renderRules(); commitModel(); };
    const out = [];
    const t = transformers.find(x => x.id === ruleKey(rule));
    for (const p of t?.params ?? []) {
      const v = rule[p.name];
      const label = { domain: "alan adı", only: "yalnızca", tail_digits: "son", on_invalid: "geçersizse", min_pct: "min %", max_pct: "maks %", decimals: "ondalık", key: "anahtar kolon", step: "adım", max_days: "± gün", values: "değerler", value: "değer" }[p.name] ?? p.name;
      let input;
      if (p.type === "on_invalid") input = h("select", { onchange: e => set({ on_invalid: e.target.value }) }, [["reject", "çalışmayı durdur"], ["set_null", "NULL yap"], ["redact", "karart"]].map(([k, l]) => h("option", { value: k, selected: (v ?? "reject") === k }, l)));
      else if (p.type === "enum") input = h("select", { onchange: e => set({ [p.name]: e.target.value || undefined }) }, h("option", { value: "" }, "hepsi"), p.values.map(x => h("option", { value: x, selected: v === x }, x === "digits" ? "rakamlar" : "harfler")));
      else if (p.type === "column") input = h("select", { onchange: e => set({ key: e.target.value || undefined }) }, h("option", { value: "" }, "kendisi"), columns.filter(c => c !== column).map(c => h("option", { value: c, selected: v === c }, c)));
      else if (p.type === "int") input = h("input", { type: "number", value: v ?? "", min: p.min, onchange: e => set({ [p.name]: e.target.value === "" ? undefined : Number(e.target.value) }) });
      else if (p.type === "list") input = h("input", { type: "text", class: "wide", value: (v ?? []).join(", "), onchange: e => set({ values: e.target.value.split(",").map(x => x.trim()).filter(Boolean) }) });
      else input = h("input", { type: "text", value: v ?? "", spellcheck: false, onchange: e => set({ [p.name]: e.target.value.trim() }) });
      out.push(h("label", {}, label, input));
    }
    return out;
  }

  async function renderRules() {
    let catalog = null;
    try { catalog = await loadCatalog(); } catch (err) { status.textContent = `Kaynak şema okunamadı: ${err.message}`; status.className = "note error-text"; }
    const tables = [...new Set([...Object.keys(catalog?.tables ?? {}), ...Object.keys(model.tables)])].sort();
    if (!tables.length) { rulesBox.replaceChildren(h("p", { class: "note" }, "Kaynak şemada tablo bulunamadı.")); return; }
    rulesBox.replaceChildren(...tables.map(table => {
      const meta = catalog?.tables?.[table] ?? {};
      model.tables[table] ??= {};
      const columns = [...new Set([...Object.keys(meta), ...Object.keys(model.tables[table])])];
      const covered = columns.filter(c => model.tables[table][c]).length;
      return h("div", { class: "table-rules" },
        h("h3", {}, h("span", { class: "data" }, table), h("small", {}, `${covered}/${columns.length} kolon`)),
        columns.map(column => {
          const rule = model.tables[table][column] ?? null;
          const key = ruleKey(rule);
          const m = meta[column];
          const fk = catalog?.foreign_keys?.find(k => k.table === table && k.column === column);
          const info = [m?.data_type, m && (m.nullable ? "null olabilir" : "not null"), m?.generated && "üretilen", m?.has_default && "varsayılanı var", fk && `→ ${fk.references_table}.${fk.references_column}`].filter(Boolean).join(", ");
          return h("div", { class: `rule-row f-${FAMILY_OF[key] ?? "keep"}${rule ? "" : " uncovered"}` },
            h("span", { class: "swatch" }),
            h("div", {}, h("div", { class: "col-name" }, column), h("div", { class: "col-meta" }, info)),
            h("select", { "aria-label": `${table}.${column} dönüştürücüsü`, onchange: e => { model.tables[table][column] = e.target.value ? ruleFrom(e.target.value, rule, column) : null; renderRules(); commitModel(); } },
              h("option", { value: "", selected: !key }, "Seçilmedi"),
              transformers.map(t => h("option", { value: t.id, selected: t.id === key, title: t.desc }, t.tr))),
            h("div", { class: "params" }, rule ? paramInputs(table, column, rule, columns) : null));
        }));
    }));
  }

  function renderFilters() {
    const tables = Object.keys(model.tables).filter(t => Object.values(model.tables[t]).some(Boolean)).sort();
    filtersTitle.textContent = generating() ? "Üretilecek satırlar" : "Alt küme";
    filtersNote.textContent = generating()
      ? "Kaynak okunmaz; tablolar hedef şemadan tiplerine göre doldurulur. Birincil anahtarlar sıralı ve benzersiz, yabancı anahtarlar üst tablolarda üretilen değerlerden seçilir. Kolonun kuralı değer söylüyorsa (sabit, listeden seç, sahte değer, NULL, kolon varsayılanı) o kullanılır."
      : "Kaynakta yalnızca koşulu sağlayan satırlar okunur. Koşul, kaynak üzerinde salt okunur bir anlık görüntüde çalışır.";
    if (generating()) {
      const g = job.options.generate;
      filtersBox.replaceChildren(h("div", { class: "fields" },
        h("label", { class: "field" }, "Varsayılan satır sayısı", h("input", { type: "number", min: 0, max: 1000000, value: g.default_rows ?? 1000,
          onchange: e => { g.default_rows = Number(e.target.value) || 0; } })),
        tables.map(t => h("label", { class: "field" }, h("span", { class: "data" }, t),
          h("input", { type: "number", min: 0, max: 1000000, value: g.rows?.[t] ?? "", placeholder: "varsayılan",
            onchange: e => { g.rows ??= {}; const v = e.target.value.trim(); if (v) g.rows[t] = Number(v); else delete g.rows[t]; } })))));
      return;
    }
    filtersBox.replaceChildren(
      h("label", { class: "check" }, h("input", { type: "checkbox", checked: job.options.follow_foreign_keys !== false, onchange: e => { job.options.follow_foreign_keys = e.target.checked; } }),
        "Filtreleri yabancı anahtarlar boyunca alt tablolara taşı (referans bütünlüğü korunur)"),
      h("div", { class: "fields" }, tables.map(t => h("label", { class: "field" }, h("span", { class: "data" }, t),
        h("input", { type: "text", value: job.options.filters[t] ?? "", placeholder: "tüm satırlar (ör. order_date >= '2026-01-01')", spellcheck: false,
          onchange: e => { const v = e.target.value.trim(); if (v) job.options.filters[t] = v; else delete job.options.filters[t]; } })))));
  }

  async function save() {
    try {
      if (generating()) job.source_id = job.destination_id;
      const body = { name: job.name, source_id: job.source_id, destination_id: job.destination_id, schema_name: job.schema_name, policy: job.policy, options: job.options };
      const saved = isNew ? await api("POST", "/jobs", body) : await api("PUT", `/jobs/${id}`, body);
      toast("İş kaydedildi.");
      if (isNew) location.hash = `#/jobs/${saved.id}`;
      return saved;
    } catch (err) { toast(err.message, true); return null; }
  }

  // Adds draft rules for tables and columns the policy does not cover and
  // drops rules for ones the source no longer has. Existing rules stay.
  async function adapt() {
    try {
      const r = await api("POST", "/jobs/draft", { source_id: job.source_id, schema_name: job.schema_name });
      catalogCache = r.catalog;
      const draft = await api("POST", "/policy/parse", { policy: r.policy });
      let added = 0, removed = 0;
      for (const [table, columns] of Object.entries(draft.tables)) {
        model.tables[table] ??= {};
        for (const [column, rule] of Object.entries(columns)) {
          if (!(column in model.tables[table])) { model.tables[table][column] = rule; added++; }
        }
      }
      for (const [table, columns] of Object.entries(model.tables)) {
        if (!draft.tables[table]) { removed += Object.keys(columns).length; delete model.tables[table]; continue; }
        for (const column of Object.keys(columns)) {
          if (!(column in draft.tables[table])) { delete columns[column]; removed++; }
        }
      }
      await renderRules(); renderFilters(); commitModel();
      toast(`${added} kural taslaktan eklendi, ${removed} eski kural kaldırıldı. Eklenenleri gözden geçirip planı yeniden kontrol edin.`);
    } catch (err) { toast(err.message, true); }
  }

  async function plan() {
    const saved = await save();
    if (!saved) return;
    planBox.replaceChildren(h("p", { class: "muted" }, "Kaynak şemaya karşı kontrol ediliyor"));
    try {
      const r = await api("POST", `/jobs/${saved.id}/plan`);
      const where = i => i.column ? `${i.table}.${i.column}` : i.table;
      const list = issues => h("ul", { class: "issues" }, issues.map(i => h("li", {}, h("span", { class: "where" }, where(i)), h("p", {}, ISSUES[i.code] ?? i.code))));
      const source = r.report.issues;
      const target = r.destination?.issues ?? [];
      const blocking = source.length + target.length + (r.destination_error ? 1 : 0);
      const fixable = source.some(i => /^(uncovered|stale)_/.test(i.code));
      const changes = r.changes ?? [];
      planBox.replaceChildren(...[
        h("p", { class: `verdict ${r.ready ? "good" : "bad"}` }, r.ready ? `Hazır: ${r.report.tables} tablo, ${r.report.columns} kolon. Yükleme sırası: ${r.load_order.join(" → ")}` : `${blocking} engelleyici sorun${r.order_error ? `; ${r.order_error}` : ""}`),
        h("h3", {}, "Kaynak şemaya göre"),
        source.length ? list(source) : h("p", { class: "note" }, "Kurallar kaynak şemayla uyumlu."),
        fixable && h("div", { class: "actions" }, h("button", { type: "button", onclick: adapt }, "Politikayı şemaya uyarla")),
        h("h3", {}, "Hedef şemaya göre"),
        r.destination_error ? h("p", { class: "note error-text" }, `Hedefe bağlanılamadı: ${r.destination_error}`)
          : target.length ? list(target) : h("p", { class: "note" }, "Hedef tablolar yazılacak kolonları alabiliyor."),
        h("h3", {}, "Son başarılı çalıştırmadan beri"),
        !r.has_snapshot ? h("p", { class: "note" }, "Henüz başarılı çalıştırma yok. Kaynak şema ilk başarılı çalıştırmada kaydedilir; sonraki planlar değişiklikleri buna göre gösterir.")
          : changes.length ? h("ul", { class: "issues" }, changes.map(c => h("li", { class: REVIEW.has(c.kind) ? "medium" : "change" }, h("span", { class: "where" }, where(c)), h("p", {}, changeText(c)))))
          : h("p", { class: "note" }, "Kaynak şema değişmedi."),
      ].filter(Boolean));
    } catch (err) { planBox.replaceChildren(h("p", { class: "verdict bad" }, err.message)); }
  }

  root.append(
    h("div", { class: "head" },
      h("div", {}, h("div", { class: "crumb" }, h("a", { href: "#/jobs" }, "İşler"), " / ", isNew ? "Yeni" : job.name), h("h1", {}, isNew ? "Yeni iş" : job.name)),
      canEdit() ? h("div", { class: "actions" },
        h("button", { type: "button", onclick: plan }, "Kaydet ve planı kontrol et"),
        h("button", { type: "button", onclick: save }, "Kaydet"),
        !isNew && h("button", { type: "button", class: "primary", onclick: async () => { if (await save()) startRun(id); } }, "Kaydet ve çalıştır"))
        : h("p", { class: "note" }, "Salt okunur: rolünüz işleri değiştirmeye izin vermiyor.")),
    (!isNew && approvalPanel({ ...job, options: savedOptions }, connections)) || "",
    h("section", { class: "panel" }, h("h2", {}, "Genel"),
      h("div", { class: "fields" },
        h("label", { class: "field" }, "İş adı", name),
        h("label", { class: "field" }, "İş türü", h("select", { onchange: e => {
          if (e.target.value === "generate") { job.options.generate = { default_rows: 1000, rows: {} }; job.source_id = job.destination_id; }
          else { delete job.options.generate; }
          sourceField.hidden = generating(); catalogCache = null; renderFilters();
        } }, h("option", { value: "mask", selected: !generating() }, "Kaynaktan maskeleyerek kopyala"),
             h("option", { value: "generate", selected: generating() }, "Şemadan sentetik veri üret"))),
        sourceField,
        h("label", { class: "field" }, "Hedef", conn("destination_id")),
        h("label", { class: "field" }, "Şema", schema))),
    h("section", { class: "panel" },
      h("div", { class: "panel-head" }, h("h2", {}, "Kolon eşlemeleri"),
        h("div", { class: "actions" },
          h("button", { type: "button", onclick: async () => {
            if (Object.keys(model.tables).length && !confirm("Mevcut kurallar şemadan çıkarılan taslakla değiştirilsin mi?")) return;
            try {
              const r = await api("POST", "/jobs/draft", { source_id: job.source_id, schema_name: job.schema_name });
              catalogCache = r.catalog;
              Object.assign(model, await api("POST", "/policy/parse", { policy: r.policy }));
              job.policy = r.policy; yaml.value = r.policy;
              await renderRules(); renderFilters();
              toast("Taslak hazır. REVIEW notlu kolonları gözden geçirin.");
            } catch (err) { toast(err.message, true); }
          } }, "Şemadan taslak oluştur"))),
      h("p", { class: "note" }, "Her kolon için bir dönüştürücü seçin. Aynı alan adını (domain) paylaşan kolonlar aynı değeri aynı çıktıya çevirir; yabancı anahtarlar böylece eşleşir."),
      rulesBox,
      h("details", {}, h("summary", {}, "YAML olarak gör ve düzenle"), yaml),
      status),
    h("section", { class: "panel" }, filtersTitle, filtersNote, filtersBox),
    h("section", { class: "panel" }, h("h2", {}, "Seçenekler"),
      h("div", { class: "actions" },
        h("label", { class: "check" }, h("input", { type: "checkbox", checked: !!job.options.truncate, onchange: e => { job.options.truncate = e.target.checked; } }), "Yüklemeden önce hedef tabloları boşalt (aynı transaction içinde)"),
        h("label", { class: "check" }, "Risk kapısı",
          h("select", { onchange: e => { job.options.risk_gate = e.target.value || undefined; } },
            [["", "yok"], ["high", "yüksek bulguda geri al"], ["medium", "orta ve yüksekte geri al"]].map(([v, l]) => h("option", { value: v, selected: (job.options.risk_gate ?? "") === v }, l))))),
      h("div", { class: "fields schedule" },
        h("label", { class: "field" }, "Zamanlama (cron, boş bırakılırsa yalnızca elle)", scheduleInput)),
      schedulePreview),
    !isNew && !generating() && canPreview() && previewPanel(job, () => Object.keys(model.tables).sort()),
    h("section", { class: "panel" }, h("h2", {}, "Plan"), planBox.childElementCount ? planBox : (planBox.append(h("p", { class: "note" }, "“Kaydet ve planı kontrol et” kuralları kaynak şemaya karşı doğrular: kapsam, NULL kısıtları, kolon uzunlukları, üretilen kolonlar ve yabancı anahtar tutarlılığı.")), planBox)),
  );

  let typing;
  yaml.addEventListener("input", () => {
    clearTimeout(typing);
    typing = setTimeout(async () => {
      try { Object.assign(model, await api("POST", "/policy/parse", { policy: yaml.value })); job.policy = yaml.value; status.textContent = "YAML geçerli."; status.className = "note"; renderRules(); renderFilters(); }
      catch (err) { status.textContent = err.message; status.className = "note error-text"; }
    }, 400);
  });

  await renderRules();
  renderFilters();
  return root;
}

/* ---------- Runs ---------- */

async function runsPage() {
  const [runs, jobs] = await Promise.all([api("GET", "/runs?limit=200"), api("GET", "/jobs")]);
  const jname = id => jobs.find(j => j.id === id)?.name ?? "silinmiş iş";
  const head = h("div", { class: "head" }, h("div", {}, h("h1", {}, "Çalıştırmalar"), h("p", {}, "Her çalıştırma imzalı bir sonuç belgesi üretir: hangi kuralla, hangi kaynaktan, kaç satır, hangi riskle.")));
  if (!runs.length) return [head, h("div", { class: "empty" }, seal(), h("h2", {}, "Henüz çalıştırma yok"), h("p", {}, "Bir işi çalıştırdığınızda ilerlemesi ve sonucu burada görünür."))];
  const timer = setInterval(async () => { if (runs.some(r => r.status === "running")) route(); }, 2000);
  onLeave(() => clearInterval(timer));
  return [head, h("table", { class: "list" },
    h("thead", {}, h("tr", {}, h("th", {}, "Durum"), h("th", {}, "İş"), h("th", {}, "Başladı"), h("th", {}, "Süre"), h("th", {}, "Satır"))),
    h("tbody", {}, runs.map(r => h("tr", {},
      h("td", {}, h("a", { href: `#/runs/${r.id}` }, statusChip(r.status))),
      h("td", {}, h("a", { href: `#/runs/${r.id}` }, jname(r.job_id))),
      h("td", {}, when(r.started_at)),
      h("td", {}, duration(r.started_at, r.finished_at)),
      h("td", { class: "num" }, num(r.rows))))))];
}

async function runPage(id) {
  const [run, events, jobs, info] = await Promise.all([api("GET", `/runs/${id}`), api("GET", `/runs/${id}/events`), api("GET", "/jobs"), api("GET", "/info")]);
  const job = jobs.find(j => j.id === run.job_id);
  if (run.status === "running") {
    const timer = setTimeout(() => { if (location.hash === `#/runs/${id}`) route(); }, 1000);
    onLeave(() => clearTimeout(timer));
  }
  const payload = run.result?.payload;
  const parts = [
    h("div", { class: "head" },
      h("div", {}, h("div", { class: "crumb" }, h("a", { href: "#/runs" }, "Çalıştırmalar"), " / ", run.id), h("h1", {}, job?.name ?? "Çalıştırma"), h("p", {}, statusChip(run.status), "  ", when(run.started_at), run.finished_at ? `, ${duration(run.started_at, run.finished_at)}` : "")),
      h("div", { class: "actions" },
        run.status === "running" && canEdit() && h("button", { type: "button", class: "danger", onclick: async () => { try { await api("POST", `/runs/${id}/cancel`); toast("İptal isteniyor."); } catch (err) { toast(err.message, true); } } }, "İptal et"),
        job && h("a", { class: "button", href: `#/jobs/${job.id}` }, "İşi aç"),
        run.result && h("button", { type: "button", onclick: async () => {
          try { const r = await api("GET", `/runs/${run.id}/report`); download(r.filename, r.html, "text/html"); }
          catch (err) { toast(err.message, true); }
        } }, "Maskeleme raporunu indir"),
        run.result && h("button", { type: "button", onclick: () => download(`cloakdb-${run.id}.json`, JSON.stringify(run.result, null, 2)) }, "İmzalı sonucu indir"))),
    h("section", { class: "panel" },
      h("dl", { class: "figures" },
        h("div", {}, h("dt", {}, run.status === "succeeded" ? "yazılan satır" : "okunan satır"), h("dd", {}, num(run.rows))),
        payload && h("div", {}, h("dt", {}, "tablo"), h("dd", {}, payload.totals.tables)),
        payload && h("div", {}, h("dt", {}, "risk bulgusu"), h("dd", {}, payload.risk.findings.filter(f => f.severity !== "info").length))),
      run.error && h("p", { class: "verdict bad" }, run.error),
      run.status === "failed" && h("p", { class: "note" }, "Hedefte hiçbir şey yazılmadı: yükleme tek transaction'dı ve geri alındı.")),
  ];
  if (payload) {
    parts.push(h("section", { class: "panel" }, h("h2", {}, "Tablolar"),
      h("table", { class: "list" }, h("thead", {}, h("tr", {}, h("th", {}, "Tablo"), h("th", {}, "Satır"), h("th", {}, "Alt küme koşulu"))),
        h("tbody", {}, payload.tables.map(t => h("tr", {}, h("td", { class: "data" }, t.table), h("td", { class: "num" }, num(t.rows)), h("td", { class: "data muted" }, t.filter ?? "tümü")))))));
    const findings = payload.risk.findings;
    parts.push(h("section", { class: "panel" }, h("h2", {}, "Yeniden tanımlama riski"),
      findings.length ? h("ul", { class: "issues" }, findings.map(f => h("li", { class: f.severity }, h("span", { class: "where" }, f.column ? `${f.table}.${f.column}` : f.table), h("p", {}, findingText(f, payload.risk.k)))))
        : h("p", { class: "verdict good" }, `k = ${payload.risk.k} için bulgu yok.`)));
    parts.push(h("section", { class: "panel" }, h("h2", {}, "İmzalı sonuç"),
      h("dl", { class: "facts" },
        [["politika sha256", payload.policy.sha256], ["kaynak şema sha256", payload.catalog.sha256], ["çıktı blake3", payload.output.blake3],
         ["kaynak", `${payload.source.name} (${payload.source.endpoint})`], ["hedef", `${payload.destination.name} (${payload.destination.endpoint})`],
         ["anahtar", payload.run.key_mode === "ephemeral" ? "çalıştırmaya özel, iş bitince silindi" : payload.run.key_mode],
         ["imzalayan", run.result.signature?.public_key ?? ""], ["sunucu anahtarı", info.signing_public_key]].flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])),
      h("p", { class: "note" }, "Doğrulama: cloak verify --report <dosya> --pubkey <sunucu anahtarı>")));
  }
  parts.push(h("section", { class: "panel" }, h("h2", {}, "Günlük"),
    h("pre", { class: "log" }, events.map(e => h("span", { class: e.level }, `${when(e.at)}  ${e.message}\n`)))));
  return parts;
}

function download(name, text, type = "application/json") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  h("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* ---------- Masked preview ---------- */

const canPreview = () => ["admin", "developer", "approver"].includes(me?.role);

// A few source rows after the job's rules, read in a read-only snapshot.
// Values are masked with a one-off key: a real run produces other values.
function previewPanel(job, tables) {
  const table = h("select", {}, tables().map(t => h("option", { value: t }, t)));
  const filter = h("input", { type: "text", placeholder: "koşul (isteğe bağlı), ör. order_date >= '2026-01-01'", spellcheck: false });
  const out = h("div", { class: "preview" });
  return h("section", { class: "panel" },
    h("h2", {}, "Maskeli önizleme"),
    h("p", { class: "note" }, "Kaynaktan en fazla 20 satırı kaydedilmiş politikayla maskeleyip gösterir. Maskelenmemiş değer sunucudan hiç gelmez. Değerler bu önizlemeye özel bir anahtarla üretilir; gerçek çalıştırmada farklı olur. Önce işi kaydedin."),
    h("div", { class: "fields" }, h("label", { class: "field" }, "Tablo", table), h("label", { class: "field" }, "Koşul", filter)),
    h("div", { class: "actions" }, h("button", { type: "button", onclick: async () => {
      out.replaceChildren(h("p", { class: "muted" }, "Okunuyor"));
      try {
        const r = await api("POST", `/jobs/${job.id}/preview`, { table: table.value, filter: filter.value.trim() || undefined, limit: 20 });
        out.replaceChildren(r.rows.length
          ? h("table", { class: "list compact" }, h("thead", {}, h("tr", {}, r.columns.map(c => h("th", { class: "data" }, c)))),
              h("tbody", {}, r.rows.map(row => h("tr", {}, row.map(v => h("td", { class: v === null ? "data muted" : "data" }, v ?? "NULL"))))))
          : h("p", { class: "note" }, "Koşulu sağlayan satır yok."));
      } catch (err) { out.replaceChildren(h("p", { class: "verdict bad" }, err.message)); }
    } }, "Önizle")),
    out);
}

/* ---------- Approval ---------- */

// Line diff (LCS) between two texts: [{ op: " " | "-" | "+", line }].
function lineDiff(a, b) {
  const x = a.split("\n"), y = b.split("\n");
  if (x.length * y.length > 4_000_000) return [{ op: "!", line: "Fark gösterilemeyecek kadar büyük." }];
  const n = x.length, m = y.length;
  const len = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--)
    len[i][j] = x[i] === y[j] ? len[i + 1][j + 1] + 1 : Math.max(len[i + 1][j], len[i][j + 1]);
  const out = [];
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (x[i] === y[j]) { out.push({ op: " ", line: x[i] }); i++; j++; }
    else if (len[i + 1][j] >= len[i][j + 1]) out.push({ op: "-", line: x[i++] });
    else out.push({ op: "+", line: y[j++] });
  }
  while (i < n) out.push({ op: "-", line: x[i++] });
  while (j < m) out.push({ op: "+", line: y[j++] });
  return out;
}

// Changed lines with three lines of context; long unchanged runs fold.
function diffView(a, b) {
  const d = lineDiff(a, b);
  const keep = d.map((_, k) => d.slice(Math.max(0, k - 3), k + 4).some(e => e.op !== " "));
  const rows = [];
  let skipped = 0;
  d.forEach((e, k) => {
    if (!keep[k]) { skipped++; return; }
    if (skipped) { rows.push(h("span", { class: "fold" }, `… ${skipped} değişmeyen satır\n`)); skipped = 0; }
    rows.push(h("span", { class: e.op === "+" ? "add" : e.op === "-" ? "del" : "" }, `${e.op} ${e.line}\n`));
  });
  if (skipped) rows.push(h("span", { class: "fold" }, `… ${skipped} değişmeyen satır\n`));
  return h("pre", { class: "diff" }, rows);
}

// JSON with object keys sorted at every level, for comparisons.
const canon = v => JSON.stringify(v, (_, x) => x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => a < b ? -1 : 1)) : x);

function approvalPanel(job, connections) {
  const a = job.approval;
  if (!a || !a.required) return null;
  const cname = cid => connections.find(c => c.id === cid)?.name ?? cid;
  const prev = a.approved_snapshot;
  const current = { source_id: job.source_id, destination_id: job.destination_id, schema_name: job.schema_name, options: { ...job.options } };
  delete current.options.schedule;
  const changes = [];
  if (prev) {
    if (prev.source_id !== current.source_id) changes.push(`Kaynak: ${cname(prev.source_id)} → ${cname(current.source_id)}`);
    if (prev.destination_id !== current.destination_id) changes.push(`Hedef: ${cname(prev.destination_id)} → ${cname(current.destination_id)}`);
    if (prev.schema_name !== current.schema_name) changes.push(`Şema: ${prev.schema_name} → ${current.schema_name}`);
    const po = canon(prev.options ?? {}), co = canon(current.options);
    if (po !== co) changes.push(`Seçenekler (alt küme, boşaltma, risk kapısı): ${po} → ${co}`);
  }
  const note = h("textarea", { rows: 2, placeholder: "Reddetme gerekçesi (geliştiriciye gösterilir)", "aria-label": "Reddetme gerekçesi" });
  const self = a.updated_by && a.updated_by === me?.name;
  const pending = a.state === "pending";
  const verdict = pending
    ? h("p", { class: "verdict bad" }, a.rejected_by
        ? `Reddedildi (${a.rejected_by}): ${a.rejected_note}`
        : `Bu sürüm onay bekliyor. Onaylanana kadar elle ya da zamanlanmış olarak çalıştırılamaz.${a.updated_by ? ` Son değişiklik: ${a.updated_by}.` : ""}`)
    : h("p", { class: "verdict good" }, `Onaylı: ${a.approved_by}, ${when(a.approved_at)}.`);
  return h("section", { class: "panel approval" },
    h("h2", {}, "Onay"),
    verdict,
    pending && h("div", {},
      h("h3", {}, prev ? "Onaylı sürümden bu yana değişenler" : "İlk onay: politikanın tamamı"),
      changes.length > 0 && h("ul", { class: "plain" }, changes.map(c => h("li", {}, c))),
      prev && prev.policy === job.policy ? h("p", { class: "note" }, "Politika metni değişmedi.") : diffView(prev?.policy ?? "", job.policy),
      canApprove() && (self
        ? h("p", { class: "note" }, "Son değişikliği siz yaptınız; başka bir onaylayıcının onaylaması gerekir.")
        : h("div", { class: "approve-actions" },
            h("button", { type: "button", class: "primary", onclick: async () => {
              try { await api("POST", `/jobs/${job.id}/approve`, { hash: a.hash }); toast("Sürüm onaylandı."); route(); } catch (err) { toast(err.message, true); }
            } }, "Bu sürümü onayla"),
            note,
            h("button", { type: "button", class: "danger", onclick: async () => {
              try { await api("POST", `/jobs/${job.id}/reject`, { note: note.value }); toast("Sürüm reddedildi."); route(); } catch (err) { toast(err.message, true); }
            } }, "Reddet")))));
}

/* ---------- Users, settings, account ---------- */

async function usersPage() {
  if (!isAdmin()) return h("p", { class: "verdict bad" }, "Bu sayfa yöneticiler içindir.");
  const users = await api("GET", "/users");
  const roleSelect = (value, onchange) => h("select", { onchange }, Object.entries(ROLES).map(([v, l]) => h("option", { value: v, selected: v === value }, l)));
  const rows = users.map(u => h("tr", { class: u.disabled ? "muted" : "" },
    h("td", {}, h("strong", {}, u.name), u.name === me.name && h("span", { class: "muted" }, " (siz)")),
    h("td", {}, roleSelect(u.role, async e => {
      try { await api("PUT", `/users/${u.id}`, { role: e.target.value }); toast("Rol değiştirildi; kullanıcının oturumları kapatıldı."); } catch (err) { toast(err.message, true); route(); }
    })),
    h("td", {}, u.disabled ? "kapalı" : "etkin"),
    h("td", {}, when(u.created_at)),
    h("td", {}, h("div", { class: "actions" },
      h("button", { type: "button", onclick: async () => {
        try { await api("PUT", `/users/${u.id}`, { disabled: !u.disabled }); route(); } catch (err) { toast(err.message, true); }
      } }, u.disabled ? "Etkinleştir" : "Kapat"),
      h("button", { type: "button", onclick: async () => {
        const password = prompt(`${u.name} için yeni parola (en az 12 karakter):`);
        if (!password) return;
        try { await api("PUT", `/users/${u.id}`, { password }); toast("Parola değiştirildi; kullanıcının oturumları kapatıldı."); } catch (err) { toast(err.message, true); }
      } }, "Parola ata"),
      h("button", { type: "button", class: "danger", onclick: async () => {
        if (!confirm(`${u.name} silinsin mi?`)) return;
        try { await api("DELETE", `/users/${u.id}`); route(); } catch (err) { toast(err.message, true); }
      } }, "Sil")))));
  const name = h("input", { type: "text", required: true, spellcheck: false, autocomplete: "off" });
  const password = h("input", { type: "password", required: true, autocomplete: "new-password" });
  let role = "developer";
  return [
    h("div", { class: "head" }, h("div", {}, h("h1", {}, "Kullanıcılar"), h("p", {}, "Rolü değişen, kapatılan ya da parolası değişen kullanıcının açık oturumları hemen kapanır. Son etkin yönetici kaldırılamaz."))),
    h("table", { class: "list" }, h("thead", {}, h("tr", {}, h("th", {}, "Kullanıcı"), h("th", {}, "Rol"), h("th", {}, "Durum"), h("th", {}, "Eklendi"), h("th", {}, ""))), h("tbody", {}, rows)),
    h("section", { class: "panel" }, h("h2", {}, "Yeni kullanıcı"),
      h("div", { class: "fields" },
        h("label", { class: "field" }, "Kullanıcı adı", name),
        h("label", { class: "field" }, "Rol", roleSelect(role, e => { role = e.target.value; })),
        h("label", { class: "field" }, "İlk parola (en az 12 karakter)", password)),
      h("div", { class: "actions" }, h("button", { type: "button", class: "primary", onclick: async () => {
        try { await api("POST", "/users", { name: name.value, role, password: password.value }); toast("Kullanıcı eklendi."); route(); } catch (err) { toast(err.message, true); }
      } }, "Ekle")),
      h("dl", { class: "roles" }, Object.entries(ROLES).map(([k, v]) => [h("dt", {}, v), h("dd", {}, ROLE_NOTES[k])]))),
  ];
}

async function settingsPage() {
  const settings = await api("GET", "/settings");
  return [
    h("div", { class: "head" }, h("div", {}, h("h1", {}, "Ayarlar"))),
    h("section", { class: "panel" }, h("h2", {}, "Değişiklik onayı"),
      h("p", { class: "note" }, "Açıkken bir iş yalnızca güncel sürümü onaylıysa çalışır; elle başlatma da zamanlanmış çalıştırma da buna tabidir. Kaynak, hedef, şema, politika ya da seçeneklerdeki her değişiklik yeni onay ister; zamanlama değişikliği istemez. Değişikliği yapan kişi kendi değişikliğini onaylayamaz."),
      h("label", { class: "check" }, h("input", { type: "checkbox", checked: settings.approval_required, disabled: !isAdmin(), onchange: async e => {
        try { await api("PUT", "/settings", { approval_required: e.target.checked }); toast(e.target.checked ? "Onay zorunlu." : "Onay kapatıldı."); } catch (err) { toast(err.message, true); route(); }
      } }), "İşler çalışmadan önce onay zorunlu")),
  ];
}

async function accountPage() {
  const current = h("input", { type: "password", autocomplete: "current-password" });
  const next = h("input", { type: "password", autocomplete: "new-password" });
  return [
    h("div", { class: "head" }, h("div", {}, h("h1", {}, "Parolam"), h("p", {}, `${me.name}, ${ROLES[me.role] ?? me.role}`))),
    h("section", { class: "panel" },
      h("div", { class: "fields" },
        h("label", { class: "field" }, "Mevcut parola", current),
        h("label", { class: "field" }, "Yeni parola (en az 12 karakter)", next)),
      h("button", { type: "button", class: "primary", onclick: async () => {
        try { await api("PUT", "/me/password", { current: current.value, new: next.value }); me = null; renderWho(); showLogin("Parolanız değişti; yeni parolayla giriş yapın."); }
        catch (err) { toast(err.message, true); }
      } }, "Parolayı değiştir")),
  ];
}

/* ---------- Transformers and audit ---------- */

async function transformersPage() {
  const list = await api("GET", "/transformers");
  const family = { keep: "aktarım", erase: "silme", token: "özet", fpe: "format koruyan", numeric: "sayı ve tarih", fake: "sahte değer", plugin: "eklenti" };
  return [
    h("div", { class: "head" }, h("div", {}, h("h1", {}, "Dönüştürücüler"), h("p", {}, "Neosync'in dönüştürücü kataloğundan uyarlandı; kişisel veri üreteçleri yerine ticari ve operasyonel veri için tasarlandı. Tümü deterministiktir: aynı çalıştırmada aynı değer aynı alan adında aynı sonuca döner."))),
    h("table", { class: "list" },
      h("thead", {}, h("tr", {}, h("th", {}, "Dönüştürücü"), h("th", {}, "Tür"), h("th", {}, "Ne yapar"), h("th", {}, "Parametreler"))),
      h("tbody", {}, list.map(t => h("tr", { class: `f-${t.family}` },
        h("td", {}, h("strong", {}, t.tr), h("div", { class: "muted data" }, t.id)),
        h("td", {}, h("span", { class: `chip f-${t.family}` }, family[t.family] ?? t.family)),
        h("td", {}, t.desc),
        h("td", { class: "data" }, t.params.map(p => `${p.name}${p.required ? "" : "?"}`).join(", ") || "—"))))),
  ];
}

async function auditPage() {
  const rows = await api("GET", "/audit");
  return [
    h("div", { class: "head" }, h("div", {}, h("h1", {}, "Denetim kaydı"), h("p", {}, "Bağlantı, iş ve çalıştırma işlemlerinin değiştirilemez sırası. Veri içermez."))),
    h("table", { class: "list" }, h("thead", {}, h("tr", {}, h("th", {}, "Zaman"), h("th", {}, "Kim"), h("th", {}, "İşlem"), h("th", {}, "Hedef"), h("th", {}, "Ayrıntı"))),
      h("tbody", {}, rows.map(r => h("tr", {}, h("td", {}, when(r.at)), h("td", {}, r.actor), h("td", { class: "data" }, r.action), h("td", {}, r.target), h("td", { class: "data muted" }, r.detail))))),
  ];
}

/* ---------- Boot ---------- */

rosette($("mark"), [{ R: 96, r: 25, d: 37, scale: 0.42 }]);
api("GET", "/info").then(i => { $("version").textContent = `Sürüm ${i.version}`; }).catch(() => {});
addEventListener("hashchange", () => { if (me) route(); });
(async () => {
  try {
    if ((await api("GET", "/setup")).needed) return showSetup();
    me = await api("GET", "/me");
    enter();
  } catch (err) {
    if (err instanceof AuthError) showLogin(); else authShell("Sunucuya ulaşılamıyor", err.message);
  }
})();
