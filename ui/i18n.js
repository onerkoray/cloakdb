// Studio strings in English and Turkish. English is the default; a browser set
// to Turkish opens in Turkish, and the choice in the header is remembered.

const STORE = "cloakdb-studio-lang";

function initial() {
  try {
    const saved = localStorage.getItem(STORE);
    if (saved === "en" || saved === "tr") return saved;
  } catch { /* storage can be unavailable; fall back to the browser language */ }
  return (navigator.language || "").toLowerCase().startsWith("tr") ? "tr" : "en";
}

export let lang = initial();

export function setLang(next) {
  lang = next;
  try { localStorage.setItem(STORE, next); } catch { /* not remembered, still applied */ }
  document.documentElement.lang = next;
}

/** Picks the string for the current language; functions receive the arguments. */
export function t(key, ...args) {
  const entry = S[key];
  if (!entry) return key;
  const value = entry[lang] ?? entry.en;
  return typeof value === "function" ? value(...args) : value;
}

export const num = n => (n ?? 0).toLocaleString(lang === "tr" ? "tr-TR" : "en-US");

/** Rule vocabulary: [key, family, {en, tr} label, {en, tr} description]. */
export const RULES = [
  ["keep", "keep", { en: "Keep as is", tr: "Aynen aktar" },
    { en: "Copies the value unchanged. On identifier columns the risk tab may flag a linkage key.", tr: "Değeri değiştirmeden aktarır. Kimlik ve anahtar kolonlarda risk sekmesi bağlantı anahtarı uyarısı verebilir." }],
  ["set_null", "erase", { en: "Set to NULL", tr: "NULL yap" },
    { en: "Replaces the value with NULL. The column must accept NULL.", tr: "Değeri NULL ile değiştirir. Kolonun NULL kabul etmesi gerekir." }],
  ["default", "erase", { en: "Use column default", tr: "Kolon varsayılanı" },
    { en: "Leaves the column out of the load so the destination DEFAULT applies. Required for generated columns.", tr: "Kolonu yüklemeye dahil etmez; hedefteki DEFAULT geçerli olur. Üretilen kolonlar için zorunludur." }],
  ["redact", "erase", { en: "Redact", tr: "Karart" },
    { en: "Replaces non-empty values with [redacted].", tr: "Boş olmayan değerleri [redacted] ile değiştirir." }],
  ["constant", "erase", { en: "Constant value", tr: "Sabit değer" },
    { en: "Replaces non-empty values with the given constant.", tr: "Boş olmayan değerleri verilen sabitle değiştirir." }],
  ["token", "token", { en: "Keyed hash (64 hex)", tr: "Anahtarlı özet (64 hex)" },
    { en: "A 64-character keyed BLAKE3 hash. The same value in the same domain always gives the same hash.", tr: "64 karakterlik anahtarlı BLAKE3 özeti. Aynı değer aynı alan adında hep aynı özete döner." }],
  ["scramble", "fpe", { en: "Scramble code (bijective)", tr: "Kod karıştır (birebir)" },
    { en: "Letters become letters and digits become digits; length and punctuation stay. Unique codes stay unique.", tr: "Harfleri harflerle, rakamları rakamlarla değiştirir; uzunluk ve noktalama kalır. Benzersiz kodlar benzersiz kalır." }],
  ["digits", "fpe", { en: "Permute digits (FF1)", tr: "Rakam permütasyonu (FF1)" },
    { en: "Permutes digits with NIST FF1, optionally only the last N. Needs at least 6 digits.", tr: "Rakamları NIST FF1 ile permüte eder; istenirse yalnızca son N rakam. En az 6 rakam gerekir." }],
  ["noise", "numeric", { en: "Numeric noise", tr: "Sayısal gürültü" },
    { en: "Multiplies by a keyed factor. With a key column every value of one entity moves by the same factor, so margins survive.", tr: "Sayıyı anahtarlı bir oranla çarpar. Anahtar kolon verilirse aynı varlığın tüm değerleri aynı oranla değişir; marjlar korunur." }],
  ["round", "numeric", { en: "Round to step", tr: "Yuvarla" },
    { en: "Rounds to the nearest step (for example 1000 or 0.5).", tr: "Sayıyı en yakın adıma yuvarlar (ör. 1000, 0.5)." }],
  ["date_shift", "numeric", { en: "Shift date", tr: "Tarih kaydır" },
    { en: "Shifts by up to ±N days. With a key column all dates of one record move together, so durations survive.", tr: "Tarihi ±N gün kaydırır. Anahtar kolon verilirse aynı kaydın tüm tarihleri aynı kaydırmayı alır; süreler korunur." }],
  ["fake:company_name", "fake", { en: "Fake company name", tr: "Sahte şirket unvanı" },
    { en: "Consistent Turkish company names from a built-in dictionary.", tr: "Gömülü sözlükten tutarlı Türk şirket unvanı üretir." }],
  ["fake:text", "fake", { en: "Filler text", tr: "Dolgu metin" },
    { en: "Turkish filler text no longer than the source.", tr: "Kaynaktan uzun olmayan Türkçe dolgu metin üretir." }],
  ["categorical", "fake", { en: "Pick from list", tr: "Listeden seç" },
    { en: "Replaces the value with one picked from the list, keyed and consistent.", tr: "Değeri listeden anahtarlı ve tutarlı biçimde seçilen bir değerle değiştirir." }],
];

const S = {
  // Header, panes and tabs (applied to elements with data-i18n).
  tagline: { en: "masking policies for test data", tr: "test verisi için maskeleme politikaları" },
  theme: { en: "Theme", tr: "Tema" },
  built_by: { en: "Built by", tr: "Geliştiren:" },
  source: { en: "Source", tr: "Kaynak kod" },
  more_projects: { en: "More projects", tr: "Diğer projeler" },
  load_sample: { en: "Load sample", tr: "Örneği yükle" },
  open_catalog: { en: "Open catalog", tr: "Katalog aç" },
  open_policy: { en: "Open policy", tr: "Politika aç" },
  open_data: { en: "Open data", tr: "Veri aç" },
  download_policy: { en: "Download policy", tr: "Politikayı indir" },
  policy: { en: "Policy", tr: "Politika" },
  rules: { en: "Rules", tr: "Kurallar" },
  results: { en: "Results", tr: "Sonuçlar" },
  preview: { en: "Preview", tr: "Önizleme" },
  plan: { en: "Plan", tr: "Plan" },
  risk: { en: "Risk", tr: "Risk" },
  verify_report: { en: "Verify report", tr: "Raporu doğrula" },
  verify_intro: {
    en: "Check a signed result from cloak stream --audit-out or the server's “Download signed result” button. Add the signer's public key to confirm who produced it.",
    tr: "cloak stream --audit-out ya da sunucunun “İmzalı sonucu indir” düğmesiyle alınan imzalı bir sonucu denetleyin. Kimin ürettiğini doğrulamak için imzalayanın açık anahtarını da ekleyin.",
  },
  choose_report: { en: "Choose report", tr: "Rapor seç" },
  choose_key: { en: "Choose public key", tr: "Açık anahtar seç" },
  loading_engine: { en: "Loading the engine", tr: "Motor yükleniyor" },
  privacy: {
    en: "Designed to run in your browser: the engine has no network access and files you open are not uploaded.",
    tr: "Tarayıcınızda çalışacak biçimde tasarlanmıştır: motorun ağ erişimi yoktur, açtığınız dosyalar yüklenmez.",
  },
  privacy_link: { en: "Privacy and terms", tr: "Gizlilik ve sorumluluk reddi" },
  close: { en: "Close", tr: "Kapat" },
  pn_title: { en: "Privacy notice and disclaimer", tr: "Gizlilik, aydınlatma ve sorumluluk reddi" },
  pn_who: {
    en: "CloakDB Studio is published by Koray Öner as part of the open-source CloakDB project. Contact: iletisim@korayoner.dev.",
    tr: "CloakDB Studio, açık kaynak CloakDB projesinin parçası olarak Koray Öner tarafından yayımlanır. İletişim: iletisim@korayoner.dev.",
  },
  pn_files_h: { en: "Files you open", tr: "Açtığınız dosyalar" },
  pn_files: {
    en: "Catalogs, policies, data files and reports are read by your browser and processed in this page's memory by the WebAssembly engine. The Studio is designed so that they are not uploaded, stored or sent anywhere: the engine has no network access and the page's security policy is set to allow no connection to other sites. Closing or reloading the tab discards them. The publisher therefore processes no personal data through the Studio.",
    tr: "Katalog, politika, veri dosyası ve raporlar tarayıcınız tarafından okunur ve bu sayfanın belleğinde WebAssembly motoruyla işlenir. Studio, bunların hiçbir yere yüklenmeyeceği, saklanmayacağı ve gönderilmeyeceği biçimde tasarlanmıştır: motorun ağ erişimi yoktur ve sayfanın güvenlik politikası başka sitelere bağlantıya izin vermeyecek şekilde ayarlanmıştır. Sekmeyi kapatmak ya da yenilemek hepsini siler. Bu nedenle yayımlayan taraf Studio aracılığıyla kişisel veri işlemez.",
  },
  pn_device_h: { en: "What is kept on your device", tr: "Cihazınızda tutulanlar" },
  pn_device: {
    en: "Only your language choice, in browser storage under the key cloakdb-studio-lang. There are no cookies, no analytics and no third-party resources.",
    tr: "Yalnızca dil tercihiniz, tarayıcı deposunda cloakdb-studio-lang anahtarıyla. Çerez, analitik ya da üçüncü taraf kaynak kullanılmaz.",
  },
  pn_host_h: { en: "Hosting", tr: "Barındırma" },
  pn_host: {
    en: "The page is served by GitHub Pages. To deliver it, GitHub processes connection data such as your IP address under its own privacy statement. The publisher receives no visitor logs.",
    tr: "Sayfa GitHub Pages üzerinden sunulur. GitHub, sayfayı iletmek için IP adresi gibi bağlantı verilerini kendi gizlilik bildirimine göre işler. Yayımlayan taraf ziyaretçi kaydı almaz.",
  },
  pn_host_link: { en: "GitHub Privacy Statement", tr: "GitHub Gizlilik Bildirimi" },
  pn_sample_h: { en: "Sample data", tr: "Örnek veri" },
  pn_sample: {
    en: "The sample database and every masked value shown are invented. Generated company names are assembled from a dictionary of place names, sectors and company forms, so a generated name may coincide with a real business. Any such match is accidental and says nothing about that business.",
    tr: "Örnek veritabanı ve gösterilen tüm maskeli değerler uydurmadır. Üretilen şirket unvanları yer adı, sektör ve şirket türü sözlüklerinden birleştirilir; bu yüzden üretilen bir unvan gerçek bir işletmenin adıyla tesadüfen aynı olabilir. Böyle bir eşleşme tamamen rastlantısaldır ve o işletme hakkında hiçbir şey ifade etmez.",
  },
  pn_terms_h: { en: "No warranty", tr: "Garanti yoktur" },
  pn_terms: {
    en: "The Studio and CloakDB are provided free of charge, as is and without warranties of any kind (Apache License 2.0, sections 7 and 8). No warranty is given that masked output is anonymous, that its use complies with any law, or that the Studio is available. To the fullest extent permitted by law, no liability is accepted for any loss arising from their use. This notice is not legal advice.",
    tr: "Studio ve CloakDB ücretsiz olarak, olduğu gibi ve hiçbir garanti olmaksızın sunulur (Apache Lisansı 2.0, madde 7 ve 8). Maskeli çıktının anonim olduğuna, kullanımının herhangi bir mevzuata uygun olduğuna ya da Studio'nun erişilebilir olacağına dair güvence verilmez. Hukukun izin verdiği en geniş ölçüde, kullanımdan doğan hiçbir zarar için sorumluluk kabul edilmez. Bu bildirim hukuki görüş değildir.",
  },
  pn_rights_h: { en: "Writing to us, your rights", tr: "Bize yazdığınızda ve haklarınız" },
  pn_rights: {
    en: "If you email the address above, your message is processed to read and answer it. The full text sets out the legal basis, recipients and your rights under KVKK (art. 11) and the GDPR (arts. 15–22):",
    tr: "Yukarıdaki adrese yazdığınızda mesajınız size yanıt vermek için işlenir. Hukuki sebepler, alıcılar, saklama süresi ve KVKK (m. 11) ile GDPR (m. 15–22) kapsamındaki haklarınız tam metinde yer alır:",
  },
  pn_full: { en: "Privacy notice and disclaimer (KVKK and GDPR)", tr: "Gizlilik, aydınlatma ve sorumluluk reddi (KVKK ve GDPR)" },
  pn_own_h: { en: "If you open your own data", tr: "Kendi verinizi açarsanız" },
  pn_own: {
    en: "You do so on your own responsibility and remain the data controller for it under KVKK and the GDPR. Prefer synthetic data: masked output can still be personal data, and the Risk tab is an aid, not a determination of anonymity.",
    tr: "Bu kendi sorumluluğunuzdadır ve KVKK ile GDPR bakımından o verinin sorumlusu siz olmaya devam edersiniz. Sentetik veri kullanmanız önerilir: maskeli çıktı hâlâ kişisel veri olabilir; Risk sekmesi bir yardımcıdır, anonimlik tespiti değildir.",
  },
  engine: { en: v => `Engine ${v}, WebAssembly`, tr: v => `Motor ${v}, WebAssembly` },
  engine_failed: {
    en: m => `Could not load the CloakDB engine. Build it with "cargo studio" and serve the repository over HTTP. (${m})`,
    tr: m => `CloakDB motoru yüklenemedi. "cargo studio" ile derleyip depoyu HTTP üzerinden sunun. (${m})`,
  },

  // Rules editor.
  choose_rule: { en: "Choose a rule for at least one column.", tr: "En az bir kolon için kural seçin." },
  valid_policy: { en: (t, c) => `Valid policy: ${t} ${t === 1 ? "table" : "tables"}, ${c} columns.`, tr: (t, c) => `Geçerli politika: ${t} tablo, ${c} kolon.` },
  no_tables: {
    en: "Open a catalog to list every column, open an existing policy, or load the sample.",
    tr: "Tüm kolonları listelemek için bir katalog açın, var olan bir politikayı açın ya da örneği yükleyin.",
  },
  risk_title: {
    en: "Risk is always measured in the preview. Saving the settings makes cloak stream and the server use the same k and quasi-identifiers.",
    tr: "Risk önizlemede her zaman ölçülür. Ayarları politikaya kaydetmek, cloak stream ve sunucunun aynı k ve yarı-tanımlayıcıları kullanmasını sağlar.",
  },
  risk_save: { en: " Save risk settings in the policy, k =", tr: " Risk ayarlarını politikaya kaydet, k =" },
  covered: { en: (a, b) => `${a} of ${b} columns`, tr: (a, b) => `${a}/${b} kolon` },
  non_text: { en: "non-text", tr: "metin değil" },
  text: { en: "text", tr: "metin" },
  nullable: { en: "nullable", tr: "NULL olabilir" },
  not_null: { en: "not null", tr: "NOT NULL" },
  generated: { en: "generated", tr: "üretilen kolon" },
  rule_for: { en: c => `Rule for ${c}`, tr: c => `${c} kuralı` },
  no_rule: { en: "No rule", tr: "Kural yok" },
  plugin: { en: n => `Plugin: ${n}`, tr: n => `Eklenti: ${n}` },
  plugin_note: {
    en: "WebAssembly plugin: the rule is kept in the policy, but plugins run only in the server and the CLI. The browser preview cannot run a policy that uses one.",
    tr: "WebAssembly eklentisi: kural politikada korunur, ama eklentiler yalnızca sunucuda ve CLI'da çalışır. Tarayıcıdaki önizleme bu kuralı içeren bir politikayı çalıştıramaz.",
  },
  p_value: { en: "value", tr: "değer" },
  p_domain: { en: "domain", tr: "alan adı" },
  p_only: { en: "only", tr: "yalnızca" },
  p_tail: { en: "last", tr: "son N rakam" },
  p_invalid: { en: "if invalid", tr: "geçersizse" },
  p_min: { en: "min %", tr: "min %" },
  p_max: { en: "max %", tr: "maks %" },
  p_decimals: { en: "decimals", tr: "ondalık" },
  p_key: { en: "key", tr: "anahtar kolon" },
  p_step: { en: "step", tr: "adım" },
  p_days: { en: "± days", tr: "± gün" },
  p_values: { en: "values", tr: "değerler" },
  inv_reject: { en: "stop the run", tr: "çalışmayı durdur" },
  inv_set_null: { en: "set NULL", tr: "NULL yap" },
  inv_redact: { en: "redact", tr: "karart" },
  only_all: { en: "all", tr: "tümü" },
  only_digits: { en: "digits", tr: "rakamlar" },
  only_letters: { en: "letters", tr: "harfler" },
  itself: { en: "itself", tr: "kendisi" },
  qi_title: { en: "Count this column as a quasi-identifier in the risk analysis", tr: "Bu kolonu risk analizinde yarı-tanımlayıcı say" },
  qi: { en: "quasi-id", tr: "yarı-tanımlayıcı" },

  // Preview.
  empty_title: { en: "Mask a database before it reaches staging", tr: "Veritabanını staging'e ulaşmadan maskeleyin" },
  empty_body: {
    en: "Write column rules, see every masked value next to its source, and measure what could still identify a record. The CloakDB engine runs here in WebAssembly; nothing you open leaves this page.",
    tr: "Kolon kurallarını yazın, her maskeli değeri kaynağının yanında görün, bir kaydı hâlâ tanımlatabilecek kolonları ölçün. CloakDB motoru burada WebAssembly olarak çalışır; açtığınız hiçbir dosya bu sayfadan çıkmaz.",
  },
  empty_or: { en: "or open a catalog, policy or COPY/pg_dump file above", tr: "ya da yukarıdan bir katalog, politika veya COPY/pg_dump dosyası açın" },
  open_data_hint: {
    en: "Open a COPY file or a plain pg_dump script to preview the masked output. Synthetic data is best; real data never leaves this page, but your screen is still a screen.",
    tr: "Maskeli çıktıyı görmek için bir COPY dosyası ya da düz bir pg_dump betiği açın. En iyisi sentetik veri: gerçek veri bu sayfadan çıkmaz, ama ekranınız yine de bir ekrandır.",
  },
  add_rules_preview: { en: "Add rules to see the masked output.", tr: "Maskeli çıktıyı görmek için kural ekleyin." },
  run_stops: { en: "The run stops here. ", tr: "Çalıştırma burada durur. " },
  rollback: {
    en: "CloakDB writes COMMIT only after the whole input validates, so a real load would roll back.",
    tr: "CloakDB COMMIT'i ancak girdinin tamamı doğrulandıktan sonra yazar; gerçek bir yükleme geri alınırdı.",
  },
  masked: { en: (r, tb) => `${r} rows in ${tb} tables masked`, tr: (r, tb) => `${r} satır, ${tb} tablo maskelendi` },
  pg_dump: { en: ", pg_dump script", tr: ", pg_dump betiği" },
  copy_stream: { en: ", COPY stream", tr: ", COPY akışı" },
  passthrough: { en: n => `${n} SQL lines passed through`, tr: n => `${n} SQL satırı aynen geçti` },
  show_source: { en: "Show source values", tr: "Kaynak değerleri göster" },
  rows: { en: n => `${n} rows`, tr: n => `${n} satır` },
  showing: { en: (a, b) => `Showing the first ${a} of ${b} rows.`, tr: (a, b) => `${b} satırın ilk ${a} tanesi gösteriliyor.` },

  // Plan.
  plan_hint: {
    en: "Open a catalog to check the policy against the real schema: coverage both ways, nullability, column lengths, generated columns and foreign keys. Export one without reading any rows:",
    tr: "Politikayı gerçek şemaya karşı denetlemek için bir katalog açın: iki yönlü kapsam, NULL kısıtları, kolon uzunlukları, üretilen kolonlar ve yabancı anahtarlar. Katalog hiçbir satır okunmadan çıkarılır:",
  },
  plan_add_rules: { en: "Add rules to check them against the catalog.", tr: "Katalogla denetlemek için kural ekleyin." },
  blocking: {
    en: n => `${n} blocking ${n === 1 ? "issue" : "issues"}; cloak stream --catalog and server jobs would refuse to start`,
    tr: n => `${n} engelleyici sorun; cloak stream --catalog ve sunucu işi başlamaz`,
  },
  ready: { en: (a, b) => `Ready: ${a} tables and ${b} columns covered`, tr: (a, b) => `Hazır: ${a} tablo ve ${b} kolon kapsanıyor` },

  // Risk.
  risk_hint: {
    en: "Risk is measured on the masked preview. Open data and add rules to see which kept columns can link staging rows back to real records, and how many rows are rare enough to single one out.",
    tr: "Risk maskeli önizleme üzerinde ölçülür. Hangi aktarılan kolonların staging satırlarını gerçek kayıtlara geri bağlayabileceğini ve kaç satırın tek başına ayırt edilebilecek kadar seyrek olduğunu görmek için veri açıp kural ekleyin.",
  },
  findings: { en: (n, k) => `${n} ${n === 1 ? "finding" : "findings"} at k = ${k}`, tr: (n, k) => `k = ${k} için ${n} bulgu` },
  no_findings: { en: k => `No findings at k = ${k}`, tr: k => `k = ${k} için bulgu yok` },
  sev_high: { en: "high", tr: "yüksek" },
  sev_medium: { en: "medium", tr: "orta" },
  sev_low: { en: "low", tr: "düşük" },
  sev_info: { en: "info", tr: "bilgi" },
  smallest_group: { en: "smallest group", tr: "en küçük grup" },
  below_k: { en: "rows below k", tr: "k altındaki satır" },
  unique_rows: { en: "unique rows", tr: "tekil satır" },
  groups: { en: "groups", tr: "grup" },
  rows_label: { en: "rows", tr: "satır" },
  grouped_by: { en: (q, s) => `Grouped by ${q} (${s}).`, tr: (q, s) => `Gruplama: ${q} (${s === "policy" ? "politikadan" : s}).` },
  no_qi: {
    en: "No quasi-identifiers in this table: mark kept columns as quasi-id in the rules to group by them.",
    tr: "Bu tabloda yarı-tanımlayıcı yok: gruplamak için kurallarda aktarılan kolonları yarı-tanımlayıcı olarak işaretleyin.",
  },
  distinct: { en: p => `${p}% distinct`, tr: p => `%${p} tekil` },
  distinct_note: {
    en: "Kept columns are shown by how distinct their values are. A kept column that is almost unique per row is a linkage key: whoever can read production can join on it. Values are hashed, never stored.",
    tr: "Aynen aktarılan kolonlar değerlerinin ne kadar tekil olduğuna göre gösterilir. Neredeyse her satırda tekil olan bir kolon bağlantı anahtarıdır: üretimi okuyabilen biri onun üzerinden birleştirme yapabilir. Değerler özetlenir, saklanmaz.",
  },
  f_linkage: {
    en: (col, pct) => `${col} is copied unchanged and ${pct}% of its values are distinct. Anyone who can read production can link staging rows back to real records through it. Mask it (scramble, keyed hash) or accept the risk knowingly.`,
    tr: (col, pct) => `${col} aynen aktarılıyor ve değerlerinin %${pct} kadarı tekil. Üretim verisine erişebilen biri staging satırlarını bu kolon üzerinden gerçek kayıtlara geri bağlayabilir. Kolonu maskeleyin (kod karıştır, anahtarlı özet) ya da riski bilerek kabul edin.`,
  },
  f_below_k: {
    en: (rows, total, share, qi, k, unique) => `${rows} of ${total} rows (${share}%) sit in groups smaller than ${k} on their quasi-identifiers (${qi}); ${unique} rows are entirely unique. Generalise one of these columns (round, pick from list) or mask it.`,
    tr: (rows, total, share, qi, k, unique) => `${rows} / ${total} satır (%${share}), yarı-tanımlayıcıları (${qi}) aynı olan ${k} satırdan küçük gruplarda; ${unique} satır tamamen tekil. Bu kolonlardan birini genelleştirin (yuvarla, listeden seç) ya da maskeleyin.`,
  },
  f_saturated: { en: "The distinct-value limit was reached; the figures are lower bounds.", tr: "Tekil değer sınırına ulaşıldı; sayılar alt sınırdır." },

  // Verify.
  sig_trusted: { en: "Signature valid, signed by the key you supplied", tr: "İmza geçerli; verdiğiniz anahtarla imzalanmış" },
  sig_embedded: {
    en: "Signature valid against the key inside the report. Add the public key to check who signed it.",
    tr: "İmza raporun içindeki anahtara göre geçerli. Kimin imzaladığını doğrulamak için açık anahtarı da ekleyin.",
  },
  v_status: { en: "status", tr: "durum" },
  v_started: { en: "started", tr: "başladı" },
  v_finished: { en: "finished", tr: "bitti" },
  v_input: { en: "input", tr: "girdi" },
  v_key: { en: "key", tr: "anahtar" },
  v_rows: { en: "rows", tr: "satır" },
  v_tables: { en: "tables", tr: "tablo" },
  v_policy: { en: "policy sha256", tr: "politika sha256" },
  v_catalog: { en: "catalog sha256", tr: "katalog sha256" },
  v_output: { en: "output", tr: "çıktı" },
  v_risk: { en: "risk findings", tr: "risk bulguları" },
  none: { en: "none", tr: "yok" },
  not_measured: { en: "not measured", tr: "ölçülmedi" },
  committed: { en: "committed", tr: "tamamlandı (COMMIT)" },
  ephemeral: { en: "ephemeral", tr: "geçici" },
  fingerprint: { en: f => ` (fingerprint ${f})`, tr: f => ` (parmak izi ${f})` },
  bytes: { en: (b, h) => `${b} bytes, blake3 ${h}`, tr: (b, h) => `${b} bayt, blake3 ${h}` },
  catalog_error: { en: m => `Catalog: ${m}`, tr: m => `Katalog: ${m}` },
};

export const ISSUES = {
  uncovered_table: { en: "This table has no rules. Add it to the policy or the run stops at its COPY block.", tr: "Bu tablo politikada yok. Eklenmezse çalıştırma bu tablonun COPY bloğunda durur." },
  uncovered_column: { en: "This column has no rule. Every column needs one.", tr: "Bu kolon için kural seçilmedi. Her kolonun bir kuralı olmalı." },
  stale_table: { en: "The policy names a table that is not in the catalog.", tr: "Politikadaki tablo katalogda yok." },
  stale_column: { en: "The policy names a column that is not in the catalog.", tr: "Politikadaki kolon katalogda yok." },
  generated_column_requires_default: { en: "Generated or identity column: choose “Use column default”.", tr: "Üretilen (generated/identity) kolon: “Kolon varsayılanı” seçilmeli." },
  null_on_required_column: { en: "The column is NOT NULL, so it cannot be set to NULL.", tr: "Kolon NOT NULL; NULL yapılamaz." },
  default_requires_column_default: { en: "The column has no DEFAULT and is NOT NULL.", tr: "Kolonun DEFAULT değeri yok ve NOT NULL." },
  token_requires_text_capacity_64: { en: "A hash needs a text column with room for 64 characters.", tr: "Özet 64 karakter; kolon metin olmalı ve en az 64 karakter almalı." },
  redact_requires_text_capacity_10: { en: "Redaction needs a text column with room for [redacted].", tr: "Karartma için kolon en az 10 karakterlik metin olmalı." },
  constant_exceeds_text_capacity: { en: "The constant is longer than the column allows.", tr: "Sabit değer kolon uzunluğunu aşıyor." },
  numeric_rule_on_non_numeric_column: { en: "A numeric rule on a column that is not numeric.", tr: "Sayısal kural sayısal olmayan bir kolona verildi." },
  date_rule_on_non_date_column: { en: "A date shift on a column that is not a date or timestamp.", tr: "Tarih kaydırma tarih/zaman olmayan bir kolona verildi." },
  digits_requires_text_column: { en: "Digit permutation needs a text column.", tr: "Rakam permütasyonu metin kolon ister." },
  scramble_requires_text_column: { en: "Scrambling needs a text column.", tr: "Kod karıştırma metin kolon ister." },
  fake_requires_text_column: { en: "Fake values need a text column.", tr: "Sahte değer metin kolon ister." },
  fake_may_exceed_text_capacity: { en: "The longest fake value would not fit this column's length.", tr: "Üretilecek en uzun değer kolon uzunluğunu aşabilir." },
  categorical_value_exceeds_text_capacity: { en: "A list value is longer than the column allows.", tr: "Listedeki bir değer kolon uzunluğunu aşıyor." },
  foreign_key_rule_mismatch: { en: "Both sides of this foreign key need the same rule and domain, or joins break.", tr: "Yabancı anahtarın iki ucu aynı kuralı ve alan adını kullanmalı; yoksa JOIN'ler bozulur." },
};

export const issueText = code => ISSUES[code]?.[lang] ?? code;
