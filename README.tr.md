# CloakDB

[![CI](https://github.com/onerkoray/cloakdb/actions/workflows/ci.yml/badge.svg)](https://github.com/onerkoray/cloakdb/actions/workflows/ci.yml)
[![cloakdb on crates.io](https://img.shields.io/crates/v/cloakdb)](https://crates.io/crates/cloakdb)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange)
![PostgreSQL · MySQL · MariaDB · SQL Server](https://img.shields.io/badge/db-PostgreSQL%20%7C%20MySQL%20%7C%20MariaDB%20%7C%20SQL%20Server-336791)

**PostgreSQL, MySQL, MariaDB ve SQL Server için açık kaynak test verisi platformu.** Üretim veritabanını
staging, geliştirme ya da iş ortağı ortamına kopyalar. Hassas değerlerin
hepsi değiştirilir. Yabancı anahtarlar bozulmaz, formatlar geçerli kalır.
İsterseniz alt küme alınır, yeniden tanımlama riski ölçülür ve yapılan iş
imzalı olarak kayda geçer. Kendi sunucunuzda çalışır, tek bir 15 MB dosyadır,
internet bağlantısı gerektirmez. Kullanıcılar rollerle çalışır; bir işteki her
değişiklik, başka biri onaylamadan çalıştırılamaz.

Model olarak [Neosync](https://github.com/nucleuscloud/neosync)'i izler:
bağlantılar → işler → çalıştırmalar, kolon dönüştürücüleri ve yabancı
anahtarlar boyunca alt küme. Neosync'in deposu Ağustos 2025'te arşivlendi.
CloakDB bu modeli ticari ve operasyonel veriye uyarlar:

- Tutarlar ondalık aritmetikle hesaplanır; kuruş kaybı olmaz.
- Varlık anahtarlı dönüşümler marjları ve teslim sürelerini birebir korur.
- Kod karıştırma birebirdir (bijektif); birincil anahtarlar benzersiz kalır.

Sunucu ve Studio arayüzleri Türkçe ve İngilizce kullanılabilir. Üst çubuktan dili ve temayı seçebilirsiniz. Tarayıcı tercihlerinizi hatırlar. Yazı tipleri ve arayüz dosyaları sunucu paketine dahildir.

Sunucu ekran görüntülerinde örnek veriler kullanıldı.

<p align="center"><img src="docs/img/run.png" alt="Tamamlanmış bir çalıştırma: tablo başına satır, yabancı anahtarları izleyen alt küme koşulu, yeniden tanımlama bulguları ve imzalı sonuç" width="900"></p>

| İşler | Kolon kuralları | Dönüştürücüler |
|---|---|---|
| ![İş listesi](docs/img/jobs.png) | ![Kolon bazında maskeleme kuralları](docs/img/job.png) | ![Dönüştürücü kataloğu](docs/img/transformers.png) |

**Kural motorunu kurulumsuz, tarayıcıda deneyin:** [cloakdb.korayoner.dev](https://cloakdb.korayoner.dev/)
(Studio: aynı Rust motoru WebAssembly'ye derlenmiş hâlde; veri sayfadan çıkmaz. Tarayıcı dili Türkçeyse Türkçe açılır, sağ üstteki EN/TR ile değiştirilir).

## Komut satırı kurulumu

Rust 1.89 veya daha yeni bir sürümle komut satırı aracını ve yerleşik web sunucusunu [crates.io](https://crates.io/crates/cloakdb) üzerinden kurabilirsiniz.

```sh
cargo install --locked cloakdb --version 0.8.1
cloak --version
```

## Denemek için

```sh
docker compose -p cloakdb -f examples/compose.yml --profile app up --build
```

Ardından http://localhost:7171 adresini açın ve demo kullanıcılarından biriyle
girin. Parola her kullanıcı için `demo-parola-<ad>`:

- `yonetici`: yönetici (kullanıcılar, bağlantılar, ayarlar)
- `gelistirici`: geliştirici (iş oluşturur, çalıştırır)
- `onaylayici`: onaylayıcı (iş sürümlerini onaylar)

1. **Bağlantılar** sayfasında iki bağlantı ekleyin:
   - `postgres://postgres:synthetic-demo-only@postgres:5432/tedarik`
   - `postgres://postgres:synthetic-demo-only@postgres:5432/tedarik_staging`
2. **İşler → Yeni iş** ile bir iş oluşturun.
3. **Şemadan taslak oluştur** ile kuralları çıkarın, gözden geçirin ve çalıştırın.

### Tarayıcı Studio'su

Studio, politikaları sunucu olmadan tarayıcıda yazıp denetler: katalog, politika ve COPY ya da `pg_dump` dosyası açılır; her maskeli değer kaynağının yanında, şemaya karşı plan, yeniden tanımlama riski ve imzalı sonucun doğrulaması görünür. [cloakdb.korayoner.dev](https://cloakdb.korayoner.dev/) adresinde yayındadır. Eklentiler yalnızca sunucuda ve CLI'da çalışır.

Yerelde çalıştırmak için modülü `cargo studio` ile derleyin.
Windows'ta `cargo studio` için Visual Studio C++ Build Tools (MSVC bağlayıcısı) gerekir.
Kurmak istemiyorsanız WASM dosyasını Docker içinde derleyin:

```powershell
docker run --rm -v "${PWD}:/code" -w /code rust:1-bookworm sh -c "rustup target add wasm32-unknown-unknown && CARGO_TARGET_DIR=/tmp/t cargo studio --locked && mkdir -p ui/pkg && cp /tmp/t/wasm32-unknown-unknown/wasm/cloak_wasm.wasm ui/pkg/"
python -m http.server 8000   # ardından http://localhost:8000/ui/
```

## Bir çalıştırmada ne olur?

- **Tutarlılık:** Kaynak, salt okunur tek bir anlık görüntüden okunur. Tablolar birbiriyle tutarlıdır; alt küme koşulu yazma yapamaz.
- **Atomiklik:** Hedef tek bir transaction'da yazılır. Bir tablo başarısız olursa, yabancı anahtar ihlali çıkarsa ya da risk kapısı tetiklenirse her şey geri alınır.
- **Bütünlüklü alt küme:** `purchase_orders`'a verilen tarih filtresi sipariş kalemlerine kendiliğinden taşınır. Yabancı anahtar ağacı boyunca aşağı iner.
- **Kanıt:** Sonuç Ed25519 ile imzalanır. Politika özeti, şema özeti, çıktı özeti, satır sayıları ve risk bulguları içerir; veri içermez.
- **Yazmadan önce kontrol:** Kurallar kaynak şemaya, hedef şema da yazılacak kolonlara göre denetlenir. Hedefte eksik tablo ya da kolon, farklı tip, daha kısa uzunluk veya hiçbir şeyin doldurmadığı NOT NULL kolon varsa çalıştırma başlamadan durur.

## Kullanıcılar, roller ve onay

Herkes kullanıcı adı ve parolayla girer. Parolalar Argon2id ile saklanır;
oturum çerezi `HttpOnly` ve `SameSite=Strict`'tir, 12 saat sonra biter ve
sunucuda yalnızca özeti tutulur. Aynı kullanıcı adıyla beş hatalı denemeden
sonra giriş 15 dakika kapanır.

| Rol | Yapabildikleri |
| --- | --- |
| Yönetici | Her şey: kullanıcılar, bağlantılar, ayarlar, işler, onay |
| Geliştirici | İş oluşturur, düzenler, planlar ve çalıştırır; bağlantıları test eder |
| Onaylayıcı | İş sürümlerini onaylar ya da reddeder; değiştiremez, çalıştıramaz |
| İzleyici | Her şeyi görür, hiçbir şeyi değiştiremez |

Hangi isteğin hangi rolü gerektirdiği sunucuda tek bir tabloda tanımlıdır;
tabloda olmayan her istek yönetici ister. İlk yönetici, sunucu ilk açıldığında
konsola yazılan tek kullanımlık kurulum koduyla tarayıcıdan ya da
`cloak user add --role admin` komutuyla oluşturulur.

**Değişiklik onayı.** **Ayarlar → Değişiklik onayı** açıkken bir iş, elle ya
da zamanlanmış olarak, yalnızca güncel sürümü onaylıysa çalışır. Kaynak,
hedef, şema, politika ya da seçeneklerdeki her değişiklik yeni onay ister;
zamanlama değişikliği istemez. Onaylayıcı, onaylı sürümden bu yana neyin
değiştiğini (politika için satır satır fark) görür ve kendi yaptığı
değişikliği onaylayamaz. Onaylar, retler ve ret gerekçeleri denetim kaydına
yazılır.

## MySQL ve MariaDB

Bağlantı dizesi `mysql://kullanici:parola@sunucu:3306/veritabani` (ya da
`mariadb://`) olabilir. Bir iş aynı türden iki bağlantı arasında çalışır.
Kaynak tek bir tutarlı anlık görüntüden okunur; hedef tek transaction'da
çok satırlı `INSERT`'lerle yazılır. MySQL'de `TRUNCATE` transaction'ı
kapattığı için boşaltma `DELETE` ile, önce alt tablolardan yapılır. Veritabanı
her bağlantının kendi dizesinden gelir; kaynak `erp`, hedef `erp_test`
olabilir. Katalog, alt küme, hedef kontrolü, şema değişikliği, risk, onay ve
rapor PostgreSQL'deki gibi çalışır.

TLS için `sslmode=disable` (varsayılan), `require` ya da `verify-full`
kullanılır; ikisi de zinciri ve sunucu adını doğrular. `prefer` ve
`verify-ca` sürücü bunları güvenle yapamadığı için kabul edilmez. MySQL'in
kendi ürettiği sunucu sertifikaları hiçbir sunucu adı içermez; `verify-full`
için adı içeren bir sertifika gerekir. İkili (binary) kolonlar için `set_null`
ya da `default` kullanılmalıdır. Örnek şema, veri üretici ve uçtan uca test
`examples/tedarik/mysql/` altındadır.

## SQL Server

Bağlantı dizesi `sqlserver://kullanici:parola@sunucu:1433/veritabani` olabilir
(SQL Server kimlik doğrulaması). SQL Server'da gerçek şemalar vardır; işin
şeması (ör. `dbo`) okunur ve yazılır. Kaynak tek bir `SNAPSHOT` transaction'ında
okunur; kaynak veritabanında `ALTER DATABASE … SET ALLOW_SNAPSHOT_ISOLATION ON`
gerekir. Açık değilse çalıştırma, üretim tablolarına kilit koymak yerine durur.
Identity ve hesaplanan kolonlar için `default` kuralı kullanılmalıdır. TLS:
`disable` (varsayılan), `require`, `verify-full`. SQL Server'ın kendi ürettiği
sertifika X.509 v1'dir ve doğrulanamaz; v3 bir sertifika kurulmalıdır.

## Şemadan sentetik veri

Kaynağı olmayan boş bir ortam da doldurulabilir: **İş türü → Şemadan sentetik
veri üret**. Yalnızca hedefin kataloğu okunur; politikadaki her tablo istenen
sayıda satırla (varsayılan 1.000, en fazla 1.000.000), üst tablolardan
başlayarak tek transaction'da doldurulur. Birincil anahtarlar sıralı ve
benzersizdir (`SUP-000001`), yabancı anahtarlar üst tabloda az önce üretilen
değerlerden seçilir. Kolonun kuralı değeri söylüyorsa (`default`, `set_null`,
`constant`, `categorical`, `fake`) o kullanılır; diğer kolonlar tiplerine ve
uzunluklarına uygun değer alır. Birincil anahtar dışındaki benzersizlik ve
CHECK kısıtları katalogda yoktur; bu kolonlara `categorical` ya da `constant`
kuralı verin.

## Maskeli önizleme

İş sayfası, bir tablonun kaynaktaki en fazla 50 satırını (isteğe bağlı bir
koşulla) kaydedilmiş politikadan geçmiş hâliyle gösterir. Satırlar,
çalıştırmanın kullandığı salt okunur anlık görüntüden okunur ve tek seferlik
bir anahtarla maskelenir; maskelenmemiş değer tarayıcıya hiç gönderilmez.
Geliştirici, onaylayıcı ve yöneticiler kullanabilir; her önizleme denetim
kaydına yazılır.

## Eklentiler

Özel bir dönüştürücü, hiçbir şey içe aktarmayan bir WebAssembly modülüdür:
dosyaya, ağa, saate ya da rastgeleliğe erişemez; çıktısı yalnızca değere ve
motorun her çalıştırma ve alan adı için türettiği anahtara bağlıdır. Her değer
yakıt ve 32 MiB bellek sınırıyla çalışır; takılan, sonsuz döngüye giren ya da
geçersiz çıktı veren eklenti satırı durdurur. Politika modülü SHA-256 ile
sabitler; aynı adla farklı bir modül çalışmaz.

```sh
cloak plugin add --data-dir cloak-data examples/plugins/digit_shift.wat
```

Sunucu açılışta `cloak-data/plugins/*.wasm` dosyalarını yükler ve
dönüştürücüler arasında listeler.

## Gözetimsiz çalıştırma

**Şema değişiklikleri.** Sunucu, başarılı her çalıştırmadan sonra kaynak şemanın o anki hâlini saklar. Sonraki plan ve çalıştırma, o zamandan beri eklenen ya da kaldırılan tabloları ve kolonları, tip, NULL, DEFAULT ve yabancı anahtar değişikliklerini listeler. Yeni bir kolon hiçbir zaman sessizce kopyalanmaz: kuralı olmadığı için biri dönüştürücü seçene kadar çalıştırma durur. **Politikayı şemaya uyarla** düğmesi yeni kolonlara taslak kural ekler, kaldırılan kolonların kurallarını siler, mevcut kurallara dokunmaz.

**Zamanlama.** Bir işe beş alanlı bir cron ifadesi verilebilir (`30 2 * * 1-5`: hafta içi 02:30). Saatler `--utc-offset` ile okunur; varsayılan `+03:00`. Önceki çalıştırma sürerken yenisinin zamanı gelirse o dakika atlanır ve denetim kaydına yazılır. Sunucu kapalıyken kaçan çalıştırmalar sonradan yapılmaz.

**Maskeleme raporu.** Başarılı her çalıştırma, değişiklik kayıtlarına ve denetim dosyalarına eklenebilecek tek parça bir HTML belge olarak indirilebilir. Belgede uç noktalar, tablolar ve satır sayıları, alt küme koşulları, her kolonun kuralı ve sayıları, risk bulguları, şema değişiklikleri ve özetler bulunur. Sunucu, belgeyi üretmeden önce Ed25519 imzasını doğrular ve sonucu en üste yazar. Belge satır değeri içermez.

**TLS.** Bağlantı dizeleri libpq'nun `sslmode` ve `sslrootcert` seçeneklerini kabul eder. TLS kullanıldığında sunucu sertifikası her zaman doğrulanır; libpq'nun doğrulama yapmadığı `prefer` ve `require` dahil.

| `sslmode` | TLS | Doğrulama |
| --- | --- | --- |
| `disable` | hiç | yok |
| `prefer` (varsayılan) | sunucu sunarsa | zincir ve sunucu adı |
| `require`, `verify-full` | her zaman | zincir ve sunucu adı |
| `verify-ca` | her zaman | yalnızca zincir |

Güvenilen kökler işletim sisteminden, sunucudaki `sslrootcert=/yol/ca.pem` dosyasından ya da bağlantıya yapıştırılan CA sertifikasından gelir (bağlantı dizesiyle birlikte şifreli saklanır). Kendinden imzalı bir sunucu sertifikası, örneğin Debian ve Ubuntu paketlerinin varsayılan olarak açtığı snakeoil sertifikası, kendisi CA olarak yapıştırılabilir. İstemci sertifikası henüz desteklenmiyor.

## Dönüştürücüler

| Ad | Ne yapar |
| --- | --- |
| Aynen aktar | Değeri değiştirmez. |
| NULL yap / Karart / Sabit değer | Değeri siler. |
| Kolon varsayılanı | Kolonu yüklemeye dahil etmez; hedefteki DEFAULT geçerli olur. |
| Anahtarlı özet | 64 karakterlik özet üretir. |
| Kod karıştır | Harfi harfle, rakamı rakamla değiştirir; `SUP-` gibi önekler kalır. Birebirdir. |
| Rakam permütasyonu | NIST FF1 ile. |
| Sayısal gürültü | Tutarı anahtarlı bir oranla değiştirir. Anahtar kolon verilirse aynı varlığın tüm değerleri aynı oranla değişir. |
| Yuvarla | Tutarı adıma göre genelleştirir. |
| Tarih kaydır | Tarihi ±N gün kaydırır. Anahtar kolon verilirse aynı kaydın tüm tarihleri birlikte kayar. |
| Sahte şirket unvanı / Dolgu metin / Listeden seç | Sözlükten ya da listeden tutarlı değer üretir. |

## Yeniden tanımlama riski

Risk, çalıştırma sırasında maskelenmiş çıktı üzerinden ölçülür:

- **Bağlantı anahtarları:** Aynen aktarılan ama neredeyse her satırda tekil olan kolonlar. Bu kolonlar staging satırlarını gerçek kayıtlara geri bağlamaya yeter.
- **k-anonimlik:** Yarı-tanımlayıcılara göre gruplanan satırlarda k'dan küçük gruplar.

İşte **risk kapısı** açıksa ve eşik aşılırsa hiçbir şey yazılmaz.

## Sınırlar

Doğrudan tanımlayıcıları maskelemek KVKK anlamında anonimleştirme için tek başına yeterli değildir. Risk raporu kalan riski ölçer, ortadan kaldırmaz. Üretilen değerler geçerli formattadır ve başka bir yerdeki gerçek bir değerle tesadüfen aynı olabilir. Bu yüzden staging verisi dışarıya yayımlanmamalıdır.

CloakDB olduğu gibi ve garantisiz sunulur (Apache-2.0, madde 7 ve 8; bkz. [PRIVACY.md](PRIVACY.md#gizlilik-aydınlatma-ve-sorumluluk-reddi)). Nasıl kullanıldığından ve hukuki değerlendirmeden kullanıcı sorumludur.

## Belgeler

- [README.md](README.md): CLI, güvenlik modeli, performans ve yol haritası (İngilizce)
- [PRIVACY.md](PRIVACY.md#gizlilik-aydınlatma-ve-sorumluluk-reddi): gizlilik, aydınlatma ve sorumluluk reddi (garanti yok, kullanıcı sorumluluğu; KVKK ve GDPR), Türkçe ve İngilizce
- [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md)

## Lisans

Apache-2.0
