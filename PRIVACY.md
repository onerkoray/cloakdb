# Privacy notice and disclaimer

> Türkçe metin aşağıdadır: [Gizlilik, aydınlatma ve sorumluluk reddi](#gizlilik-aydınlatma-ve-sorumluluk-reddi).

Last updated: 29 November 2026.

This text covers the CloakDB project: the source repository, the Studio at
cloakdb.korayoner.dev and the contact address. It is written with regard to
the Turkish Personal Data Protection Law No. 6698 (KVKK) and, to the extent it
applies, the EU General Data Protection Regulation (GDPR). It is not legal
advice.

## 1. Disclaimer

- CloakDB and the Studio are provided free of charge, **"as is" and without
  warranties or conditions of any kind**, as set out in sections 7 and 8 of the
  [Apache License 2.0](LICENSE). No warranty is given that masked output is
  anonymous, that its use complies with any law, that the software is free of
  errors, or that the Studio is available.
- Whether, how and on which data to use CloakDB is decided by its users. Users
  are solely responsible for those decisions, for the data they process, and
  for their own legal obligations, including any assessment of anonymisation.
- Descriptions of how the software works describe its design; they are not
  guarantees.
- To the fullest extent permitted by applicable law, the publisher and
  contributors are not liable for any direct or indirect loss arising from the
  use of, or inability to use, the software, the Studio or this text. Nothing
  here excludes liability that cannot be excluded by law.

## 2. The Studio

The Studio is designed to work entirely in your browser: files you open are
read and processed in the page's memory by the WebAssembly engine, which has no
network access, and the page's Content Security Policy is set to allow no
connection to other sites. The publisher does not receive those files and does
not process personal data through the Studio. Only your language choice is
kept on your device (browser storage, key `cloakdb-studio-lang`); there are no
cookies, analytics or third-party resources. The page is hosted on GitHub
Pages; GitHub processes connection data such as IP addresses as an independent
controller under the
[GitHub Privacy Statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement).
If you open real personal data in the Studio, you do so on your own
responsibility; synthetic data is recommended.

## 3. The server and the CLI

`cloak serve` and `cloak stream` run on the user's own infrastructure and are
designed to send nothing to the project or to third parties. The project has no
access to them or to the data they process. Whoever runs them on personal data
is the data controller for that processing under KVKK and the GDPR. Masked
output may still be personal data; the risk report is an aid, not a
determination of anonymity.

## 4. Sample data

The sample database under `examples/`, the screenshots and the values shown in
the Studio are fictitious. Generated company names are assembled from
dictionaries of place names, sectors and company forms and may coincide with
the name of a real business. Any such coincidence is accidental, unintended
and implies nothing about that business.

## 5. Correspondence (KVKK art. 10 notice)

The only personal data the publisher processes in connection with the project
is what you choose to send.

| | |
|---|---|
| **Controller** | Koray Öner, iletisim@korayoner.dev |
| **Data** | name or handle, email address, the content of your message and attachments |
| **Purpose** | reading and, where appropriate, answering your message, including security reports |
| **Legal basis** | KVKK art. 5(2)(f) and GDPR art. 6(1)(f) (legitimate interest) |
| **Method** | electronically, when you choose to write |
| **Recipients** | the email forwarding and mailbox providers that carry and store the message (processors), and GitHub for reports made on GitHub |
| **Transfer abroad** | these providers operate outside Türkiye; transfer takes place within KVKK art. 9 |
| **Retention** | as long as necessary for the purpose and any applicable statutory period |

Do not send real personal data in reports.

## 6. Rights

You may exercise your rights under KVKK art. 11 and, where it applies, GDPR
arts. 15–22 by writing to iletisim@korayoner.dev. Requests are handled within
the period set by KVKK art. 13. You may complain to the Personal Data
Protection Board (Kişisel Verileri Koruma Kurulu) under KVKK art. 14 or, under
the GDPR, to a competent supervisory authority.

## 7. Changes

This text may be changed at any time; the version in this file applies, and its
history is the record of changes.

---

# Gizlilik, aydınlatma ve sorumluluk reddi

Son güncelleme: 29 Kasım 2026.

Bu metin CloakDB projesini kapsar: kaynak kod deposu, cloakdb.korayoner.dev
adresindeki Studio ve iletişim adresi. 6698 sayılı Kişisel Verilerin Korunması
Kanunu (KVKK) ve uygulandığı ölçüde Avrupa Birliği Genel Veri Koruma Tüzüğü
(GDPR) gözetilerek hazırlanmıştır. Hukuki görüş değildir.

## 1. Sorumluluk reddi

- CloakDB ve Studio ücretsiz olarak, [Apache Lisansı 2.0](LICENSE)'ın 7. ve 8.
  maddelerinde belirtildiği üzere **"olduğu gibi" ve hiçbir garanti ya da
  koşul olmaksızın** sunulur. Maskeli çıktının anonim olduğuna, kullanımının
  herhangi bir mevzuata uygun olduğuna, yazılımın hatasız olduğuna ya da
  Studio'nun erişilebilir olacağına dair hiçbir güvence verilmez.
- CloakDB'nin kullanılıp kullanılmayacağına, nasıl ve hangi veri üzerinde
  kullanılacağına kullanıcılar karar verir. Bu kararlardan, işledikleri
  veriden ve anonimleştirme değerlendirmesi dâhil kendi hukuki
  yükümlülüklerinden yalnızca kullanıcılar sorumludur.
- Yazılımın işleyişine ilişkin açıklamalar tasarımı anlatır; güvence niteliği
  taşımaz.
- Yürürlükteki hukukun izin verdiği en geniş ölçüde, yayımlayan ve katkı
  verenler; yazılımın, Studio'nun ya da bu metnin kullanılmasından veya
  kullanılamamasından doğan doğrudan ya da dolaylı hiçbir zarardan sorumlu
  değildir. Bu metin, kanunen kaldırılamayan sorumluluğu kaldırmaz.

## 2. Studio

Studio tamamen tarayıcınızda çalışacak biçimde tasarlanmıştır: açtığınız
dosyalar, ağ erişimi olmayan WebAssembly motoruyla sayfanın belleğinde okunur
ve işlenir; sayfanın içerik güvenliği politikası başka sitelere bağlantıya
izin vermeyecek şekilde ayarlanmıştır. Yayımlayan taraf bu dosyaları almaz ve
Studio aracılığıyla kişisel veri işlemez. Cihazınızda yalnızca dil tercihiniz
tutulur (tarayıcı deposu, `cloakdb-studio-lang` anahtarı); çerez, analitik ya
da üçüncü taraf kaynak yoktur. Sayfa GitHub Pages üzerinde barındırılır;
GitHub, IP adresi gibi bağlantı verilerini bağımsız veri sorumlusu olarak
[GitHub Gizlilik Bildirimi](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement)
uyarınca işler. Studio'da gerçek kişisel veri açmanız kendi sorumluluğunuzdadır;
sentetik veri kullanmanız önerilir.

## 3. Sunucu ve CLI

`cloak serve` ve `cloak stream` kullanıcının kendi altyapısında çalışır ve
projeye ya da üçüncü kişilere hiçbir şey göndermeyecek biçimde tasarlanmıştır.
Projenin bunlara ya da işledikleri veriye erişimi yoktur. Bunları kişisel veri
üzerinde çalıştıran kişi, KVKK ve GDPR bakımından o işlemenin veri
sorumlusudur. Maskeli çıktı hâlâ kişisel veri olabilir; risk raporu bir
yardımcıdır, anonimlik tespiti değildir.

## 4. Örnek veri

`examples/` altındaki örnek veritabanı, ekran görüntüleri ve Studio'da
gösterilen değerler hayalîdir. Üretilen şirket unvanları yer adı, sektör ve
şirket türü sözlüklerinden birleştirilir ve gerçek bir işletmenin adıyla
çakışabilir. Böyle bir çakışma tesadüfidir, kasıt taşımaz ve o işletme
hakkında hiçbir anlam ifade etmez.

## 5. Yazışmalar (KVKK m. 10 aydınlatma)

Yayımlayan tarafın proje kapsamında işlediği kişisel veri, yalnızca
göndermeyi seçtiğiniz veridir.

| | |
|---|---|
| **Veri sorumlusu** | Koray Öner, iletisim@korayoner.dev |
| **Veriler** | ad ya da kullanıcı adı, e-posta adresi, mesajınızın ve eklerinizin içeriği |
| **Amaç** | güvenlik bildirimleri dâhil mesajınızın okunması ve gerektiğinde yanıtlanması |
| **Hukuki sebep** | KVKK m. 5/2-f ve GDPR m. 6/1-f (meşru menfaat) |
| **Toplama yöntemi** | yazmayı seçtiğinizde, elektronik ortamda |
| **Alıcılar** | mesajı ileten ve saklayan e-posta yönlendirme ve posta kutusu sağlayıcıları (veri işleyen); GitHub üzerinden yapılan bildirimlerde GitHub |
| **Yurt dışına aktarım** | bu sağlayıcılar Türkiye dışında hizmet verir; aktarım KVKK m. 9 çerçevesinde gerçekleşir |
| **Saklama süresi** | amacın gerektirdiği ve mevzuatta öngörülen süre boyunca |

Bildirimlerde gerçek kişisel veri göndermeyin.

## 6. Haklar

KVKK m. 11 ve uygulandığı ölçüde GDPR m. 15–22 kapsamındaki haklarınızı
iletisim@korayoner.dev adresine yazarak kullanabilirsiniz. Başvurular KVKK
m. 13'te öngörülen süre içinde sonuçlandırılır. KVKK m. 14 uyarınca Kişisel
Verileri Koruma Kurulu'na, GDPR kapsamında ise yetkili denetim makamına
şikâyette bulunabilirsiniz.

## 7. Değişiklikler

Bu metin her zaman değiştirilebilir; bu dosyadaki sürüm geçerlidir ve dosyanın
geçmişi değişikliklerin kaydıdır.
