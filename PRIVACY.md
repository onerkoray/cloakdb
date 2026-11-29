# Privacy notice

> Türkçe metin aşağıdadır: [Gizlilik ve aydınlatma metni](#gizlilik-ve-aydınlatma-metni).

Last updated: 29 November 2026.

This notice covers the CloakDB project: the source repository, the Studio at
cloakdb.korayoner.dev and the contact address. It is written for both the
Turkish Personal Data Protection Law No. 6698 (KVKK) and, where it applies, the
EU General Data Protection Regulation (GDPR).

## 1. Who is responsible

Koray Öner, publisher of CloakDB, is the data controller for the processing
described in section 4. Contact: iletisim@korayoner.dev.

## 2. The Studio processes no personal data

- **Files you open** (catalogs, policies, data files, reports) are read by your
  browser and processed in the page's memory by the WebAssembly engine. They are
  not uploaded, stored or sent anywhere: the engine has no imports, and the
  page's Content Security Policy allows no connection to other sites. Closing
  the tab discards them.
- **On your device** only the language choice is kept, in browser storage under
  `cloakdb-studio-lang`. It is strictly necessary for the setting you chose and
  is not used to identify you. There are no cookies, analytics or third-party
  resources.
- **Hosting** is GitHub Pages. GitHub processes connection data such as IP
  addresses to deliver the page, as an independent controller under the
  [GitHub Privacy Statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement).
  The publisher receives no visitor logs.

## 3. The server and the CLI: you are the controller

`cloak serve` and `cloak stream` run on your infrastructure and send nothing to
the project or anyone else; there is no telemetry and no update check. When you
run them on personal data, you or your organisation are the data controller
under KVKK and the GDPR. Masked output is generally pseudonymised, not
anonymous: combinations of kept columns can still single out a record. The risk
report measures that; it does not make the output anonymous by itself. Do not
publish staging data.

## 4. When you write to us

If you email iletisim@korayoner.dev or send a private security report through
GitHub, the publisher processes:

| | |
|---|---|
| **Data** | your name or handle, email address, the message and anything you attach |
| **Purpose** | answering you, handling security reports and removal requests, keeping a record of the correspondence |
| **Legal basis** | KVKK art. 5(2)(f) and GDPR art. 6(1)(f): legitimate interest in answering and in keeping the software safe; KVKK art. 5(2)(e) and GDPR art. 6(1)(c) where a record must be kept to establish or defend a legal claim |
| **Method** | collected electronically, when you choose to write |
| **Recipients** | the email forwarding service (ImprovMX) and the mailbox provider that store the message, as processors; GitHub for reports made on GitHub |
| **Transfer abroad** | these providers operate outside Türkiye; the transfer takes place within the conditions of KVKK art. 9 and, for the GDPR, chapter V |
| **Retention** | as long as needed to deal with the matter, then at most two years after the last message, unless a legal claim requires longer |

Please do not send real personal data in reports; a synthetic reproduction is
enough.

## 5. Your rights

**Under KVKK (art. 11)** you may ask whether your data is processed; request
information about it; learn the purpose and whether it is used accordingly;
know the third parties in Türkiye or abroad to whom it is transferred; ask for
correction of incomplete or inaccurate data; ask for erasure or destruction
under the conditions of art. 7; ask that third parties be notified of
corrections or erasure; object to a result against you arising solely from
automated analysis; and claim compensation for damage caused by unlawful
processing. Send your request in writing to iletisim@korayoner.dev; it will be
answered free of charge within thirty days. If it is refused, not answered in
time or the answer is unsatisfactory, you may complain to the Personal Data
Protection Board (Kişisel Verileri Koruma Kurulu) under art. 14.

**Under the GDPR (arts. 15–22)**, where it applies, you have the rights of
access, rectification, erasure, restriction, data portability and objection,
and you may lodge a complaint with the supervisory authority of your residence,
workplace or the place of the alleged infringement.

## 6. Sample data

Everything under `examples/` and every value in the screenshots and the Studio
is invented. Generated company names are assembled from dictionaries of place
names, sectors and company forms, so a generated name may coincide with a real
business. Any such match is accidental and says nothing about that business.
If a generated value matches a real person or business in a way that concerns
you, write to the address above and it will be removed from the dictionaries.

## 7. Changes

Changes to this notice are made in this file; its history is the record of
them.

---

# Gizlilik ve aydınlatma metni

Son güncelleme: 29 Kasım 2026.

Bu metin CloakDB projesini kapsar: kaynak kod deposu, cloakdb.korayoner.dev
adresindeki Studio ve iletişim adresi. 6698 sayılı Kişisel Verilerin Korunması
Kanunu'nun (KVKK) 10. maddesi uyarınca aydınlatma metni olarak ve uygulandığı
ölçüde Avrupa Birliği Genel Veri Koruma Tüzüğü (GDPR) gözetilerek
hazırlanmıştır.

## 1. Veri sorumlusu

4. bölümde açıklanan işleme bakımından veri sorumlusu, CloakDB'yi yayımlayan
Koray Öner'dir. İletişim: iletisim@korayoner.dev.

## 2. Studio kişisel veri işlemez

- **Açtığınız dosyalar** (katalog, politika, veri dosyası, rapor) tarayıcınız
  tarafından okunur ve sayfanın belleğinde WebAssembly motoruyla işlenir.
  Hiçbir yere yüklenmez, saklanmaz, gönderilmez: motorun dış bağlantısı yoktur
  ve sayfanın içerik güvenliği politikası başka sitelere bağlantıya izin
  vermez. Sekmeyi kapatmak hepsini siler.
- **Cihazınızda** yalnızca dil tercihi, tarayıcı deposunda
  `cloakdb-studio-lang` anahtarıyla tutulur. Seçtiğiniz ayar için zorunludur ve
  sizi tanımak için kullanılmaz. Çerez, analitik ya da üçüncü taraf kaynak
  yoktur.
- **Barındırma** GitHub Pages'tir. GitHub, sayfayı iletmek için IP adresi gibi
  bağlantı verilerini bağımsız veri sorumlusu olarak
  [GitHub Gizlilik Bildirimi](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement)
  uyarınca işler. Yayımlayan taraf ziyaretçi kaydı almaz.

## 3. Sunucu ve CLI: veri sorumlusu sizsiniz

`cloak serve` ve `cloak stream` sizin altyapınızda çalışır; projeye ya da başka
birine hiçbir şey göndermez, telemetri ve güncelleme denetimi yoktur. Kişisel
veri üzerinde çalıştırdığınızda KVKK ve GDPR bakımından veri sorumlusu siz ya
da kurumunuz olursunuz. Maskeli çıktı genellikle anonim değil, takma
adlandırılmış veridir: aynen aktarılan kolonların birleşimi bir kaydı hâlâ
ayırt edebilir. Risk raporu bunu ölçer; çıktıyı kendi başına anonim hâle
getirmez. Staging verisini yayımlamayın.

## 4. Bize yazdığınızda

iletisim@korayoner.dev adresine e-posta gönderdiğinizde ya da GitHub üzerinden
gizli güvenlik bildirimi yaptığınızda şu veriler işlenir:

| | |
|---|---|
| **Veriler** | adınız ya da kullanıcı adınız, e-posta adresiniz, mesajınız ve eklediğiniz dosyalar |
| **Amaç** | size yanıt vermek, güvenlik bildirimlerini ve çıkarma taleplerini yürütmek, yazışmanın kaydını tutmak |
| **Hukuki sebep** | KVKK m. 5/2-f ve GDPR m. 6/1-f: yanıt verme ve yazılımın güvenliğini sağlama konusundaki meşru menfaat; bir hakkın tesisi, kullanılması veya korunması için kayıt gerektiğinde KVKK m. 5/2-e ve GDPR m. 6/1-c |
| **Toplama yöntemi** | yazmayı seçtiğinizde, elektronik ortamda |
| **Alıcılar** | mesajı ileten ve saklayan e-posta yönlendirme hizmeti (ImprovMX) ile posta kutusu sağlayıcısı, veri işleyen sıfatıyla; GitHub üzerinden yapılan bildirimlerde GitHub |
| **Yurt dışına aktarım** | bu sağlayıcılar Türkiye dışında hizmet verir; aktarım KVKK m. 9'daki şartlar ve GDPR V. bölüm çerçevesinde gerçekleşir |
| **Saklama süresi** | konu sonuçlanana kadar, ardından son mesajdan itibaren en çok iki yıl; bir hukuki talep daha uzun süre gerektirmedikçe |

Lütfen bildirimlerde gerçek kişisel veri göndermeyin; sentetik bir örnek
yeterlidir.

## 5. Haklarınız

**KVKK m. 11 uyarınca** kişisel verilerinizin işlenip işlenmediğini öğrenme,
işlenmişse buna ilişkin bilgi talep etme, işlenme amacını ve amacına uygun
kullanılıp kullanılmadığını öğrenme, yurt içinde veya yurt dışında aktarıldığı
üçüncü kişileri bilme, eksik veya yanlış işlenmişse düzeltilmesini isteme,
m. 7'deki şartlar çerçevesinde silinmesini veya yok edilmesini isteme, düzeltme
ve silme işlemlerinin aktarılan üçüncü kişilere bildirilmesini isteme,
münhasıran otomatik sistemlerle analiz edilmesi sonucu aleyhinize bir sonucun
ortaya çıkmasına itiraz etme ve kanuna aykırı işleme sebebiyle zarara
uğramanız hâlinde zararın giderilmesini talep etme haklarına sahipsiniz.
Başvurunuzu yazılı olarak iletisim@korayoner.dev adresine gönderebilirsiniz;
en geç otuz gün içinde ücretsiz olarak yanıtlanır. Başvurunuz reddedilir,
süresinde yanıtlanmaz ya da yanıtı yetersiz bulursanız KVKK m. 14 uyarınca
Kişisel Verileri Koruma Kurulu'na şikâyette bulunabilirsiniz.

**GDPR m. 15–22 uyarınca**, uygulandığı ölçüde, erişim, düzeltme, silme,
işlemenin kısıtlanması, veri taşınabilirliği ve itiraz haklarına sahipsiniz;
yerleşim yerinizdeki, iş yerinizdeki ya da ihlalin gerçekleştiği yerdeki
denetim makamına şikâyette bulunabilirsiniz.

## 6. Örnek veri

`examples/` altındaki her şey ve ekran görüntülerinde ve Studio'da görünen tüm
değerler uydurmadır. Üretilen şirket unvanları yer adı, sektör ve şirket türü
sözlüklerinden birleştirilir; bu yüzden üretilen bir unvan gerçek bir
işletmenin adıyla tesadüfen aynı olabilir. Böyle bir eşleşme tamamen
rastlantısaldır ve o işletme hakkında hiçbir şey ifade etmez. Sizi
ilgilendiren bir eşleşme görürseniz yukarıdaki adrese yazın; ilgili değer
sözlüklerden çıkarılır.

## 7. Değişiklikler

Bu metindeki değişiklikler bu dosyada yapılır; dosyanın geçmişi değişikliklerin
kaydıdır.
