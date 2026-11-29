# Privacy

> Türkçe metin aşağıda.

CloakDB is software you run yourself. This note covers what the project and
its hosted Studio do with data, and what stays your responsibility.

## The Studio (cloakdb.korayoner.dev)

- **Files you open** are read by your browser and processed in the page's
  memory by the WebAssembly engine. They are not uploaded, stored or sent
  anywhere: the engine has no imports, and the page's Content Security Policy
  allows no connection to other sites. Closing the tab discards them. The
  publisher therefore processes no personal data through the Studio.
- **On your device** only the language choice is kept, in browser storage under
  `cloakdb-studio-lang`. No cookies, analytics or third-party resources.
- **Hosting** is GitHub Pages. GitHub processes connection data such as IP
  addresses to deliver the page, under the
  [GitHub Privacy Statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement).
  The publisher receives no visitor logs.

## The server and the CLI

`cloak serve` and `cloak stream` run on your infrastructure and send nothing to
the project or to anyone else; there is no telemetry and no update check. When
you run them on personal data, you (or your organisation) are the data
controller under KVKK and GDPR. Masked output is generally pseudonymised, not
anonymous: combinations of kept columns can still single out a record. The
risk report measures that; it does not make the output anonymous by itself.
Do not publish staging data.

## Sample data

Everything under `examples/` and every value in the screenshots is invented.
Generated company names are assembled from dictionaries of place names,
sectors and company forms, so a generated name may coincide with a real
business. Any such match is accidental and says nothing about that business.
If you find a generated value that matches a real person or business in a way
that concerns you, write to the address below and it will be removed from the
dictionaries.

## Contact

iletisim@korayoner.dev. Security reports: see [SECURITY.md](SECURITY.md).

---

# Gizlilik ve aydınlatma

CloakDB kendi altyapınızda çalıştırdığınız bir yazılımdır. Bu bildirim, projenin
ve yayımlanan Studio'nun veriyle ne yaptığını ve hangi sorumluluğun sizde
kaldığını açıklar.

## Studio (cloakdb.korayoner.dev)

- **Açtığınız dosyalar** tarayıcınız tarafından okunur ve sayfanın belleğinde
  WebAssembly motoruyla işlenir. Hiçbir yere yüklenmez, saklanmaz, gönderilmez:
  motorun dış bağlantısı yoktur ve sayfanın içerik güvenliği politikası başka
  sitelere bağlantıya izin vermez. Sekmeyi kapatmak hepsini siler. Bu nedenle
  yayımlayan taraf Studio aracılığıyla kişisel veri işlemez.
- **Cihazınızda** yalnızca dil tercihi, tarayıcı deposunda `cloakdb-studio-lang`
  anahtarıyla tutulur. Çerez, analitik ya da üçüncü taraf kaynak yoktur.
- **Barındırma** GitHub Pages'tir. GitHub, sayfayı iletmek için IP adresi gibi
  bağlantı verilerini
  [GitHub Gizlilik Bildirimi](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement)
  uyarınca işler. Yayımlayan taraf ziyaretçi kaydı almaz.

## Sunucu ve CLI

`cloak serve` ve `cloak stream` sizin altyapınızda çalışır; projeye ya da başka
birine hiçbir şey göndermez, telemetri ve güncelleme denetimi yoktur. Kişisel
veri üzerinde çalıştırdığınızda KVKK ve GDPR bakımından veri sorumlusu siz
(ya da kurumunuz) olursunuz. Maskeli çıktı genellikle anonim değil, takma
adlandırılmış veridir: aynen aktarılan kolonların birleşimi bir kaydı hâlâ
ayırt edebilir. Risk raporu bunu ölçer; çıktıyı kendi başına anonim hâle
getirmez. Staging verisini yayımlamayın.

## Örnek veri

`examples/` altındaki her şey ve ekran görüntülerindeki tüm değerler uydurmadır.
Üretilen şirket unvanları yer adı, sektör ve şirket türü sözlüklerinden
birleştirilir; bu yüzden üretilen bir unvan gerçek bir işletmenin adıyla
tesadüfen aynı olabilir. Böyle bir eşleşme tamamen rastlantısaldır ve o işletme
hakkında hiçbir şey ifade etmez. Sizi ilgilendiren bir eşleşme görürseniz
aşağıdaki adrese yazın; ilgili değer sözlüklerden çıkarılır.

## İletişim

iletisim@korayoner.dev. Güvenlik bildirimleri için [SECURITY.md](SECURITY.md).
