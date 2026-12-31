# ObatroDPI

### Tek bir proxy'den fazlası: katmanlı ve gelişmiş bir bağlantı aracı

**Obatro**, Windows ve Android'de DPI (Deep Packet Inspection) tabanlı ağ filtrelerinin oluşturduğu bağlantı sorunlarına karşı tasarlanmış, Go tabanlı ve modüler bir ağ projesidir. Sadece bir proxy açıp kapatmaktan ibaret değildir: uygulama trafiğini yönlendirme, DNS çözümleme, TCP/TLS ve QUIC davranışları, platforma özel entegrasyonlar ve isteğe bağlı uzak tünel desteği aynı projede bir araya gelir.

Obatro'nun hedefi gelişmiş seçenekleri tek bir karmaşık komut satırına yığmak değil; temel kullanım için anlaşılır bir kontrol sunarken, ayrıntılı kontrol isteyenlere de kaynak kodu ve yapılandırma seçenekleri sağlamaktır. Windows'taki yerel panelden veya Android uygulamasından başlatabilir; hangi trafiğin doğrudan, hangisinin tünel üzerinden ilerleyeceğini ihtiyacınıza göre düzenleyebilirsiniz.

> **Önemli:** Obatro anonimlik aracı değildir. Kendi sunucunuz ya da WireGuard tüneli olmadan trafiğiniz şifrelenmez ve genel IP adresiniz değişmez. Ağınızın kullanım kurallarına ve yerel mevzuata uygun kullanın.

## Neden gelişmiş bir proje?

Obatro, birbirinden farklı ağ katmanlarını aynı akışta ele alır. Yerel proxy ve yönlendirme mantığı; DNS-over-HTTPS, TLS/TCP işleme, QUIC seçenekleri ve isteğe bağlı tünel katmanlarıyla birlikte çalışır. Windows ve Android'in birbirinden farklı ağ API'leri de platforma özel dosyalar ve entegrasyonlarla ele alınır. Bu yapı, projeyi tek amaçlı bir proxy'den daha kapsamlı ve incelenebilir bir ağ yazılımı hâline getirir.

### Öne çıkan teknik parçalar

- **Trafik yönlendirme:** Alan adına göre doğrudan bağlantı veya tünel seçilebilir. Yerel proxy, DNS çözümleme ve kullanıcı tercihleri aynı yapılandırma etrafında çalışır.
- **Uyarlanabilir bağlantı yöntemleri:** TLS/TCP trafiği için bölme, sıra değiştirme ve başka paket işleme seçenekleri bulunur. Yanıt geciktiğinde alternatif yöntemler devreye girebilir; başarılı yöntemler site bazında hatırlanabilir.
- **QUIC ve HTTP/3 farkındalığı:** QUIC için farklı davranış seçenekleri vardır; tünel tarafında HTTP/3 kullanılabilir. UDP'nin kullanılamadığı bağlantılarda TLS/TCP taşımasına geçiş desteklenir.
- **İsteğe bağlı uzak tünel:** Kendi sunucunuzla bağlantı kurabilir veya bir WireGuard yapılandırması kullanabilirsiniz. Böylece yerel kullanım ile tünelli kullanım, aynı uygulama içinde farklı ihtiyaçlara göre seçilebilir.
- **Birden fazla platform katmanı:** Windows'ta sistem proxy'si ve isteğe bağlı WinDivert tabanlı paket motoru; Android'de sistemin VPN hizmeti üzerinden çalışan uygulama bulunur.
- **Kullanılabilir kontrol ve gözlemlenebilir kaynak:** Windows paneli, Android arayüzü, testler, derleme iş akışı ve kurulum betikleri kaynak paketinde yer alır.

## Platformlar ve kullanım

### Windows

Uygulama yerel kontrol panelini `http://127.0.0.1:8880` adresinde açar. Temel kullanımda panelden **Bağlan** düğmesine basmanız yeterlidir. Sistem proxy'si ve gelişmiş paket motoru ayrı seçeneklerdir; paket motoru WinDivert dosyalarını ve yönetici iznini gerektirir. Beklenmeyen kapanma durumlarında Windows proxy ayarlarını kontrol edin. Ayrıntılar [`source/README.md`](./source/README.md) dosyasındadır.

### Android

Android 10+ arm64 cihazlarda APK'yı kurup **Bağlan**'a basın ve Android'in VPN bağlantı iznini onaylayın. Android'in ağ entegrasyonu, Windows paket motorundan ayrı bir uygulama katmanıdır; paket motoru Android sürümünde yer almaz. APK imza ve güncelleme notları [`source/README.md`](./source/README.md) dosyasında açıklanmıştır.

### Kendi sunucunuz veya WireGuard

Tünel kullanmak isteyenler kendi sunucusunu kurup HTTP/3 bağlantısı kullanabilir; UDP'nin kullanılamadığı durumlarda TLS/TCP taşımasına düşülebilir. Alternatif olarak bir WireGuard sağlayıcısının `.conf` dosyasını kullanabilirsiniz. Sunucu kurulumu ve yapılandırma ayrıntıları [`source/README.md`](./source/README.md) dosyasındadır.

## Kodlara göz atın

Kaynak kodunu GitHub'da tek tek inceleyebilmeniz için ZIP'in içindeki proje dosyaları [`source/`](./source/) klasörüne çıkarıldı. İndirmek isteyenler için [`obatro-acik-kaynak.zip`](./obatro-acik-kaynak.zip) arşivi de korunuyor. Go kaynak dosyaları aynı modül içinde derlenebilmeleri için birlikte tutuluyor; aşağıdaki başlıklar ilgili bileşenlere hızlıca ulaşmanızı sağlar.

### Uygulama ve arayüz

- [Uygulama başlangıcı ve kontrol paneli](./source/main.go)
- [Web arayüzü](./source/ui.html)
- [Yerel proxy ve istek yönlendirme](./source/proxy.go)
- [DNS-over-HTTPS](./source/doh.go)

### Protokoller ve bağlantı yöntemleri

- [Paket işleme](./source/packet.go) ve [bağlantı yöntemleri](./source/desync.go)
- [QUIC](./source/quic.go), [HTTP/3](./source/h3.go) ve [ECH](./source/ech.go)
- [Tünel](./source/tunnel.go), [VPN](./source/vpn.go) ve [WireGuard](./source/wg.go)
- [SOCKS](./source/socks.go) ve [TLS ClientHello işleme](./source/hello.go)

### İşletim sistemi desteği

- **Windows:** [Paket yönlendirme](./source/divert_windows.go), [VPN](./source/vpn_windows.go) ve [sistem ayarları](./source/sys_windows.go).
- **Android:** [Ağ desteği](./source/net_android.go), [mobil entegrasyon](./source/mobile_android.go) ve [`android/` uygulaması](./source/android/).
- **Diğer sistemler:** Platforma özgü yedek uygulamalar [`source/`](./source/) altında `*_other.go` dosyalarında.

### Testler, derleme ve kurulum

- [Test dosyaları](./source/) (`*_test.go`)
- [GitHub Actions derleme akışı](./source/.github/workflows/build.yml)
- [Sunucu kurulum betikleri ve servis dosyası](./source/scripts/)
- [Go modülü](./source/go.mod)

## Derleme ve test

Go 1.26 veya üstünü kurup depo kökünde şu komutları çalıştırın:

```sh
cd source
go mod tidy
go test ./...
```

## Sınırlar ve gizlilik

Obatro'nun çalışma şekli seçtiğiniz bağlantı yoluna bağlıdır. Tünel kullanmıyorsanız araç genel internet trafiğinizi şifrelemez ve IP adresinizi gizlemez; bazı uygulamalar sistem proxy'sini izlemeyebilir. Ağ, cihaz ve antivirüs ayarları da sonucu etkileyebilir. Obatro'yu bir VPN ya da anonimlik hizmeti gibi değerlendirmeyin; ayrıntılı sınırlamalar için [`source/README.md`](./source/README.md) dosyasını okuyun.

## Lisans ve atıf

Obatro **GNU Genel Kamu Lisansı v3.0 (GPL-3.0-only)** ile lisanslanmıştır; tam metin [`LICENSE`](./LICENSE) dosyasındadır. GPLv3, dağıtılan türev çalışmaların aynı lisans altında kaynak koduyla sunulmasını ve mevcut telif/lisans bildirimlerinin korunmasını gerektirir. ObatroDPI kodunu kullanırken lütfen kaynak depoya atıf verin.

Güvenlik açığı bildirme yönergeleri için [`SECURITY.md`](./SECURITY.md) dosyasına bakın.
