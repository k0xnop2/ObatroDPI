# ObatroDPI

### Bağlantı sorunlarına karşı açık kaynaklı, esnek bir yardımcı

**Obatro**, Windows ve Android'de DPI (Deep Packet Inspection) tabanlı ağ filtrelerinin yol açtığı bağlantı sorunlarını aşmaya yardımcı olmak için geliştirilmiş açık kaynaklı bir ağ aracıdır. Basit bir kullanım hedefini, farklı ihtiyaçlara uyarlanabilen seçeneklerle bir araya getirir: Windows'ta panelden bağlanabilir, Android'de VPN izniyle çalıştırabilir; isterseniz kendi sunucunuzu veya WireGuard yapılandırmanızı kullanabilirsiniz.

Obatro'nun güçlü yanı tek bir çalışma biçimine bağlı kalmamasıdır. Günlük kullanım için kolay bir başlangıç sunarken, kendi sunucusunu kurmak veya gelişmiş ağ seçeneklerini incelemek isteyenlere de yapılandırılabilir bir altyapı sağlar. Kaynak kodu ve kurulum dosyaları arşivde yer aldığından, nasıl çalıştığını inceleyebilir ve GPL lisansı koşulları içinde geliştirmeye katkıda bulunabilirsiniz.

> **Önemli:** Obatro anonimlik aracı değildir. Kendi sunucunuz ya da WireGuard tüneli olmadan trafiğiniz şifrelenmez ve genel IP adresiniz değişmez. Ağınızın kullanım kurallarına ve yerel mevzuata uygun kullanın.

## Neden Obatro?

- **İki platform, tek proje:** Windows ve Android için ayrı kullanım yolları; Windows'ta yerel panel, Android'de VPN hizmeti.
- **İhtiyacınıza göre seçim:** Yerel proxy ve isteğe bağlı paket motoru; dilerseniz kendi sunucunuz veya WireGuard üzerinden tünel.
- **Esnek bağlantı seçenekleri:** Kendi sunucusuna bağlanırken HTTP/3 ya da TLS/TCP taşıması kullanılabilir.
- **Bağlantı yöntemlerinde uyarlanabilirlik:** TLS/TCP bölme, sıra değiştirme ve QUIC için yapılandırılabilir seçenekler sunar. Bazı yöntemler site başına hatırlanır; yanıt alınamadığında alternatif yöntemler devreye girebilir.
- **İncelenebilir kaynak:** Kodları GitHub üzerinden dosya dosya inceleyebilir veya indirilebilir ZIP arşivini kullanabilirsiniz.

## Platformlar ve kullanım

### Windows

Uygulama yerel kontrol panelini `http://127.0.0.1:8880` adresinde açar. Temel kullanımda panelden **Bağlan** düğmesine basmanız yeterlidir. Daha gelişmiş paket motoru WinDivert dosyalarını ve yönetici iznini gerektirir; bu özelliği açmadan önce [`source/README.md`](./source/README.md) dosyasındaki yönergeleri okuyun. İşletim sisteminin proxy ayarları kullanıldığı için, beklenmeyen kapanma durumlarında proxy ayarlarını kontrol edin.

### Android

Android 10+ arm64 cihazlarda APK'yı kurup **Bağlan**'a basın ve Android'in VPN bağlantı iznini onaylayın. Paket motoru Android sürümünde yer almaz. APK imza ve güncelleme notları [`source/README.md`](./source/README.md) dosyasında açıklanmıştır.

### Kendi sunucunuz veya WireGuard

İsteğe bağlı tünel desteği, kendi sunucusunu kullanmak isteyenlere ek bir seçenek sunar; HTTP/3 bağlantısı kullanılır ve UDP'nin kullanılamadığı durumlarda TLS/TCP taşımasına düşebilir. WireGuard sağlayıcınızın `.conf` dosyasını da kullanabilirsiniz. Sunucu kurulum adımları ve yapılandırma ayrıntıları [`source/README.md`](./source/README.md) dosyasında yer alır.

## Kodlara göz atın

ZIP'in içindeki proje dosyaları, kodları GitHub'da tek tek inceleyebilmeniz için [`source/`](./source/) klasörüne çıkarıldı. İndirmek isteyenler için [`obatro-acik-kaynak.zip`](./obatro-acik-kaynak.zip) de depoda duruyor. Go kaynakları aynı modül içinde derlenebilmesi için birlikte tutuluyor; aşağıdaki başlıklar ilgili dosyalara hızlıca ulaşmanızı sağlar.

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
