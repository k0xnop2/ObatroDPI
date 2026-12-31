# ObatroDPI

**Obatro**, Windows ve Android için DPI (Deep Packet Inspection) tabanlı ağ filtrelerini aşmaya yardımcı olan bir araçtır. Yerel proxy ve isteğe bağlı paket işleme motoru kullanır; ayrıca kendi sunucunuz veya WireGuard ile tünel kurmayı destekler.

> Obatro anonimlik aracı değildir. Kendi sunucunuz ya da WireGuard tüneli olmadan trafiğiniz şifrelenmez ve genel IP adresiniz değişmez. Kullanırken ağınızın kurallarını ve yerel mevzuatı gözetin.

## Kaynak paketi

Kaynak kodu, Android uygulaması, derleme iş akışı, kurulum betikleri ve ayrıntılı kullanım yönergeleri [`obatro-acik-kaynak.zip`](./obatro-acik-kaynak.zip) arşivindedir. Arşivi indirip çıkardıktan sonra içindeki README'yi izleyin.

## Özellikler

- **Windows:** Sistem proxy'si ve isteğe bağlı WinDivert tabanlı paket motoru.
- **Android:** Android 10+ arm64 cihazlarda yerel VPN hizmeti.
- **İsteğe bağlı tünel:** Kendi sunucunuzla HTTP/3 veya TLS/TCP; ayrıca WireGuard yapılandırması desteği.
- **Ağ işleme:** DoH, TLS/TCP bölme ve sıra değiştirme gibi yapılandırılabilir yöntemler.

Bazı gelişmiş Windows özellikleri yönetici izni ve WinDivert dosyaları gerektirir. Android sürümünde paket motoru bulunmaz. Tüm ayrıntılar kaynak arşivindeki README'dedir.

## Derleme ve test

Go 1.26 veya üstünü kurup arşivden çıkardığınız kaynak klasöründe çalıştırın:

```sh
go mod tidy
go test ./...
```

## Lisans ve atıf

Proje **GNU Genel Kamu Lisansı v3.0 (GPL-3.0-only)** ile lisanslanmıştır; tam metin [`LICENSE`](./LICENSE) dosyasındadır. GPLv3, dağıtılan türev çalışmaların aynı lisans altında kaynak koduyla sunulmasını ve mevcut telif/lisans bildirimlerinin korunmasını gerektirir. ObatroDPI kodunu kullanırken kaynak depoya atıf verin.
