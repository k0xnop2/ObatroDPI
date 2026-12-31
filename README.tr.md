# ObatroDPI — Türkçe hızlı başlangıç

[English](./README.md) · [Русский](./README.ru.md) · [فارسی](./README.fa.md)

Obatro; Windows ve Android'de DPI kaynaklı bağlantı sorunlarını gidermeye yardımcı olmak için geliştirilmiş, Go tabanlı gelişmiş bir ağ projesidir. Yerel proxy ve alan adına göre yönlendirmenin yanında DoH, yapılandırılabilir TCP/TLS ve QUIC işleme, Windows paket motoru ve isteğe bağlı sunucu/WireGuard tüneli içerir.

## Hızlı başla

### Windows

1. Go 1.26 veya üzerini kurup `source/` klasöründe `go build -o Obatro.exe .` komutuyla derle.
2. `Obatro.exe` dosyasını çalıştır ve `http://127.0.0.1:8880` panelini aç.
3. **Bağlan**'a bas. Gelişmiş paket motoru yönetici izni ve uygun WinDivert dosyalarını gerektirir.

Program beklenmedik şekilde kapanırsa Windows **Ayarlar → Ağ ve internet → Proxy** bölümünü kontrol et; proxy açık kaldıysa kapat.

### Android

Android 10+ arm64 cihazlar için APK'yı [`source/.github/workflows/build.yml`](./source/.github/workflows/build.yml) içindeki Android derleme adımlarıyla oluştur. APK'yı kur, **Bağlan**'a bas ve Android VPN iznini ver. Windows paket motoru Android'de bulunmaz.

### Kaynaktan derleme ve test

Go 1.26 veya üzerini kur:

```sh
cd source
go mod tidy
go test ./...
```

## Mimari şema

İngilizce README'de uygulama, yönlendirme, proxy, Windows/Android entegrasyonları ve isteğe bağlı tüneli gösteren [mimari diyagramı](./README.md#architecture) bulabilirsin.

## Gizlilik ve sınırlar

Sunucu veya WireGuard tüneli yapılandırılmadan Obatro tüm trafiği şifrelemez ve IP adresini değiştirmez. Bazı uygulamalar sistem proxy'sini kullanmayabilir. Gelişmiş Windows paket motoru WinDivert'e bağlıdır ve güvenlik yazılımları tarafından engellenebilir. Yalnızca kullanmaya yetkili olduğun cihaz ve ağlarda kullan; yerel mevzuata ve ağ kurallarına uy.

## Kaynak ve lisans

Kaynak dosyalarını [`source/`](./source/) içinde inceleyebilir veya [ZIP arşivini](./obatro-acik-kaynak.zip) indirebilirsin. Proje [GPL-3.0-only](./LICENSE) lisanslıdır.
