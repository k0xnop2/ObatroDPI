# ObatroDPI — Türkçe hızlı başlangıç

[English](./README.md) · [Русский](./README.ru.md) · [فارسی](./README.fa.md)

Obatro; Windows ve Android'de DPI kaynaklı bağlantı sorunlarını gidermeye yardımcı olmak için geliştirilmiş, Go tabanlı gelişmiş bir ağ projesidir. Yerel proxy ve alan adına göre yönlendirmenin yanında DoH, yapılandırılabilir TCP/TLS ve QUIC işleme, Windows paket motoru ve isteğe bağlı sunucu/WireGuard tüneli içerir.

## Hızlı başla

### İndir — en güncel sürüm

Hazır dosyalar [ObatroDPI v1.0.0.1 Releases](https://github.com/k0xnop2/ObatroDPI/releases/tag/v1.0.0.1) sayfasında:

- [Windows uygulaması (arayüzlü)](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/Obatro.exe)
- [Windows konsol sürümü](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/obatro-console.exe)
- [Android APK (Android 10+, arm64)](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/obatro.apk)
- [Linux sunucusu (x86_64)](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/obatro-server-linux)
- [Windows başlatma betiği](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/yonetici-olarak-baslat.bat)
- [Linux sunucu kurulum betiği](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/sunucu-kur.sh) ve [systemd servis dosyası](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/obatro.service)
- [GPL lisanslı kaynak kodu ZIP'i](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/ObatroDPI-v1.0.0.1-source.zip)

### Windows

1. [Obatro.exe](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/Obatro.exe) dosyasını indir.
2. Çalıştır ve `http://127.0.0.1:8880` panelini aç.
3. **Bağlan**'a bas. Gelişmiş paket motoru yönetici izni ve uygun WinDivert dosyalarını gerektirir; temel yerel proxy için gerekmez.

Program beklenmedik şekilde kapanırsa Windows **Ayarlar → Ağ ve internet → Proxy** bölümünü kontrol et; proxy açık kaldıysa kapat.

### Android

Android 10+ arm64 için [APK'yı indir](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/obatro.apk), kur, **Bağlan**'a bas ve Android VPN iznini ver. Windows paket motoru Android'de bulunmaz.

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

Kaynak dosyalarını [`source/`](./source/) içinde inceleyebilir veya [güncel ZIP arşivini](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/ObatroDPI-v1.0.0.1-source.zip) indirebilirsin. Proje [GPL-3.0-only](./LICENSE) lisanslıdır.
