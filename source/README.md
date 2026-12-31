# Obatro

Windows ve Android için DPI aşma aracı. İsterseniz kendi sunucunuzla tünel olarak da çalışır.

## Kurulum

GitHub'da Actions > build > Run workflow. Bitince iki paket çıkar: `obatro` (Windows ve Linux sunucu) ve `obatro-apk`.

Kendiniz derlemek için Go 1.26 veya üstü gerekir:

    go mod tidy && go test ./...

## Windows

`Obatro.exe` panelini http://127.0.0.1:8880 adresinde açar. **Bağlan**'a basmanız yeterli.
Kapatırken **Gelişmiş > Obatro'yu kapat** düğmesini kullanın. Bilgisayar ani kapanırsa proxy'yi
Ayarlar > Ağ > Proxy'den elle kapatın.

**Tüm uygulamaları kapsa** seçeneği proxy tanımayan uygulamaları da yakalar. `yonetici-olarak-baslat.bat`
ile açın; `WinDivert.dll` ve `WinDivert64.sys` aynı klasörde olmalı.

- TCP 80/443 Obatro'dan geçer, DNS sorguları DoH ile yanıtlanır.
- Önceden kurulmuş bağlantılara dokunulmaz; uygulamayı yeniden başlatın.
- IP adresiniz değişmez, trafik şifrelenmez. Başka bir VPN ile birlikte kullanmayın.

**Gelişmiş > Paket motoru** (yönetici) sahte ClientHello, sahte SYN ve sahte RST ayıklama ekler.
Siteler açılmazsa TTL'i 3-8 arasında deneyin. Antivirüsler ve bazı oyun hile korumaları WinDivert'i engelleyebilir.

## Android

APK'yı kurun (Android 10+, arm64), **Bağlan**'a basıp VPN iznini verin. Paket motoru Android'de yoktur.
Her derleme farklı anahtarla imzalandığı için güncellerken eskisini kaldırın.

## Nasıl çalışır

- TLS kayıt bölme, TCP bölme, sıra bozma ve OOB yöntemleri vardır. Yanıt 700 ms gecikirse sıradaki
  yöntem paralel başlar (en çok 4). İşe yarayan yöntem site başına hatırlanır.
- QUIC varsayılan olarak engellenir, tarayıcı TCP'ye döner. İstenirse Initial paketi parçalanır;
  buna sahte paket ve (Windows, IPv4) IP parçalama eklenebilir. Bazı ağlar IP parçalarını düşürür.
- **Oyun Kalkanı** açıkken paket motoru ve UDP tüneli yalnız Discord ses portlarına dokunur
  (19294-19344, 50000-50100). Roblox açılmazsa kapatın.
- "Dokunulmayacak siteler" listesine yöntem uygulanmaz.

## Kendi sunucunuz

`obatro-server-linux`, `obatro.service` ve `sunucu-kur.sh` dosyalarını VPS'e aynı klasöre atıp:

    sudo sh sunucu-kur.sh

Betik bir `obatro://` bağlantı kodu yazar; panelde **Sunucu** sekmesine yapıştırın. TCP ve UDP 443 açık olmalı.

- Tünel HTTP/3 kullanır; UDP engelliyse TLS/TCP'ye düşer.
- ECH anahtarı kodun içindedir: ağda yalnızca dış ad görünür (`-ech-name`, varsayılan `www.microsoft.com`).
  Sunucu IP'niz o ada ait olmadığından bunu karşılaştıran bir sansürcü fark edebilir.
- Hiçbir yöntemle açılmayan site 30 dakika tünelden gider.

## WireGuard

Sunucunuz yoksa bir sağlayıcının `.conf` dosyasını **Sunucu > Hazır VPN** kutusuna yapıştırabilirsiniz.
Windows'ta oyun ve ses UDP'si bu yoldan gitmez. Dosyada özel anahtarınız vardır, paylaşmayın.

## Sınırlar

- IP engeli yalnızca sunucu ya da WireGuard ile aşılır.
- Tarayıcınızın kendi bağlantılarına ECH eklenmez.

## Lisans

Bu kaynak kodu GNU Genel Kamu Lisansı v3.0 (GPL-3.0-only) ile lisanslanır. Lisans koşulları için bu arşivdeki `LICENSE` dosyasına bakın. Kodu kullanırken ObatroDPI ve kaynak deposuna atıf verin.
