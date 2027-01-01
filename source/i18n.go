package main

import (
	"os"
	"sync/atomic"
)

var english atomic.Bool

func init() { english.Store(os.Getenv("OBATRO_LANG") == "en") }

// tr, İngilizce seçiliyse metnin çevirisini döndürür.
func tr(s string) string {
	if english.Load() {
		if e, ok := enText[s]; ok {
			return e
		}
	}
	return s
}

// trErr, metni okunduğu andaki dile göre veren sabit hata.
type trErr string

func (e trErr) Error() string { return tr(string(e)) }

var enText = map[string]string{
	"paket motoru yalnızca Windows'ta çalışır": "the packet engine only works on Windows",
	"WinDivert.dll bulunamadı (exe ile aynı klasörde olmalı)": "WinDivert.dll not found (it must be next to the exe)",
	"WinDivert açılamadı (yönetici olarak çalıştırın): %v": "could not open WinDivert (run as administrator): %v",
	"Paket motoru açık": "Packet engine on",
	"Paket motoru kapandı": "Packet engine off",
	"UDP tünel %s: %v": "UDP tunnel %s: %v",
	"UDP tünel açıldı: %s": "UDP tunnel opened: %s",
	"DNS yanıtı yok: ": "no DNS answer: ",
	"-ech-name geçerli bir alan adı olmalı": "-ech-name must be a valid domain name",
	"ECH değeri geçersiz; bağlantı kodunu yeniden yapıştırın": "invalid ECH value; paste the connection code again",
	"sunucu isteği reddetti": "the server refused the request",
	"tünel kapatıldı": "tunnel closed",
	"bağlantı kapandı": "connection closed",
	"%w: CONNECT-UDP desteklenmiyor": "%w: CONNECT-UDP is not supported",
	"hedefe bağlanılamadı": "could not reach the target",
	"geçersiz yol": "invalid path",
	"geçersiz port": "invalid port",
	"oob yalnızca doğrudan TCP'de çalışır": "oob only works over direct TCP",
	"yerel VPN açılamadı: %v; proxy de ayarlanamadı: %v": "could not start the local VPN: %v; could not set the proxy either: %v",
	"yerel VPN açılamadı, sistem proxy'si kullanılıyor: %v": "could not start the local VPN, using the system proxy: %v",
	"yetkisiz": "unauthorized",
	"Kaydedildi, ama: ": "Saved, but: ",
	"yalnızca alan adı yazın": "enter a domain name only",
	"önce sunucu ayarlarını kaydedin": "save the server settings first",
	"tünel sunucusu olarak çalış": "run as a tunnel server",
	"sunucu adresi": "server address",
	"sunucu anahtarı": "server key",
	"arayüzü otomatik açma": "do not open the interface automatically",
	"sunucu: ECH dış adı (telde görünen ad; varsayılan ": "server: ECH outer name (the name seen on the wire; default ",
	"VPN dosyası uygulanamadı: %v": "could not apply the VPN file: %v",
	"Obatro hazır. Proxy: %s": "Obatro ready. Proxy: %s",
	"Tam VPN kapandı": "Full VPN off",
	"Tam VPN açık": "Full VPN on",
	"adres bulunamadı": "address not found",
	"TLS uyarısı alındı": "received a TLS alert",
	"yöntem yok": "no method",
	"%s: %s başarısız (%v)": "%s: %s failed (%v)",
	"%s -> doğrudan": "%s -> direct",
	"%s -> tünel (%s)": "%s -> tunnel (%s)",
	"%s: tünel başarısız, yerel yöntemler deneniyor (%v)": "%s: tunnel failed, trying local methods (%v)",
	"%s: doğrudan açılamadı, 30 dakika tünelden gidecek": "%s: could not open directly, using the tunnel for 30 minutes",
	"desteklenmiyor": "not supported",
	"%s: tüm yöntemler başarısız: %v": "%s: all methods failed: %v",
	"bu bir proxy'dir": "this is a proxy",
	"QUIC %s yanıt vermiyor, TCP'ye dönülüyor (%s)": "QUIC %s is not answering, falling back to TCP (%s)",
	"QUIC %s engellendi (tünel listesinde)": "QUIC %s blocked (on the tunnel list)",
	"QUIC %s -> parçalama (%s)": "QUIC %s -> splitting (%s)",
	"otomatik proxy ayarı yalnızca Windows'ta var; elle ayarlayın": "automatic proxy setup is Windows only; set it manually",
	"sunucu parmak izi uyuşmuyor": "server fingerprint does not match",
	"HTTP/3 kurulamadı, TCP tüneli kullanılıyor: %v": "HTTP/3 failed, using the TCP tunnel: %v",
	"tünel bağlantısı reddedildi": "tunnel connection refused",
	"izin verilen adres yok": "no allowed address",
	"-key en az 16 karakter olmalı": "-key must be at least 16 characters",
	"Tünel sunucusu %s üzerinde (HTTP/3 udp, TLS tcp). Parmak izi: %s": "Tunnel server on %s (HTTP/3 udp, TLS tcp). Fingerprint: %s",
	"ECH (dış ad %s): %s": "ECH (outer name %s): %s",
	"DoH sunucusu yok": "no DoH server",
	"DoH yanıtı geçersiz": "invalid DoH response",
	"yerel VPN yalnızca Windows'ta çalışır": "the local VPN only works on Windows",
	"Güvenlik duvarı kuralı eklenemedi: %v": "could not add the firewall rule: %v",
	"Yerel VPN açık": "Local VPN on",
	"Yerel VPN kapandı": "Local VPN off",
	"geçersiz %s": "invalid %s",
	"WireGuard dosyası eksik: PrivateKey, Address, PublicKey, Endpoint ve tek [Peer] gerekli": "incomplete WireGuard file: PrivateKey, Address, PublicKey, Endpoint and a single [Peer] are required",
	"duz": "plain",
	"kayit-bolme": "record-split",
	"tcp-bolme": "tcp-split",
	"sira-bozma": "disorder",
	"kayit+tcp-bolme": "record+tcp-split",
	"kayit-bolme+bekleme": "record-split+delay",
	"sni-bayt-bayt": "sni-byte-by-byte",
	"sni-bayt-bayt+bekleme": "sni-byte-by-byte+delay",
	"coklu-kayit": "multi-record",
	"coklu-kayit+bekleme": "multi-record+delay",
	"coklu-kayit+sira-bozma": "multi-record+disorder",
	"coklu-tcp-bolme": "multi-tcp-split",
	"coklu-tcp-bolme+sira-bozma": "multi-tcp-split+disorder",
}
