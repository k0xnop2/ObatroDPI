package main

// Obatro'nun kendi tüneli için gerçek ECH (Encrypted Client Hello, RFC 9849).
// Sunucu bir anahtar üretir; istemci asıl ClientHello'yu bu anahtarla şifreler.
// Telde yalnızca dış ad (public_name) görünür.

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"strings"
)

const (
	defaultECHName = "www.microsoft.com"
	echInnerName   = "obatro.internal" // şifrelenen iç ad; sertifika parmak iziyle doğrulanır
)

type echState struct {
	Name   string `json:"name"`
	Config []byte `json:"config"` // tek ECHConfig
	Key    []byte `json:"key"`    // X25519 özel anahtarı
}

// newECH, bir X25519 anahtarı ve ona ait ECHConfig üretir.
func newECH(name string) (echState, error) {
	if len(name) < 4 || len(name) > 253 || !strings.Contains(name, ".") {
		return echState{}, errors.New("-ech-name geçerli bir alan adı olmalı")
	}
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return echState{}, err
	}
	var id [1]byte
	rand.Read(id[:])
	pub := k.PublicKey().Bytes()
	b := []byte{id[0], 0x00, 0x20} // config_id, DHKEM(X25519)
	b = binary.BigEndian.AppendUint16(b, uint16(len(pub)))
	b = append(b, pub...)
	b = append(b, 0, 8, 0, 1, 0, 1, 0, 1, 0, 3) // HKDF-SHA256 ile AES-128-GCM, ChaCha20
	b = append(b, 64, byte(len(name)))          // maximum_name_length, public_name
	b = append(b, name...)
	b = append(b, 0, 0) // uzantı yok
	cfg := binary.BigEndian.AppendUint16([]byte{0xfe, 0x0d}, uint16(len(b)))
	return echState{Name: name, Config: append(cfg, b...), Key: k.Bytes()}, nil
}

func (s echState) keys() []tls.EncryptedClientHelloKey {
	return []tls.EncryptedClientHelloKey{{Config: s.Config, PrivateKey: s.Key, SendAsRetry: true}}
}

// code, istemciye verilecek ECHConfigList'in base64 hali.
func (s echState) code() string {
	list := binary.BigEndian.AppendUint16(nil, uint16(len(s.Config)))
	return base64.StdEncoding.EncodeToString(append(list, s.Config...))
}

// loadECH, anahtarı dosyadan okur; yoksa ya da dış ad değiştiyse yenisini üretir.
func loadECH(path, name string) (echState, error) {
	var s echState
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &s); err != nil {
			return s, err
		}
		if name == "" || name == s.Name {
			return s, nil
		}
	case !errors.Is(err, os.ErrNotExist):
		return s, err
	}
	if name == "" {
		name = defaultECHName
	}
	if s, err = newECH(name); err != nil {
		return s, err
	}
	b, _ = json.Marshal(s)
	return s, os.WriteFile(path, b, 0o600)
}

// decodeECH, bağlantı kodundaki ECH değerini çözer; boşsa nil döner.
func decodeECH(text string) ([]byte, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, nil
	}
	b, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(b) < 6 || int(binary.BigEndian.Uint16(b))+2 != len(b) {
		return nil, errors.New("ECH değeri geçersiz; bağlantı kodunu yeniden yapıştırın")
	}
	return b, nil
}
