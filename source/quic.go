package main

// QUIC Initial parçalama (RFC 9000, 9001, 9369).
//
// Initial anahtarları bağlantı kimliği ve sabit bir tuzdan türetildiği için DPI
// SNI'yi okuyabiliyor. Paketi açıp ClientHello'yu karışık CRYPTO çerçevelerine
// bölüyor, aynı paket numarasıyla yeniden şifreliyoruz.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"log"
	mrand "math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/quic-go/quicvarint"
)

const (
	quicBlock = "block" // QUIC düşürülür, tarayıcı TCP'ye döner (varsayılan)
	quicSplit = "split" // CRYPTO çerçeveleri bölünüp karıştırılır
	quicFake  = "fake"  // split + önden kısa ömürlü sahte Initial
	quicFrag  = "frag"  // fake + IP parçalama (yalnızca Windows, IPv4)

	quicV1 = 0x00000001
	quicV2 = 0x6b3343cf

	quicMaxDatagram = 1350
)

var (
	saltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	saltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

type quicKeys struct {
	aead   cipher.AEAD
	hp     cipher.Block
	key    []byte
	iv     []byte
	hpBits []byte
}

func expandLabel(secret []byte, label string, n int) []byte {
	full := "tls13 " + label
	info := append([]byte{byte(n >> 8), byte(n), byte(len(full))}, full...)
	info = append(info, 0)
	out, err := hkdf.Expand(sha256.New, secret, string(info), n)
	if err != nil {
		panic(err) // uzunluklar sabit: olamaz
	}
	return out
}

// clientKeys, istemcinin Initial anahtarlarını türetir.
func clientKeys(version uint32, dcid []byte) quicKeys {
	salt, prefix := saltV1, "quic "
	if version == quicV2 {
		salt, prefix = saltV2, "quicv2 "
	}
	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		panic(err)
	}
	secret := expandLabel(initial, "client in", 32)
	k := quicKeys{
		key:    expandLabel(secret, prefix+"key", 16),
		iv:     expandLabel(secret, prefix+"iv", 12),
		hpBits: expandLabel(secret, prefix+"hp", 16),
	}
	block, _ := aes.NewCipher(k.key)
	k.aead, _ = cipher.NewGCM(block)
	k.hp, _ = aes.NewCipher(k.hpBits)
	return k
}

func (k quicKeys) nonce(pn uint64) []byte {
	n := append([]byte{}, k.iv...)
	for i := range 8 {
		n[11-i] ^= byte(pn >> (8 * i))
	}
	return n
}

type quicInitial struct {
	version uint32
	keys    quicKeys
	head    []byte // uzunluk alanından önceki başlık (koruması açılmış)
	pnBytes []byte
	pn      uint64
	payload []byte // açılmış çerçeveler
	rest    []byte // aynı datagramdaki sonraki paketler
}

// openInitial, datagramın başındaki istemci Initial paketini açar.
func openInitial(d []byte) (*quicInitial, bool) {
	if len(d) < 32 || d[0]&0xc0 != 0xc0 {
		return nil, false
	}
	v := binary.BigEndian.Uint32(d[1:])
	want := byte(0)
	if v == quicV2 {
		want = 1
	} else if v != quicV1 {
		return nil, false
	}
	if (d[0]>>4)&3 != want {
		return nil, false
	}
	at := 5
	cid := func() ([]byte, bool) {
		if at >= len(d) || int(d[at]) > 20 || at+1+int(d[at]) > len(d) {
			return nil, false
		}
		b := d[at+1 : at+1+int(d[at])]
		at += 1 + len(b)
		return b, true
	}
	dcid, ok1 := cid()
	_, ok2 := cid()
	if !ok1 || !ok2 {
		return nil, false
	}
	varint := func() (int, bool) {
		n, l, err := quicvarint.Parse(d[at:])
		if err != nil || n > uint64(len(d)) {
			return 0, false
		}
		at += l
		return int(n), true
	}
	token, ok := varint()
	if !ok || at+token > len(d) {
		return nil, false
	}
	at += token
	lenAt := at
	length, ok := varint()
	if !ok || length < 20 || at+length > len(d) {
		return nil, false
	}
	pnAt := at
	k := clientKeys(v, dcid)
	var mask [16]byte
	k.hp.Encrypt(mask[:], d[pnAt+4:pnAt+20])
	first := d[0] ^ (mask[0] & 0x0f)
	pnLen := int(first&3) + 1
	hdr := append([]byte{}, d[:pnAt+pnLen]...)
	hdr[0] = first
	var pn uint64
	for i := range pnLen {
		hdr[pnAt+i] ^= mask[1+i]
		pn = pn<<8 | uint64(hdr[pnAt+i])
	}
	// İlk uçuşta paket numaraları küçüktür: kesilmiş değer tam değere eşittir.
	plain, err := k.aead.Open(nil, k.nonce(pn), d[pnAt+pnLen:pnAt+length], hdr)
	if err != nil {
		return nil, false // ör. sunucunun yanıtından sonraki Initial: anahtar farklı
	}
	return &quicInitial{version: v, keys: k, head: hdr[:lenAt], pnBytes: hdr[pnAt:], pn: pn,
		payload: plain, rest: d[pnAt+length:]}, true
}

// seal, yeni çerçevelerle paketi aynı başlık ve paket numarasıyla yeniden kurar.
func (q *quicInitial) seal(payload []byte) []byte {
	length := len(q.pnBytes) + len(payload) + q.keys.aead.Overhead()
	hdr := append([]byte{}, q.head...)
	hdr = append(hdr, byte(length>>8)|0x40, byte(length))
	pnAt := len(hdr)
	hdr = append(hdr, q.pnBytes...)
	out := q.keys.aead.Seal(append([]byte{}, hdr...), q.keys.nonce(q.pn), payload, hdr)
	var mask [16]byte
	q.keys.hp.Encrypt(mask[:], out[pnAt+4:pnAt+20])
	out[0] ^= mask[0] & 0x0f
	for i := range q.pnBytes {
		out[pnAt+i] ^= mask[1+i]
	}
	return append(out, q.rest...)
}

type cryptoSeg struct {
	off  uint64
	data []byte
}

// parseFrames, Initial içindeki CRYPTO parçalarını ve korunacak ACK çerçevelerini ayırır.
// Tanımadığı bir şey görürse pakete dokunulmaz.
func parseFrames(p []byte) (acks []byte, segs []cryptoSeg, ok bool) {
	at := 0
	next := func() (uint64, bool) {
		v, n, err := quicvarint.Parse(p[at:])
		at += n
		return v, err == nil
	}
	for at < len(p) {
		start := at
		switch p[at] {
		case 0x00, 0x01: // PADDING, PING
			at++
		case 0x02, 0x03: // ACK
			typ := p[at]
			at++
			var f [4]uint64 // en büyük, gecikme, aralık sayısı, ilk aralık
			for i := range f {
				v, ok := next()
				if !ok {
					return nil, nil, false
				}
				f[i] = v
			}
			if f[2] > uint64(len(p)) {
				return nil, nil, false
			}
			n := int(f[2]) * 2
			if typ == 0x03 {
				n += 3
			}
			for range n {
				if _, ok := next(); !ok {
					return nil, nil, false
				}
			}
			acks = append(acks, p[start:at]...)
		case 0x06: // CRYPTO
			at++
			off, ok1 := next()
			l, ok2 := next()
			if !ok1 || !ok2 || l > uint64(len(p)-at) || off > 1<<16 {
				return nil, nil, false
			}
			segs = append(segs, cryptoSeg{off, p[at : at+int(l)]})
			at += int(l)
		default:
			return nil, nil, false
		}
	}
	return acks, segs, true
}

// coalesce, parçaları sıraya dizip bitişik ya da örtüşenleri birleştirir.
func coalesce(segs []cryptoSeg) []cryptoSeg {
	s := slices.Clone(segs)
	slices.SortStableFunc(s, func(a, b cryptoSeg) int { return int(a.off) - int(b.off) })
	var out []cryptoSeg
	for _, c := range s {
		if n := len(out); n > 0 {
			end := out[n-1].off + uint64(len(out[n-1].data))
			if c.off <= end {
				if skip := end - c.off; skip < uint64(len(c.data)) {
					out[n-1].data = append(out[n-1].data, c.data[skip:]...)
				}
				continue
			}
		}
		out = append(out, cryptoSeg{c.off, append([]byte{}, c.data...)})
	}
	return out
}

// scanSNI, ClientHello'nun herhangi bir parçasında server_name uzantısını arar.
// CRYPTO verisi baştan başlamayabileceği için findSNI yerine desen aranır.
// full yanlışsa alan adı bu parçada yarıda kalmıştır.
func scanSNI(b []byte) (start, end int, full, ok bool) {
	for i := 0; i+9 <= len(b); i++ {
		if b[i] != 0 || b[i+1] != 0 || b[i+6] != 0 {
			continue
		}
		ext := int(binary.BigEndian.Uint16(b[i+2:]))
		list := int(binary.BigEndian.Uint16(b[i+4:]))
		n := int(binary.BigEndian.Uint16(b[i+7:]))
		if ext != list+2 || list != n+3 || n < 4 || n > 253 {
			continue
		}
		a, z := i+9, i+9+n
		full = z <= len(b)
		z = min(z, len(b))
		valid := true
		for _, c := range b[a:z] {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
				valid = false
				break
			}
		}
		if valid {
			return a, z, full, true
		}
	}
	return 0, 0, false, false
}

// splitSegs, her bitişik bloğu küçük parçalara keser; alan adının içinden sık keser.
func splitSegs(runs []cryptoSeg, extra int) []cryptoSeg {
	var out []cryptoSeg
	for _, r := range runs {
		n := len(r.data)
		cuts := map[int]bool{}
		if a, z, _, ok := scanSNI(r.data); ok {
			for c := a + 1 + mrand.IntN(2); c < z && len(cuts) < 8; c += 2 + mrand.IntN(3) {
				cuts[c] = true
			}
		}
		for range extra {
			if n > 1 {
				cuts[1+mrand.IntN(n-1)] = true
			}
		}
		points := make([]int, 0, len(cuts)+1)
		for c := range cuts {
			points = append(points, c)
		}
		slices.Sort(points)
		points = append(points, n)
		prev := 0
		for _, c := range points {
			if c > prev {
				out = append(out, cryptoSeg{r.off + uint64(prev), r.data[prev:c]})
				prev = c
			}
		}
	}
	return out
}

func appendCrypto(b []byte, s cryptoSeg) []byte {
	b = append(b, 0x06)
	b = quicvarint.Append(b, s.off)
	b = quicvarint.Append(b, uint64(len(s.data)))
	return append(b, s.data...)
}

// shuffledFrames, parçaları karışık sırayla, araya PING ve PADDING serpiştirerek yazar.
func shuffledFrames(acks []byte, parts []cryptoSeg, size int) []byte {
	order := mrand.Perm(len(parts))
	if len(order) > 1 && slices.IsSorted(order) {
		slices.Reverse(order)
	}
	body := append([]byte{}, acks...)
	var chunks [][]byte
	for _, i := range order {
		chunks = append(chunks, appendCrypto(nil, parts[i]))
	}
	used := len(body)
	for _, c := range chunks {
		used += len(c)
	}
	spare := max(size-used, 0)
	for i, c := range chunks {
		if spare > 0 && mrand.IntN(2) == 0 {
			body = append(body, 0x01)
			spare--
		}
		pad := 0
		if spare > 0 {
			pad = mrand.IntN(spare/(len(chunks)-i) + 1)
		}
		body = append(body, make([]byte, pad)...)
		spare -= pad
		body = append(body, c...)
	}
	return append(body, make([]byte, spare)...) // datagram boyu korunur
}

// rewrite, Initial'ın CRYPTO verisini bölüp karıştırır. Sığmazsa false döner.
func (q *quicInitial) rewrite(acks []byte, segs []cryptoSeg, original int) ([]byte, bool) {
	runs := coalesce(segs)
	limit := max(original, quicMaxDatagram)
	for _, extra := range []int{4, 2, 0} {
		out := q.seal(shuffledFrames(acks, splitSegs(runs, extra), len(q.payload)))
		if len(out) <= limit {
			return out, true
		}
	}
	return nil, false
}

// fakeInitial, zararsız bir alan adı taşıyan sahte bir Initial datagramı üretir.
// Sunucuya varmaması için düşük TTL (ya da bozuk sağlama) ile gönderilmelidir.
func fakeInitial(host string) []byte {
	c := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h3"}, CurvePreferences: []tls.CurveID{tls.X25519}}})
	defer c.Close()
	c.SetTransportParameters([]byte{})
	if err := c.Start(context.Background()); err != nil {
		return nil
	}
	var hello []byte
	for {
		e := c.NextEvent()
		if e.Kind == tls.QUICNoEvent {
			break
		}
		if e.Kind == tls.QUICWriteData && e.Level == tls.QUICEncryptionLevelInitial {
			hello = append(hello, e.Data...)
		}
	}
	if len(hello) == 0 {
		return nil
	}
	dcid := make([]byte, 8) // rastgele: sunucuya ulaşsa bile gerçek bağlantıyı etkilemez
	rand.Read(dcid)
	head := append([]byte{0xc0, 0, 0, 0, 1, 8}, dcid...)
	head = append(head, 0, 0) // kaynak kimliği yok, jeton yok
	q := &quicInitial{version: quicV1, keys: clientKeys(quicV1, dcid), head: head, pnBytes: []byte{0}}
	frames := appendCrypto(nil, cryptoSeg{0, hello})
	size := 1200 - len(head) - 2 - 1 - 16
	if len(frames) < size {
		frames = append(frames, make([]byte, size-len(frames))...)
	}
	return q.seal(frames)
}

// karar

type quicRules struct {
	mode           string
	direct, tunnel []string
	server         bool // kendi tünel sunucumuz ayarlı
}

type quicVerdict struct {
	drop bool
	fake bool   // gerçek paketten önce sahte Initial gönder
	frag bool   // IP parçalarına böl
	data []byte // gönderilecek datagram
}

type quicFlow struct {
	segs     []cryptoSeg
	host     string
	drop     bool
	direct   bool
	attempts int // ClientHello'nun kaç kez yeniden gönderildiği
	start    time.Time
	seen     time.Time
}

// quicGate, akış başına durum tutar: alan adı, yeniden deneme sayısı ve
// yanıt vermeyen hedefler (onlarda QUIC engellenir, tarayıcı TCP'ye döner).
type quicGate struct {
	mu    sync.Mutex
	flows map[string]*quicFlow
	bad   map[string]time.Time // hedef IP -> engelin bitişi
}

const (
	quicRetryGap = 250 * time.Millisecond
	quicNoFrag   = 3 // bu kadar denemeden sonra IP parçalama bırakılır
	quicGiveUp   = 4 // bu kadar denemeden sonra hedefte QUIC engellenir
)

func (g *quicGate) handle(r quicRules, flow, ip string, d []byte) quicVerdict {
	pass := quicVerdict{data: d}
	if r.mode != quicSplit && r.mode != quicFake && r.mode != quicFrag {
		return quicVerdict{drop: true}
	}
	q, initial := openInitial(d) // kilit dışında: şifre çözme
	var acks []byte
	var segs []cryptoSeg
	parsed := false
	if initial {
		acks, segs, parsed = parseFrames(q.payload)
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if g.flows == nil {
		g.flows, g.bad = map[string]*quicFlow{}, map[string]time.Time{}
	}
	if until, ok := g.bad[ip]; ok {
		if now.Before(until) {
			return quicVerdict{drop: true}
		}
		delete(g.bad, ip)
	}
	f := g.flows[flow]
	if f != nil {
		f.seen = now
		if f.drop {
			return quicVerdict{drop: true}
		}
	}
	if !parsed || len(segs) == 0 {
		return pass // Initial değil ya da ClientHello taşımıyor
	}
	if f == nil {
		if len(g.flows) >= 2048 {
			for k, old := range g.flows {
				if now.Sub(old.seen) > 2*time.Minute {
					delete(g.flows, k)
				}
			}
			if len(g.flows) >= 4096 {
				clear(g.flows)
			}
		}
		f = &quicFlow{seen: now}
		g.flows[flow] = f
	}
	if f.attempts > 0 && now.Sub(f.start) > 15*time.Second {
		*f = quicFlow{seen: now} // aynı portlardan yeni bir bağlantı
	}
	first := false
	if slices.ContainsFunc(segs, func(s cryptoSeg) bool { return s.off == 0 }) {
		if f.attempts == 0 || now.Sub(f.start) > quicRetryGap {
			f.attempts++
			f.start = now
			first = true
		}
		if f.attempts >= quicGiveUp {
			g.bad[ip] = now.Add(10 * time.Minute)
			log.Printf(tr("QUIC %s yanıt vermiyor, TCP'ye dönülüyor (%s)"), f.host, ip)
			return quicVerdict{drop: true}
		}
	}
	if f.host == "" {
		size := 0
		for _, s := range f.segs {
			size += len(s.data)
		}
		if size < 1<<14 {
			for _, s := range segs {
				f.segs = append(f.segs, cryptoSeg{s.off, append([]byte{}, s.data...)})
			}
		}
		for _, run := range coalesce(f.segs) {
			if a, z, full, ok := scanSNI(run.data); ok && full {
				f.host, f.segs = string(run.data[a:z]), nil
				f.direct = match(r.direct, f.host)
				if !f.direct && r.server && match(r.tunnel, f.host) {
					f.drop = true // TCP'ye dönsün ve tünelden geçsin
					log.Printf(tr("QUIC %s engellendi (tünel listesinde)"), f.host)
					return quicVerdict{drop: true}
				}
				if !f.direct {
					log.Printf(tr("QUIC %s -> parçalama (%s)"), f.host, r.mode)
				}
				break
			}
		}
	}
	if f.direct {
		return pass
	}
	out, ok := q.rewrite(acks, segs, len(d))
	if !ok {
		return pass
	}
	return quicVerdict{
		data: out,
		fake: first && r.mode != quicSplit,
		frag: r.mode == quicFrag && f.attempts < quicNoFrag,
	}
}
