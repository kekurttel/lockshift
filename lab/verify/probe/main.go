package main

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// Instrument R: standalone raw TLS 1.3/1.2 ClientHello probe (spec 06 §9.1).
// Implements T1, T2, T3a, T3b, T4 (4587, 4589, 514), T5, T6, and T8.
// Sends raw ClientHello, parses only the first server flight (ServerHello/HRR or Alert),
// derives no secrets, and closes the connection.

const (
	groupSecP256r1       uint16 = 23
	groupSecP384r1       uint16 = 24
	groupX25519          uint16 = 29
	groupMLKEM1024       uint16 = 514
	groupSecP256MLKEM768 uint16 = 4587
	groupX25519MLKEM768  uint16 = 4588
	groupSecP384MLKEM1024 uint16 = 4589
)

var hrrMagic = [32]byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

func groupName(g uint16) string {
	switch g {
	case 23:
		return "secp256r1(23)"
	case 24:
		return "secp384r1(24)"
	case 29:
		return "X25519(29)"
	case 514:
		return "MLKEM1024(514)"
	case 4587:
		return "SecP256r1MLKEM768(4587)"
	case 4588:
		return "X25519MLKEM768(4588)"
	case 4589:
		return "SecP384r1MLKEM1024(4589)"
	default:
		return fmt.Sprintf("group(%d)", g)
	}
}

type keyShare struct {
	group uint16
	data  []byte
}

func makeShare(g uint16) (keyShare, error) {
	switch g {
	case groupX25519:
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return keyShare{}, err
		}
		return keyShare{group: g, data: k.PublicKey().Bytes()}, nil
	case groupSecP256r1:
		k, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return keyShare{}, err
		}
		return keyShare{group: g, data: k.PublicKey().Bytes()}, nil
	case groupSecP384r1:
		k, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			return keyShare{}, err
		}
		return keyShare{group: g, data: k.PublicKey().Bytes()}, nil
	case groupMLKEM1024:
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return keyShare{}, err
		}
		return keyShare{group: g, data: dk.EncapsulationKey().Bytes()}, nil
	case groupX25519MLKEM768:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return keyShare{}, err
		}
		ek, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return keyShare{}, err
		}
		// draft-ietf-tls-ecdhe-mlkem: ML-KEM-768 ek (1184) || X25519 pub (32) = 1216 bytes
		buf := append(append([]byte{}, dk.EncapsulationKey().Bytes()...), ek.PublicKey().Bytes()...)
		return keyShare{group: g, data: buf}, nil
	case groupSecP256MLKEM768:
		ek, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return keyShare{}, err
		}
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return keyShare{}, err
		}
		// draft-ietf-tls-ecdhe-mlkem: P-256 uncompressed (65) || ML-KEM-768 ek (1184) = 1249 bytes
		buf := append(append([]byte{}, ek.PublicKey().Bytes()...), dk.EncapsulationKey().Bytes()...)
		return keyShare{group: g, data: buf}, nil
	case groupSecP384MLKEM1024:
		ek, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			return keyShare{}, err
		}
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return keyShare{}, err
		}
		// draft-ietf-tls-ecdhe-mlkem: P-384 uncompressed (97) || ML-KEM-1024 ek (1568) = 1665 bytes
		buf := append(append([]byte{}, ek.PublicKey().Bytes()...), dk.EncapsulationKey().Bytes()...)
		return keyShare{group: g, data: buf}, nil
	default:
		return keyShare{}, fmt.Errorf("unsupported share group %d", g)
	}
}

func appendU16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

func appendU24(b []byte, v int) []byte {
	return append(b, byte(v>>16), byte(v>>8), byte(v))
}

func ext(typ uint16, body []byte) []byte {
	out := appendU16(nil, typ)
	out = appendU16(out, uint16(len(body)))
	return append(out, body...)
}

func buildClientHello(sni string, tls13 bool, ciphers []uint16, groups []uint16, shares []keyShare, targetRecordSize int) []byte {
	var body []byte
	body = appendU16(body, 0x0303) // legacy_version TLS 1.2
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body = append(body, rnd...)
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	body = append(body, byte(len(sid)))
	body = append(body, sid...)

	body = appendU16(body, uint16(len(ciphers)*2))
	for _, c := range ciphers {
		body = appendU16(body, c)
	}
	body = append(body, 1, 0) // legacy_compression_methods: null

	var exts []byte
	// SNI (0x0000)
	if sni != "" && net.ParseIP(sni) == nil {
		var sniList []byte
		sniList = append(sniList, 0) // host_name
		sniList = appendU16(sniList, uint16(len(sni)))
		sniList = append(sniList, []byte(sni)...)
		var sniExt []byte
		sniExt = appendU16(sniExt, uint16(len(sniList)))
		sniExt = append(sniExt, sniList...)
		exts = append(exts, ext(0x0000, sniExt)...)
	}
	// supported_groups (0x000a)
	var sg []byte
	sg = appendU16(sg, uint16(len(groups)*2))
	for _, g := range groups {
		sg = appendU16(sg, g)
	}
	exts = append(exts, ext(0x000a, sg)...)

	// ec_point_formats (0x000b) for TLS 1.2 compatibility
	exts = append(exts, ext(0x000b, []byte{1, 0})...)

	// signature_algorithms (0x000d)
	sigAlgs := []uint16{0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601}
	var sa []byte
	sa = appendU16(sa, uint16(len(sigAlgs)*2))
	for _, s := range sigAlgs {
		sa = appendU16(sa, s)
	}
	exts = append(exts, ext(0x000d, sa)...)

	if tls13 {
		// supported_versions (0x002b): TLS 1.3 only (or 1.3+1.2)
		exts = append(exts, ext(0x002b, []byte{4, 0x03, 0x04, 0x03, 0x03})...)
		// psk_key_exchange_modes (0x002d)
		exts = append(exts, ext(0x002d, []byte{1, 1})...)
		// key_share (0x0033)
		var ksList []byte
		for _, sh := range shares {
			ksList = appendU16(ksList, sh.group)
			ksList = appendU16(ksList, uint16(len(sh.data)))
			ksList = append(ksList, sh.data...)
		}
		var ksBody []byte
		ksBody = appendU16(ksBody, uint16(len(ksList)))
		ksBody = append(ksBody, ksList...)
		exts = append(exts, ext(0x0033, ksBody)...)
	}

	// RFC 7685 padding (0x0015) if requested
	curTotal := 5 + 4 + len(body) + 2 + len(exts)
	if targetRecordSize > curTotal+4 {
		padLen := targetRecordSize - curTotal - 4
		exts = append(exts, ext(0x0015, make([]byte, padLen))...)
	}

	body = appendU16(body, uint16(len(exts)))
	body = append(body, exts...)

	hs := []byte{1} // ClientHello
	hs = appendU24(hs, len(body))
	hs = append(hs, body...)

	rec := []byte{22, 0x03, 0x01} // Handshake, legacy record version TLS 1.0
	rec = appendU16(rec, uint16(len(hs)))
	return append(rec, hs...)
}

type probeResult struct {
	sentBytes int
	kind      string // SH, HRR, alert, error, eof
	version   uint16
	cipher    uint16
	group     uint16
	alertDesc byte
	detail    string
}

func sendAndParse(addr string, timeout time.Duration, ch []byte) probeResult {
	res := probeResult{sentBytes: len(ch)}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		res.kind = "error"
		res.detail = err.Error()
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(ch); err != nil {
		res.kind = "error"
		res.detail = err.Error()
		return res
	}
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		res.kind = "error"
		res.detail = err.Error()
		return res
	}
	recType := hdr[0]
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen > 65536 {
		res.kind = "error"
		res.detail = fmt.Sprintf("oversized record %d", recLen)
		return res
	}
	payload := make([]byte, recLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		res.kind = "error"
		res.detail = err.Error()
		return res
	}
	if recType == 21 && len(payload) >= 2 {
		res.kind = "alert"
		res.alertDesc = payload[1]
		res.detail = fmt.Sprintf("level=%d desc=%d", payload[0], payload[1])
		return res
	}
	if recType != 22 || len(payload) < 42 || payload[0] != 2 {
		res.kind = "error"
		res.detail = fmt.Sprintf("unexpected record type=%d hs=%d len=%d", recType, func() int {
			if len(payload) > 0 {
				return int(payload[0])
			}
			return -1
		}(), len(payload))
		return res
	}
	// Parse ServerHello
	shLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	sh := payload[4:]
	if len(sh) < shLen || shLen < 38 {
		res.kind = "error"
		res.detail = "truncated ServerHello"
		return res
	}
	sh = sh[:shLen]
	res.version = binary.BigEndian.Uint16(sh[0:2])
	var rnd [32]byte
	copy(rnd[:], sh[2:34])
	isHRR := rnd == hrrMagic
	pos := 34
	sidLen := int(sh[pos])
	pos += 1 + sidLen
	if pos+3 > len(sh) {
		res.kind = "error"
		res.detail = "truncated ServerHello cipher"
		return res
	}
	res.cipher = binary.BigEndian.Uint16(sh[pos : pos+2])
	pos += 3 // cipher + compression
	if pos+2 <= len(sh) {
		extLen := int(binary.BigEndian.Uint16(sh[pos : pos+2]))
		pos += 2
		end := pos + extLen
		if end > len(sh) {
			end = len(sh)
		}
		for pos+4 <= end {
			et := binary.BigEndian.Uint16(sh[pos : pos+2])
			el := int(binary.BigEndian.Uint16(sh[pos+2 : pos+4]))
			pos += 4
			if pos+el > end {
				break
			}
			eb := sh[pos : pos+el]
			pos += el
			switch et {
			case 0x002b: // supported_versions
				if len(eb) == 2 {
					res.version = binary.BigEndian.Uint16(eb)
				}
			case 0x0033: // key_share
				if isHRR && len(eb) == 2 {
					res.group = binary.BigEndian.Uint16(eb)
				} else if len(eb) >= 4 {
					res.group = binary.BigEndian.Uint16(eb[0:2])
				}
			}
		}
	}
	if isHRR {
		res.kind = "HRR"
	} else {
		res.kind = "SH"
	}
	return res
}

func fmtRes(r probeResult) string {
	switch r.kind {
	case "HRR":
		return fmt.Sprintf("HRR %d (%s)", r.group, groupName(r.group))
	case "SH":
		if r.version == 0x0304 {
			return fmt.Sprintf("SH TLS1.3 cipher=0x%04x group=%d", r.cipher, r.group)
		}
		return fmt.Sprintf("SH 0x%04x cipher=0x%04x", r.version, r.cipher)
	case "alert":
		return fmt.Sprintf("alert %d", r.alertDesc)
	default:
		return fmt.Sprintf("%s(%s)", r.kind, r.detail)
	}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:443", "target host:port")
	sni := flag.String("sni", "localhost", "SNI hostname (empty if IP)")
	timeout := flag.Duration("timeout", 5*time.Second, "per-probe timeout")
	flag.Parse()

	tls13Ciphers := []uint16{0x1302, 0x1301, 0x1303, 0xc02c, 0xc02b, 0xc030, 0xc02f}
	rsaKTCiphers := []uint16{0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f}

	mustShare := func(g uint16) keyShare {
		s, err := makeShare(g)
		if err != nil {
			fmt.Fprintf(os.Stderr, "share err: %v\n", err)
			os.Exit(2)
		}
		return s
	}

	t1CH := buildClientHello(*sni, true, tls13Ciphers, []uint16{groupX25519MLKEM768}, []keyShare{mustShare(groupX25519MLKEM768)}, 0)
	t1 := sendAndParse(*addr, *timeout, t1CH)

	t2CH := buildClientHello(*sni, true, tls13Ciphers, []uint16{groupX25519MLKEM768, groupX25519}, []keyShare{mustShare(groupX25519)}, 0)
	t2 := sendAndParse(*addr, *timeout, t2CH)

	allPQFirst := []uint16{groupX25519MLKEM768, groupSecP384MLKEM1024, groupSecP256MLKEM768, groupMLKEM1024, groupX25519, groupSecP384r1, groupSecP256r1}
	allPQLast := []uint16{groupX25519, groupSecP256r1, groupSecP384r1, groupMLKEM1024, groupSecP256MLKEM768, groupSecP384MLKEM1024, groupX25519MLKEM768}
	t3a := sendAndParse(*addr, *timeout, buildClientHello(*sni, true, tls13Ciphers, allPQFirst, nil, 0))
	t3b := sendAndParse(*addr, *timeout, buildClientHello(*sni, true, tls13Ciphers, allPQLast, nil, 0))

	t4_4587 := sendAndParse(*addr, *timeout, buildClientHello(*sni, true, tls13Ciphers, []uint16{groupSecP256MLKEM768}, []keyShare{mustShare(groupSecP256MLKEM768)}, 0))
	t4_4589 := sendAndParse(*addr, *timeout, buildClientHello(*sni, true, tls13Ciphers, []uint16{groupSecP384MLKEM1024}, []keyShare{mustShare(groupSecP384MLKEM1024)}, 0))
	t4_514 := sendAndParse(*addr, *timeout, buildClientHello(*sni, true, tls13Ciphers, []uint16{groupMLKEM1024}, []keyShare{mustShare(groupMLKEM1024)}, 0))

	t5CH := buildClientHello(*sni, true, tls13Ciphers, []uint16{groupX25519, groupSecP256r1, groupSecP384r1}, []keyShare{mustShare(groupX25519)}, 0)
	t5 := sendAndParse(*addr, *timeout, t5CH)

	t6CH := buildClientHello(*sni, true, tls13Ciphers, []uint16{groupX25519, groupSecP256r1, groupSecP384r1}, []keyShare{mustShare(groupX25519)}, len(t1CH))
	t6 := sendAndParse(*addr, *timeout, t6CH)

	t8CH := buildClientHello(*sni, false, rsaKTCiphers, []uint16{groupX25519, groupSecP256r1}, nil, 0)
	t8 := sendAndParse(*addr, *timeout, t8CH)

	verdict := "unknown"
	switch {
	case t1.kind == "SH" && t1.group == groupX25519MLKEM768 && t2.kind == "HRR" && t2.group == groupX25519MLKEM768 && t5.kind == "alert":
		verdict = "hybrid-only"
	case t1.kind == "SH" && t1.group == groupX25519MLKEM768 && t2.kind == "HRR" && t2.group == groupX25519MLKEM768 && t5.kind == "SH":
		verdict = "hybrid-preferred"
	case t1.kind == "SH" && t1.group == groupX25519MLKEM768 && t2.kind == "SH" && t2.group == groupX25519:
		verdict = "hybrid-supported"
	case (t1.kind == "alert" || (t1.kind == "SH" && t1.version != 0x0304)) && t5.kind == "SH" && t6.kind == "SH":
		verdict = "classical-only"
	case t1.kind == "error" && t5.kind == "SH" && t6.kind == "error":
		verdict = "size-intolerant"
	}

	var t4Parts []string
	if t4_4587.kind == "SH" && t4_4587.group == groupSecP256MLKEM768 {
		t4Parts = append(t4Parts, "4587")
	}
	if t4_4589.kind == "SH" && t4_4589.group == groupSecP384MLKEM1024 {
		t4Parts = append(t4Parts, "4589")
	}
	if t4_514.kind == "SH" && t4_514.group == groupMLKEM1024 {
		t4Parts = append(t4Parts, "514")
	}
	t4Str := strings.Join(t4Parts, ",")
	if t4Str == "" {
		t4Str = "none"
	}

	fmt.Printf("target=%s bytes(T1=%d T5=%d T6=%d)\n", *addr, t1.sentBytes, t5.sentBytes, t6.sentBytes)
	fmt.Printf("  T1 : %s\n", fmtRes(t1))
	fmt.Printf("  T2 : %s\n", fmtRes(t2))
	fmt.Printf("  T3a: %s\n", fmtRes(t3a))
	fmt.Printf("  T3b: %s\n", fmtRes(t3b))
	fmt.Printf("  T4 : supported=[%s] (4587=%s, 4589=%s, 514=%s)\n", t4Str, fmtRes(t4_4587), fmtRes(t4_4589), fmtRes(t4_514))
	fmt.Printf("  T5 : %s\n", fmtRes(t5))
	fmt.Printf("  T6 : %s\n", fmtRes(t6))
	fmt.Printf("  T8 : %s\n", fmtRes(t8))
	fmt.Printf("  VERDICT: %s\n", verdict)
}
