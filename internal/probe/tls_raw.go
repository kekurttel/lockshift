package probe

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

// TLS named group codepoints (RFC 8446, RFC 10024, IANA TLS Supported Groups).
const (
	GroupSecP256r1       uint16 = 23
	GroupSecP384r1       uint16 = 24
	GroupSecP521r1       uint16 = 25
	GroupX25519          uint16 = 29
	GroupX448            uint16 = 30
	GroupMLKEM512        uint16 = 512
	GroupMLKEM768        uint16 = 513
	GroupMLKEM1024       uint16 = 514
	GroupSecP256MLKEM768 uint16 = 4587
	GroupX25519MLKEM768  uint16 = 4588
	GroupSecP384MLKEM1024 uint16 = 4589
)

// TLS protocol versions.
const (
	TLSVersion10 uint16 = 0x0301
	TLSVersion11 uint16 = 0x0302
	TLSVersion12 uint16 = 0x0303
	TLSVersion13 uint16 = 0x0304
)

// RFC 8446 §4.1.3 HelloRetryRequest random sentinel.
var hrrMagic = [32]byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

var (
	tls13Ciphers   = []uint16{0x1302, 0x1301, 0x1303, 0xc02c, 0xc02b, 0xc030, 0xc02f}
	tls12ECDHE     = []uint16{0xc02c, 0xc02b, 0xc030, 0xc02f, 0xcca9, 0xcca8}
	tls12RSAKT     = []uint16{0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f}
	tls12DHE       = []uint16{0x009f, 0x009e, 0x00a3, 0x00a2, 0x006b, 0x0067, 0x0039, 0x0033}
	tlsLegacyAll   = []uint16{0xc02c, 0xc02b, 0xc030, 0xc02f, 0xc014, 0xc013, 0xc00a, 0xc009, 0x0039, 0x0033, 0x0035, 0x002f}
)

// GroupName returns the canonical display name for a TLS supported group ID.
func GroupName(g uint16) string {
	switch g {
	case GroupSecP256r1:
		return "secp256r1"
	case GroupSecP384r1:
		return "secp384r1"
	case GroupSecP521r1:
		return "secp521r1"
	case GroupX25519:
		return "X25519"
	case GroupX448:
		return "X448"
	case GroupMLKEM512:
		return "MLKEM512"
	case GroupMLKEM768:
		return "MLKEM768"
	case GroupMLKEM1024:
		return "MLKEM1024"
	case GroupSecP256MLKEM768:
		return "SecP256r1MLKEM768"
	case GroupX25519MLKEM768:
		return "X25519MLKEM768"
	case GroupSecP384MLKEM1024:
		return "SecP384r1MLKEM1024"
	default:
		return fmt.Sprintf("group(%d)", g)
	}
}

// RawKeyShare holds a TLS 1.3 key_share entry.
type RawKeyShare struct {
	Group uint16
	Data  []byte
}

// MakeKeyShare generates a valid ephemeral key share using Go stdlib crypto.
func MakeKeyShare(g uint16) (RawKeyShare, error) {
	switch g {
	case GroupX25519:
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return RawKeyShare{}, err
		}
		return RawKeyShare{Group: g, Data: k.PublicKey().Bytes()}, nil
	case GroupSecP256r1:
		k, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return RawKeyShare{}, err
		}
		return RawKeyShare{Group: g, Data: k.PublicKey().Bytes()}, nil
	case GroupSecP384r1:
		k, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			return RawKeyShare{}, err
		}
		return RawKeyShare{Group: g, Data: k.PublicKey().Bytes()}, nil
	case GroupMLKEM1024:
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return RawKeyShare{}, err
		}
		return RawKeyShare{Group: g, Data: dk.EncapsulationKey().Bytes()}, nil
	case GroupX25519MLKEM768:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return RawKeyShare{}, err
		}
		ek, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return RawKeyShare{}, err
		}
		// draft-ietf-tls-ecdhe-mlkem / RFC 10024: ML-KEM-768 ek (1184) || X25519 pub (32) = 1216 B
		buf := make([]byte, 0, 1184+32)
		buf = append(buf, dk.EncapsulationKey().Bytes()...)
		buf = append(buf, ek.PublicKey().Bytes()...)
		return RawKeyShare{Group: g, Data: buf}, nil
	case GroupSecP256MLKEM768:
		ek, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return RawKeyShare{}, err
		}
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return RawKeyShare{}, err
		}
		// P-256 uncompressed (65) || ML-KEM-768 ek (1184) = 1249 B
		buf := make([]byte, 0, 65+1184)
		buf = append(buf, ek.PublicKey().Bytes()...)
		buf = append(buf, dk.EncapsulationKey().Bytes()...)
		return RawKeyShare{Group: g, Data: buf}, nil
	case GroupSecP384MLKEM1024:
		ek, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			return RawKeyShare{}, err
		}
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return RawKeyShare{}, err
		}
		// P-384 uncompressed (97) || ML-KEM-1024 ek (1568) = 1665 B
		buf := make([]byte, 0, 97+1568)
		buf = append(buf, ek.PublicKey().Bytes()...)
		buf = append(buf, dk.EncapsulationKey().Bytes()...)
		return RawKeyShare{Group: g, Data: buf}, nil
	default:
		return RawKeyShare{}, fmt.Errorf("unsupported TLS share group %d", g)
	}
}

func appendU16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

func appendU24(b []byte, v int) []byte {
	return append(b, byte(v>>16), byte(v>>8), byte(v))
}

func tlsExt(typ uint16, body []byte) []byte {
	out := make([]byte, 0, 4+len(body))
	out = appendU16(out, typ)
	out = appendU16(out, uint16(len(body)))
	return append(out, body...)
}

// BuildClientHello constructs a raw TLS ClientHello record.
// When maxVersion is TLSVersion13, supported_versions [1.3, 1.2], psk_key_exchange_modes,
// and key_share are included. For legacy versions (1.0/1.1/1.2), legacy_version is set
// appropriately (for 1.2, supported_versions is omitted so TLS 1.2 servers respond normally).
func BuildClientHello(sni string, maxVersion uint16, ciphers []uint16, groups []uint16, shares []RawKeyShare, targetRecordSize int) []byte {
	var body []byte
	legacyVer := uint16(TLSVersion12)
	if maxVersion == TLSVersion10 || maxVersion == TLSVersion11 {
		legacyVer = maxVersion
	}
	body = appendU16(body, legacyVer)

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
	if sni != "" {
		if _, err := netip.ParseAddr(sni); err != nil && net.ParseIP(sni) == nil {
			var sniList []byte
			sniList = append(sniList, 0) // host_name
			sniList = appendU16(sniList, uint16(len(sni)))
			sniList = append(sniList, []byte(sni)...)
			var sniExt []byte
			sniExt = appendU16(sniExt, uint16(len(sniList)))
			sniExt = append(sniExt, sniList...)
			exts = append(exts, tlsExt(0x0000, sniExt)...)
		}
	}

	if len(groups) > 0 {
		var sg []byte
		sg = appendU16(sg, uint16(len(groups)*2))
		for _, g := range groups {
			sg = appendU16(sg, g)
		}
		exts = append(exts, tlsExt(0x000a, sg)...)
	}

	exts = append(exts, tlsExt(0x000b, []byte{1, 0})...) // ec_point_formats

	sigAlgs := []uint16{0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601}
	var sa []byte
	sa = appendU16(sa, uint16(len(sigAlgs)*2))
	for _, s := range sigAlgs {
		sa = appendU16(sa, s)
	}
	exts = append(exts, tlsExt(0x000d, sa)...)

	if maxVersion == TLSVersion13 {
		exts = append(exts, tlsExt(0x002b, []byte{4, 0x03, 0x04, 0x03, 0x03})...) // supported_versions
		exts = append(exts, tlsExt(0x002d, []byte{1, 1})...)                     // psk_key_exchange_modes
		var ksList []byte
		for _, sh := range shares {
			ksList = appendU16(ksList, sh.Group)
			ksList = appendU16(ksList, uint16(len(sh.Data)))
			ksList = append(ksList, sh.Data...)
		}
		var ksBody []byte
		ksBody = appendU16(ksBody, uint16(len(ksList)))
		ksBody = append(ksBody, ksList...)
		exts = append(exts, tlsExt(0x0033, ksBody)...)
	}

	// RFC 7685 padding (0x0015) to match targetRecordSize exactly where possible.
	curTotal := 5 + 4 + len(body) + 2 + len(exts)
	if targetRecordSize > curTotal+4 {
		padLen := targetRecordSize - curTotal - 4
		exts = append(exts, tlsExt(0x0015, make([]byte, padLen))...)
	}

	body = appendU16(body, uint16(len(exts)))
	body = append(body, exts...)

	hs := make([]byte, 0, 4+len(body))
	hs = append(hs, 1) // ClientHello
	hs = appendU24(hs, len(body))
	hs = append(hs, body...)

	rec := make([]byte, 0, 5+len(hs))
	rec = append(rec, 22, 0x03, 0x01)
	if maxVersion == TLSVersion10 || maxVersion == TLSVersion11 {
		rec[2] = byte(maxVersion & 0xff)
	}
	rec = appendU16(rec, uint16(len(hs)))
	return append(rec, hs...)
}

// FlightResult holds the parsed first server flight from Instrument R.
type FlightResult struct {
	ProbeID    string `json:"probe_id"`
	SentBytes  int    `json:"sent_bytes"`
	Kind       string `json:"kind"` // SH, HRR, alert, error, protocol-error
	Version    uint16 `json:"version,omitempty"`
	Cipher     uint16 `json:"cipher,omitempty"`
	Group      uint16 `json:"group,omitempty"`
	DHEPrimeBits int  `json:"dhe_prime_bits,omitempty"`
	AlertLevel byte   `json:"alert_level,omitempty"`
	AlertDesc  byte   `json:"alert_desc,omitempty"`
	Detail     string `json:"detail,omitempty"`
	RawHex     string `json:"raw_hex,omitempty"`
}

// ParseServerFlight parses raw TLS record bytes (up to MaxTLSFlightBytes) into a FlightResult.
// If offeredGroups is non-empty and the server returns an HRR for a group not in offeredGroups,
// Kind is set to "protocol-error" per spec 06 §9.1.
// If parseSKE is true and the server responds with TLS 1.2 ServerHello, it also inspects
// subsequent handshake messages in the flight for ServerKeyExchange (ECDHE curve / DHE prime bits).
func ParseServerFlight(data []byte, offeredGroups []uint16, parseSKE bool) FlightResult {
	res := FlightResult{}
	if len(data) > MaxTLSFlightBytes {
		res.Kind = "protocol-error"
		res.Detail = fmt.Sprintf("flight exceeds %d bytes", MaxTLSFlightBytes)
		return res
	}
	if len(data) < 5 {
		res.Kind = "error"
		res.Detail = "truncated TLS record header"
		return res
	}

	pos := 0
	var hsBuf []byte
	gotSH := false

	for pos+5 <= len(data) {
		recType := data[pos]
		recLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
		pos += 5
		if recLen > 16384+2048 || pos+recLen > len(data) {
			if !gotSH {
				res.Kind = "protocol-error"
				res.Detail = fmt.Sprintf("invalid or truncated TLS record len=%d", recLen)
				return res
			}
			break
		}
		payload := data[pos : pos+recLen]
		pos += recLen

		if recType == 21 { // Alert
			if len(payload) < 2 {
				res.Kind = "protocol-error"
				res.Detail = "truncated alert record"
				return res
			}
			res.Kind = "alert"
			res.AlertLevel = payload[0]
			res.AlertDesc = payload[1]
			res.Detail = fmt.Sprintf("level=%d desc=%d", payload[0], payload[1])
			return res
		}
		if recType != 22 { // Handshake
			if !gotSH {
				res.Kind = "protocol-error"
				res.Detail = fmt.Sprintf("unexpected record type=%d", recType)
				return res
			}
			break
		}
		hsBuf = append(hsBuf, payload...)
		if !gotSH && len(hsBuf) >= 4 && hsBuf[0] == 2 {
			shLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
			if 4+shLen <= len(hsBuf) {
				res = parseServerHelloBody(hsBuf[4:4+shLen], offeredGroups)
				gotSH = true
				if !parseSKE || res.Kind != "SH" || res.Version == TLSVersion13 {
					return res
				}
			}
		}
	}

	if !gotSH {
		res.Kind = "error"
		res.Detail = "incomplete ServerHello"
		return res
	}

	// Parse TLS 1.2 handshake messages after ServerHello to locate ServerKeyExchange (type 12).
	if parseSKE && res.Kind == "SH" && res.Version != TLSVersion13 {
		hp := 0
		for hp+4 <= len(hsBuf) {
			msgType := hsBuf[hp]
			msgLen := int(hsBuf[hp+1])<<16 | int(hsBuf[hp+2])<<8 | int(hsBuf[hp+3])
			hp += 4
			if hp+msgLen > len(hsBuf) {
				break
			}
			msg := hsBuf[hp : hp+msgLen]
			hp += msgLen
			if msgType == 12 { // ServerKeyExchange
				parseServerKeyExchange(msg, &res)
				break
			}
			if msgType == 14 { // ServerHelloDone
				break
			}
		}
	}

	return res
}

func parseServerHelloBody(sh []byte, offeredGroups []uint16) FlightResult {
	var res FlightResult
	if len(sh) < 38 {
		res.Kind = "protocol-error"
		res.Detail = "truncated ServerHello"
		return res
	}
	res.Version = binary.BigEndian.Uint16(sh[0:2])
	var rnd [32]byte
	copy(rnd[:], sh[2:34])
	isHRR := bytes.Equal(rnd[:], hrrMagic[:])

	pos := 34
	sidLen := int(sh[pos])
	pos++
	if pos+sidLen+3 > len(sh) {
		res.Kind = "protocol-error"
		res.Detail = "truncated ServerHello session_id/cipher"
		return res
	}
	pos += sidLen
	res.Cipher = binary.BigEndian.Uint16(sh[pos : pos+2])
	pos += 3 // cipher + compression

	if pos+2 <= len(sh) {
		extLen := int(binary.BigEndian.Uint16(sh[pos : pos+2]))
		pos += 2
		if pos+extLen > len(sh) {
			res.Kind = "protocol-error"
			res.Detail = "truncated ServerHello extensions"
			return res
		}
		end := pos + extLen
		for pos+4 <= end {
			et := binary.BigEndian.Uint16(sh[pos : pos+2])
			el := int(binary.BigEndian.Uint16(sh[pos+2 : pos+4]))
			pos += 4
			if pos+el > end {
				res.Kind = "protocol-error"
				res.Detail = "truncated ServerHello extension body"
				return res
			}
			eb := sh[pos : pos+el]
			pos += el
			switch et {
			case 0x002b: // supported_versions
				if len(eb) != 2 {
					res.Kind = "protocol-error"
					res.Detail = "malformed supported_versions"
					return res
				}
				res.Version = binary.BigEndian.Uint16(eb)
			case 0x0033: // key_share
				if isHRR {
					if len(eb) != 2 {
						res.Kind = "protocol-error"
						res.Detail = "malformed HRR key_share"
						return res
					}
					res.Group = binary.BigEndian.Uint16(eb)
				} else if len(eb) >= 4 {
					res.Group = binary.BigEndian.Uint16(eb[0:2])
				} else {
					res.Kind = "protocol-error"
					res.Detail = "malformed SH key_share"
					return res
				}
			}
		}
	}

	if isHRR {
		if len(offeredGroups) > 0 && !containsU16(offeredGroups, res.Group) {
			res.Kind = "protocol-error"
			res.Detail = fmt.Sprintf("HRR requested unoffered group %d", res.Group)
			return res
		}
		res.Kind = "HRR"
		return res
	}
	res.Kind = "SH"
	return res
}

func parseServerKeyExchange(msg []byte, res *FlightResult) {
	if len(msg) < 4 {
		return
	}
	// ECDHE ServerECDHParams: curve_type(1) == 3 (named_curve), named_curve(2)
	if isECDHECipher(res.Cipher) && msg[0] == 3 {
		res.Group = binary.BigEndian.Uint16(msg[1:3])
		return
	}
	// DHE ServerDHParams: dh_p length(2), dh_p bytes
	if isDHECipher(res.Cipher) {
		pLen := int(binary.BigEndian.Uint16(msg[0:2]))
		if 2+pLen <= len(msg) && pLen > 0 {
			// Compute exact bit length of big-endian dh_p.
			p := msg[2 : 2+pLen]
			for len(p) > 0 && p[0] == 0 {
				p = p[1:]
			}
			if len(p) > 0 {
				bits := (len(p) - 1) * 8
				top := p[0]
				for top > 0 {
					bits++
					top >>= 1
				}
				res.DHEPrimeBits = bits
			}
		}
	}
}

func isECDHECipher(c uint16) bool {
	return containsU16(tls12ECDHE, c)
}

func isDHECipher(c uint16) bool {
	return containsU16(tls12DHE, c)
}

func containsU16(s []uint16, v uint16) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// readFirstFlight reads TLS records from conn up to MaxTLSFlightBytes.
// When readUntilSHD is true, it keeps reading until ServerHelloDone (14), Alert, or error.
func readFirstFlight(conn net.Conn, readUntilSHD bool) ([]byte, error) {
	var raw []byte
	hdr := make([]byte, 5)
	gotSH := false
	isTLS12 := false

	for len(raw) < MaxTLSFlightBytes {
		if _, err := io.ReadFull(conn, hdr); err != nil {
			if gotSH {
				return raw, nil
			}
			return raw, err
		}
		recType := hdr[0]
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen > 16384+2048 || len(raw)+5+recLen > MaxTLSFlightBytes {
			return raw, fmt.Errorf("TLS record exceeds cap (len=%d)", recLen)
		}
		payload := make([]byte, recLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			if gotSH {
				return raw, nil
			}
			return raw, err
		}
		raw = append(raw, hdr...)
		raw = append(raw, payload...)

		if recType == 21 { // Alert
			return raw, nil
		}
		if recType != 22 {
			return raw, nil
		}
		if !readUntilSHD {
			return raw, nil
		}
		// Inspect whether we have ServerHello and whether it's TLS 1.3 or reached ServerHelloDone.
		if !gotSH && len(payload) >= 4 && payload[0] == 2 {
			shLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
			if 4+shLen <= len(payload) {
				tmp := parseServerHelloBody(payload[4:4+shLen], nil)
				gotSH = true
				isTLS12 = tmp.Kind == "SH" && tmp.Version != TLSVersion13
				if !isTLS12 {
					return raw, nil
				}
			}
		}
		if gotSH && isTLS12 && containsServerHelloDone(raw) {
			return raw, nil
		}
		if gotSH && isTLS12 && containsSKE(raw) {
			// We already have ServerKeyExchange for T7/T9.
			return raw, nil
		}
	}
	return raw, nil
}

func iterHandshakeMsgs(raw []byte, fn func(msgType byte, body []byte) bool) {
	var hs []byte
	pos := 0
	for pos+5 <= len(raw) {
		rt := raw[pos]
		rl := int(binary.BigEndian.Uint16(raw[pos+3 : pos+5]))
		pos += 5
		if pos+rl > len(raw) {
			break
		}
		if rt == 22 {
			hs = append(hs, raw[pos:pos+rl]...)
		}
		pos += rl
	}
	hp := 0
	for hp+4 <= len(hs) {
		mt := hs[hp]
		ml := int(hs[hp+1])<<16 | int(hs[hp+2])<<8 | int(hs[hp+3])
		hp += 4
		if hp+ml > len(hs) {
			break
		}
		if !fn(mt, hs[hp:hp+ml]) {
			return
		}
		hp += ml
	}
}

func containsServerHelloDone(raw []byte) bool {
	found := false
	iterHandshakeMsgs(raw, func(mt byte, _ []byte) bool {
		if mt == 14 {
			found = true
			return false
		}
		return true
	})
	return found
}

func containsSKE(raw []byte) bool {
	found := false
	iterHandshakeMsgs(raw, func(mt byte, _ []byte) bool {
		if mt == 12 {
			found = true
			return false
		}
		return true
	})
	return found
}

// SendRawProbe dials a pinned IP (or via optional wrapConn for STARTTLS),
// writes ch, and parses the first server flight.
func SendRawProbe(
	ctx context.Context,
	pinned netip.Addr,
	port int,
	connTimeout time.Duration,
	probeID string,
	ch []byte,
	offeredGroups []uint16,
	readSKE bool,
	wrapConn func(net.Conn) (net.Conn, error),
) FlightResult {
	res := FlightResult{ProbeID: probeID, SentBytes: len(ch)}
	conn, err := DialPinned(ctx, pinned, port, connTimeout)
	if err != nil {
		res.Kind = "error"
		res.Detail = err.Error()
		return res
	}
	defer func() { _ = conn.Close() }()

	if wrapConn != nil {
		wconn, werr := wrapConn(conn)
		if werr != nil {
			res.Kind = "error"
			res.Detail = fmt.Sprintf("starttls: %v", werr)
			return res
		}
		conn = wconn
	}

	_ = conn.SetDeadline(time.Now().Add(connTimeout))
	if _, err := conn.Write(ch); err != nil {
		res.Kind = "error"
		res.Detail = err.Error()
		return res
	}
	raw, rerr := readFirstFlight(conn, readSKE)
	if len(raw) == 0 && rerr != nil {
		res.Kind = "error"
		res.Detail = rerr.Error()
		return res
	}
	parsed := ParseServerFlight(raw, offeredGroups, readSKE)
	parsed.ProbeID = probeID
	parsed.SentBytes = len(ch)
	return parsed
}

// TLSVerdictSummary holds the complete Instrument R output for a host.
type TLSVerdictSummary struct {
	Verdict        string                  `json:"verdict"`
	Stable         bool                    `json:"stable"`
	UnstableProbes []string                `json:"unstable_probes,omitempty"`
	ServerOrder    *bool                   `json:"server_order,omitempty"`
	T3Choice       uint16                  `json:"t3_choice,omitempty"`
	SupportedPQ    []uint16                `json:"supported_pq,omitempty"`
	RSAKTAccepted  bool                    `json:"rsa_kt_accepted"`
	TLS12Accepted  bool                    `json:"tls12_accepted"`
	TLS12Curve     uint16                  `json:"tls12_curve,omitempty"`
	DHEAccepted    bool                    `json:"dhe_accepted"`
	DHEPrimeBits   int                     `json:"dhe_prime_bits,omitempty"`
	OldTLS10       bool                    `json:"old_tls10_accepted"`
	OldTLS11       bool                    `json:"old_tls11_accepted"`
	ConnsUsed      int                     `json:"conns_used"`
	Probes         map[string]FlightResult `json:"probes"`
}

// ClassifyTLSVerdict implements the exact verdict table in spec 06 §9.1.
func ClassifyTLSVerdict(probes map[string]FlightResult) string {
	t1 := probes["T1"]
	t2 := probes["T2"]
	t5 := probes["T5"]
	t6 := probes["T6"]
	t4_4589 := probes["T4_4589"]
	t4_514 := probes["T4_514"]

	for _, id := range []string{"T1", "T2", "T3a", "T3b", "T5", "T6", "T4_4587", "T4_4589", "T4_514"} {
		if p, ok := probes[id]; ok && p.Kind == "protocol-error" {
			return "protocol-error"
		}
	}

	switch {
	case t1.Kind == "SH" && t1.Version == TLSVersion13 && t1.Group == GroupX25519MLKEM768 &&
		t2.Kind == "HRR" && t2.Group == GroupX25519MLKEM768 &&
		t5.Kind == "alert":
		return "hybrid-only"
	case t1.Kind == "SH" && t1.Version == TLSVersion13 && t1.Group == GroupX25519MLKEM768 &&
		t2.Kind == "HRR" && t2.Group == GroupX25519MLKEM768 &&
		t5.Kind == "SH":
		return "hybrid-preferred"
	case t1.Kind == "SH" && t1.Version == TLSVersion13 && t1.Group == GroupX25519MLKEM768 &&
		t2.Kind == "SH" && t2.Group == GroupX25519:
		return "hybrid-supported"
	case (t1.Kind == "alert" || t1.Kind == "error") &&
		(t2.Kind == "alert" || t2.Kind == "error") &&
		(t5.Kind == "alert" || t5.Kind == "error"):
		if t4_4589.Kind == "SH" && t4_4589.Version == TLSVersion13 && t4_4589.Group == GroupSecP384MLKEM1024 {
			return "cnsa-hybrid-only"
		}
		if t4_514.Kind == "SH" && t4_514.Version == TLSVersion13 && t4_514.Group == GroupMLKEM1024 {
			return "cnsa-pure-only"
		}
	case (t1.Kind == "alert" || (t1.Kind == "SH" && t1.Version != TLSVersion13)) &&
		t5.Kind == "SH" && t6.Kind == "SH":
		if t5.Version != TLSVersion13 {
			return "off-protocol"
		}
		return "classical-only"
	case t1.Kind == "error" && t5.Kind == "SH" && t6.Kind == "error":
		return "size-intolerant"
	case t1.Kind == "SH" && t1.Version != TLSVersion13 && t5.Kind == "SH" && t5.Version != TLSVersion13:
		return "off-protocol"
	}

	// Fallback: if T5 returned TLS 1.2 ServerHello without TLS 1.3 and T1 was alert/non-1.3.
	if t5.Kind == "SH" && t5.Version != TLSVersion13 && (t1.Kind == "alert" || (t1.Kind == "SH" && t1.Version != TLSVersion13)) {
		return "off-protocol"
	}
	return "unknown"
}

// RunInstrumentR executes T1–T10 against a pre-validated pinned IP address
// respecting the strict per-host connection budget.
func RunInstrumentR(
	ctx context.Context,
	pinned netip.Addr,
	port int,
	sni string,
	connTimeout time.Duration,
	budget *connBudget,
	wrapConn func(net.Conn) (net.Conn, error),
) (*TLSVerdictSummary, error) {
	if connTimeout <= 0 {
		connTimeout = DefaultConnTimeout
	}
	if budget == nil {
		budget = newConnBudget(MaxConnsPerHost)
	}

	mustShare := func(g uint16) (RawKeyShare, error) {
		return MakeKeyShare(g)
	}

	s4588, err := mustShare(GroupX25519MLKEM768)
	if err != nil {
		return nil, err
	}
	s29, err := mustShare(GroupX25519)
	if err != nil {
		return nil, err
	}
	s4587, err := mustShare(GroupSecP256MLKEM768)
	if err != nil {
		return nil, err
	}
	s4589, err := mustShare(GroupSecP384MLKEM1024)
	if err != nil {
		return nil, err
	}
	s514, err := mustShare(GroupMLKEM1024)
	if err != nil {
		return nil, err
	}

	t1Groups := []uint16{GroupX25519MLKEM768}
	t1CH := BuildClientHello(sni, TLSVersion13, tls13Ciphers, t1Groups, []RawKeyShare{s4588}, 0)

	t2Groups := []uint16{GroupX25519MLKEM768, GroupX25519}
	t2CH := BuildClientHello(sni, TLSVersion13, tls13Ciphers, t2Groups, []RawKeyShare{s29}, 0)

	allPQFirst := []uint16{GroupX25519MLKEM768, GroupSecP384MLKEM1024, GroupSecP256MLKEM768, GroupMLKEM1024, GroupX25519, GroupSecP384r1, GroupSecP256r1}
	allPQLast := []uint16{GroupX25519, GroupSecP256r1, GroupSecP384r1, GroupMLKEM1024, GroupSecP256MLKEM768, GroupSecP384MLKEM1024, GroupX25519MLKEM768}

	t5Groups := []uint16{GroupX25519, GroupSecP256r1, GroupSecP384r1}
	t5CH := BuildClientHello(sni, TLSVersion13, tls13Ciphers, t5Groups, []RawKeyShare{s29}, 0)
	t6CH := BuildClientHello(sni, TLSVersion13, tls13Ciphers, t5Groups, []RawKeyShare{s29}, len(t1CH))

	type probeSpec struct {
		id      string
		ch      []byte
		groups  []uint16
		readSKE bool
	}

	specs := []probeSpec{
		{id: "T1", ch: t1CH, groups: t1Groups},
		{id: "T2", ch: t2CH, groups: t2Groups},
		{id: "T5", ch: t5CH, groups: t5Groups},
		{id: "T6", ch: t6CH, groups: t5Groups},
		{id: "T8", ch: BuildClientHello(sni, TLSVersion12, tls12RSAKT, []uint16{GroupX25519, GroupSecP256r1}, nil, 0)},
		{id: "T3a", ch: BuildClientHello(sni, TLSVersion13, tls13Ciphers, allPQFirst, nil, 0), groups: allPQFirst},
		{id: "T3b", ch: BuildClientHello(sni, TLSVersion13, tls13Ciphers, allPQLast, nil, 0), groups: allPQLast},
		{id: "T4_4587", ch: BuildClientHello(sni, TLSVersion13, tls13Ciphers, []uint16{GroupSecP256MLKEM768}, []RawKeyShare{s4587}, 0), groups: []uint16{GroupSecP256MLKEM768}},
		{id: "T4_4589", ch: BuildClientHello(sni, TLSVersion13, tls13Ciphers, []uint16{GroupSecP384MLKEM1024}, []RawKeyShare{s4589}, 0), groups: []uint16{GroupSecP384MLKEM1024}},
		{id: "T4_514", ch: BuildClientHello(sni, TLSVersion13, tls13Ciphers, []uint16{GroupMLKEM1024}, []RawKeyShare{s514}, 0), groups: []uint16{GroupMLKEM1024}},
		{id: "T7", ch: BuildClientHello(sni, TLSVersion12, tls12ECDHE, []uint16{GroupX25519, GroupSecP256r1, GroupSecP384r1}, nil, 0), readSKE: true},
		{id: "T9", ch: BuildClientHello(sni, TLSVersion12, tls12DHE, nil, nil, 0), readSKE: true},
		{id: "T10_11", ch: BuildClientHello(sni, TLSVersion11, tlsLegacyAll, []uint16{GroupSecP256r1, GroupSecP384r1}, nil, 0)},
		{id: "T10_10", ch: BuildClientHello(sni, TLSVersion10, tlsLegacyAll, []uint16{GroupSecP256r1, GroupSecP384r1}, nil, 0)},
	}

	out := &TLSVerdictSummary{
		Stable: true,
		Probes: make(map[string]FlightResult, len(specs)),
	}
	startUsed := budget.used

	for _, sp := range specs {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if err := budget.take(); err != nil {
			break
		}
		// Refresh ephemeral shares? Already valid per connection; note T10_10 can skip
		// if budget is tight and caller needs T11/T12 — handled by ordering specs.
		r := SendRawProbe(ctx, pinned, port, connTimeout, sp.id, sp.ch, sp.groups, sp.readSKE, wrapConn)
		out.Probes[sp.id] = r
		// Skip T10_10 if T10_11 wasn't accepted and only 1 connection remains (saves room for T11).
		if sp.id == "T10_11" && r.Kind != "SH" && budget.remaining() <= 1 {
			break
		}
	}

	out.ConnsUsed = budget.used - startUsed
	populateTLSSummary(out)
	return out, nil
}

// RunConsistencyCheck repeats the critical verdict-determining probes
// (T1, T2, T5, T8) `repeats` times (default 3 per AT-21 / spec 14 §7.4) and
// reports any disagreement as mixed/unstable.
func RunConsistencyCheck(
	ctx context.Context,
	pinned netip.Addr,
	port int,
	sni string,
	connTimeout time.Duration,
	repeats int,
	budget *connBudget,
	wrapConn func(net.Conn) (net.Conn, error),
	t11Fn func(context.Context) (string, error),
) (stable bool, unstable []string, first map[string]FlightResult, err error) {
	if repeats < 1 {
		repeats = 3
	}
	if connTimeout <= 0 {
		connTimeout = DefaultConnTimeout
	}
	if budget == nil {
		budget = newConnBudget(MaxConnsPerHost)
	}

	s4588, err := MakeKeyShare(GroupX25519MLKEM768)
	if err != nil {
		return false, nil, nil, err
	}
	s29, err := MakeKeyShare(GroupX25519)
	if err != nil {
		return false, nil, nil, err
	}

	specs := []struct {
		id     string
		ch     []byte
		groups []uint16
	}{
		{"T1", BuildClientHello(sni, TLSVersion13, tls13Ciphers, []uint16{GroupX25519MLKEM768}, []RawKeyShare{s4588}, 0), []uint16{GroupX25519MLKEM768}},
		{"T2", BuildClientHello(sni, TLSVersion13, tls13Ciphers, []uint16{GroupX25519MLKEM768, GroupX25519}, []RawKeyShare{s29}, 0), []uint16{GroupX25519MLKEM768, GroupX25519}},
		{"T5", BuildClientHello(sni, TLSVersion13, tls13Ciphers, []uint16{GroupX25519, GroupSecP256r1, GroupSecP384r1}, []RawKeyShare{s29}, 0), []uint16{GroupX25519, GroupSecP256r1, GroupSecP384r1}},
		{"T8", BuildClientHello(sni, TLSVersion12, tls12RSAKT, []uint16{GroupX25519, GroupSecP256r1}, nil, 0), nil},
	}

	sig := func(r FlightResult) string {
		return fmt.Sprintf("%s:%d:%d:%d", r.Kind, r.Version, r.Group, r.AlertDesc)
	}

	first = make(map[string]FlightResult, len(specs))
	seenSig := make(map[string]string, len(specs))
	unstableSet := make(map[string]bool)
	var firstT11 string

	for _, sp := range specs {
		if ctx.Err() != nil {
			return false, nil, first, ctx.Err()
		}
		for round := 0; round < repeats; round++ {
			if err := budget.take(); err != nil {
				if errors.Is(err, ErrConnBudget) {
					break
				}
				return false, nil, first, err
			}
			r := SendRawProbe(ctx, pinned, port, connTimeout, sp.id, sp.ch, sp.groups, false, wrapConn)
			s := sig(r)
			if round == 0 {
				first[sp.id] = r
				seenSig[sp.id] = s
			} else if seenSig[sp.id] != s {
				unstableSet[sp.id] = true
			}
		}
	}
	if t11Fn != nil {
		for round := 0; round < repeats; round++ {
			if err := budget.take(); err == nil {
				fp, _ := t11Fn(ctx)
				if round == 0 {
					firstT11 = fp
				} else if fp != firstT11 {
					unstableSet["T11"] = true
				}
			}
		}
	}

	for _, id := range []string{"T1", "T2", "T5", "T8", "T11"} {
		if unstableSet[id] {
			unstable = append(unstable, id)
		}
	}
	return len(unstable) == 0, unstable, first, nil
}

func populateTLSSummary(s *TLSVerdictSummary) {
	s.Verdict = ClassifyTLSVerdict(s.Probes)

	t3a := s.Probes["T3a"]
	t3b := s.Probes["T3b"]
	if t3a.Kind == "HRR" && t3b.Kind == "HRR" {
		order := t3a.Group == t3b.Group
		s.ServerOrder = &order
		if order {
			s.T3Choice = t3a.Group
		}
	}

	var pq []uint16
	if p := s.Probes["T4_4587"]; p.Kind == "SH" && p.Group == GroupSecP256MLKEM768 {
		pq = append(pq, GroupSecP256MLKEM768)
	}
	if p := s.Probes["T4_4589"]; p.Kind == "SH" && p.Group == GroupSecP384MLKEM1024 {
		pq = append(pq, GroupSecP384MLKEM1024)
	}
	if p := s.Probes["T4_514"]; p.Kind == "SH" && p.Group == GroupMLKEM1024 {
		pq = append(pq, GroupMLKEM1024)
	}
	s.SupportedPQ = pq

	if p := s.Probes["T8"]; p.Kind == "SH" && p.Version == TLSVersion12 {
		s.RSAKTAccepted = true
	}
	if p := s.Probes["T7"]; p.Kind == "SH" && p.Version == TLSVersion12 {
		s.TLS12Accepted = true
		s.TLS12Curve = p.Group
	}
	if p := s.Probes["T9"]; p.Kind == "SH" && p.Version == TLSVersion12 {
		s.DHEAccepted = true
		s.DHEPrimeBits = p.DHEPrimeBits
	}
	if p := s.Probes["T10_11"]; p.Kind == "SH" && p.Version == TLSVersion11 {
		s.OldTLS11 = true
	}
	if p := s.Probes["T10_10"]; p.Kind == "SH" && p.Version == TLSVersion10 {
		s.OldTLS10 = true
	}
}

// FormatTLSSummary returns a concise human-readable line summary for Instrument R.
func (s *TLSVerdictSummary) FormatTLSSummary() string {
	var parts []string
	parts = append(parts, "verdict="+s.Verdict)
	if !s.Stable {
		parts = append(parts, "unstable="+strings.Join(s.UnstableProbes, ","))
	}
	if s.RSAKTAccepted {
		parts = append(parts, "NET-TLS-RSAKT")
	}
	if s.OldTLS10 || s.OldTLS11 {
		parts = append(parts, "NET-TLS-OLD-WEAK")
	}
	if s.DHEAccepted && s.DHEPrimeBits > 0 && s.DHEPrimeBits < 2048 {
		parts = append(parts, fmt.Sprintf("DHE-%d-WEAK", s.DHEPrimeBits))
	}
	return strings.Join(parts, " ")
}
