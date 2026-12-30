package pcap

import (
	"crypto/subtle"
	"encoding/binary"
)

const (
	tlsContentTypeHandshake = 22
	tlsHandshakeClientHello = 1
	tlsHandshakeServerHello = 2

	tlsExtServerName        uint16 = 0x0000
	tlsExtSupportedGroups   uint16 = 0x000a
	tlsExtSupportedVersions uint16 = 0x002b
	tlsExtKeyShare          uint16 = 0x0033

	maxTLSRecordLen    = 16384 + 256 // RFC 8446 max ciphertext allowance
	maxTLSHandshakeLen = 65535
	maxTLSListEntries  = 256
)

// hrrSentinel is the RFC 8446 §4.1.3 HelloRetryRequest random sentinel:
// SHA-256("HelloRetryRequest").
var hrrSentinel = [32]byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

type parsedTLSClientHello struct {
	Version         string
	SNI             string
	SupportedGroups []uint16
	KeyShareGroups  []uint16
}

type parsedTLSServerHello struct {
	Version           string
	IsHRR             bool
	HasSelectedGroup  bool
	SelectedGroup     uint16
}

// extractTLSHandshakePayload concatenates consecutive TLS Handshake (contentType=22)
// record payloads from a reassembled TCP byte stream without decrypting anything.
func extractTLSHandshakePayload(stream []byte) (hs []byte, sawTLSRecord bool) {
	if len(stream) < 5 {
		return nil, false
	}
	if stream[0] != tlsContentTypeHandshake || stream[1] != 0x03 || stream[2] > 0x04 {
		return nil, false
	}
	off := 0
	for off+5 <= len(stream) {
		ct := stream[off]
		maj := stream[off+1]
		mn := stream[off+2]
		recLen := int(binary.BigEndian.Uint16(stream[off+3 : off+5]))
		if maj != 0x03 || mn > 0x04 || recLen == 0 || recLen > maxTLSRecordLen {
			break
		}
		if off+5+recLen > len(stream) {
			// Incomplete record: take whatever handshake bytes are already present.
			if ct == tlsContentTypeHandshake {
				sawTLSRecord = true
				hs = append(hs, stream[off+5:]...)
			}
			break
		}
		if ct != tlsContentTypeHandshake {
			// Stop once application data / change cipher spec / alert starts.
			break
		}
		sawTLSRecord = true
		hs = append(hs, stream[off+5:off+5+recLen]...)
		off += 5 + recLen
		if len(hs) >= maxTLSHandshakeLen {
			hs = hs[:maxTLSHandshakeLen]
			break
		}
	}
	return hs, sawTLSRecord
}

// parseTLSStream inspects unencrypted TLS handshake messages in a TCP direction.
// It returns at most the first ClientHello, an optional HelloRetryRequest,
// and the first real ServerHello. Raw payload bytes, randoms, session IDs,
// tickets, and key_share bytes are NEVER retained.
func parseTLSStream(stream []byte) (ch *parsedTLSClientHello, hrr *parsedTLSServerHello, sh *parsedTLSServerHello, sawTLS bool) {
	hs, ok := extractTLSHandshakePayload(stream)
	if !ok || len(hs) < 4 {
		return nil, nil, nil, false
	}
	sawTLS = true
	off := 0
	for off+4 <= len(hs) {
		msgType := hs[off]
		msgLen := int(hs[off+1])<<16 | int(hs[off+2])<<8 | int(hs[off+3])
		if msgLen > maxTLSHandshakeLen || off+4+msgLen > len(hs) {
			break
		}
		body := hs[off+4 : off+4+msgLen]
		switch msgType {
		case tlsHandshakeClientHello:
			if ch == nil {
				ch = parseClientHelloBody(body)
			}
		case tlsHandshakeServerHello:
			parsed := parseServerHelloBody(body)
			if parsed != nil {
				if parsed.IsHRR {
					if hrr == nil {
						hrr = parsed
					}
				} else if sh == nil {
					sh = parsed
				}
			}
		}
		off += 4 + msgLen
	}
	return ch, hrr, sh, sawTLS
}

func parseClientHelloBody(body []byte) *parsedTLSClientHello {
	// legacy_version(2) + random(32) + session_id_len(1)
	if len(body) < 35 {
		return nil
	}
	legacyVer := binary.BigEndian.Uint16(body[0:2])
	if (legacyVer >> 8) != 0x03 {
		return nil
	}
	off := 34 // skip legacy_version(2) and random(32)

	sidLen := int(body[off])
	off++
	if off+sidLen > len(body) {
		return nil
	}
	off += sidLen // drop session_id unread

	if off+2 > len(body) {
		return nil
	}
	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if csLen%2 != 0 || off+csLen > len(body) {
		return nil
	}
	off += csLen // skip cipher suites

	if off+1 > len(body) {
		return nil
	}
	compLen := int(body[off])
	off++
	if off+compLen > len(body) {
		return nil
	}
	off += compLen // skip compression methods

	out := &parsedTLSClientHello{
		Version: TLSVersionName(legacyVer),
	}
	if off == len(body) {
		return out
	}
	if off+2 > len(body) {
		return out
	}
	extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+extTotal > len(body) {
		extTotal = len(body) - off
	}
	exts := body[off : off+extTotal]

	var highestSupported uint16
	for eoff := 0; eoff+4 <= len(exts); {
		extType := binary.BigEndian.Uint16(exts[eoff : eoff+2])
		extLen := int(binary.BigEndian.Uint16(exts[eoff+2 : eoff+4]))
		eoff += 4
		if eoff+extLen > len(exts) {
			break
		}
		extData := exts[eoff : eoff+extLen]
		eoff += extLen

		switch extType {
		case tlsExtServerName:
			if sni := parseSNIExtension(extData); sni != "" && out.SNI == "" {
				out.SNI = sni
			}
		case tlsExtSupportedGroups:
			out.SupportedGroups = parseSupportedGroupsExt(extData)
		case tlsExtKeyShare:
			out.KeyShareGroups = parseClientKeyShareGroups(extData)
		case tlsExtSupportedVersions:
			if v := parseClientSupportedVersions(extData); v > highestSupported {
				highestSupported = v
			}
		}
		// session_ticket (0x0023), pre_shared_key (0x0029), etc. are ignored unread.
	}
	if highestSupported > 0 {
		out.Version = TLSVersionName(highestSupported)
	}
	return out
}

func parseServerHelloBody(body []byte) *parsedTLSServerHello {
	// legacy_version(2) + random(32) + session_id_len(1)
	if len(body) < 35 {
		return nil
	}
	legacyVer := binary.BigEndian.Uint16(body[0:2])
	if (legacyVer >> 8) != 0x03 {
		return nil
	}
	isHRR := subtle.ConstantTimeCompare(body[2:34], hrrSentinel[:]) == 1
	off := 34

	sidLen := int(body[off])
	off++
	if off+sidLen > len(body) {
		return nil
	}
	off += sidLen // drop session_id unread

	// cipher_suite(2) + compression_method(1)
	if off+3 > len(body) {
		return nil
	}
	off += 3

	out := &parsedTLSServerHello{
		Version: TLSVersionName(legacyVer),
		IsHRR:   isHRR,
	}
	if off+2 > len(body) {
		return out
	}
	extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+extTotal > len(body) {
		extTotal = len(body) - off
	}
	exts := body[off : off+extTotal]

	for eoff := 0; eoff+4 <= len(exts); {
		extType := binary.BigEndian.Uint16(exts[eoff : eoff+2])
		extLen := int(binary.BigEndian.Uint16(exts[eoff+2 : eoff+4]))
		eoff += 4
		if eoff+extLen > len(exts) {
			break
		}
		extData := exts[eoff : eoff+extLen]
		eoff += extLen

		switch extType {
		case tlsExtSupportedVersions:
			if len(extData) == 2 {
				v := binary.BigEndian.Uint16(extData[0:2])
				out.Version = TLSVersionName(v)
			}
		case tlsExtKeyShare:
			if isHRR {
				// RFC 8446 §4.2.8: HelloRetryRequest key_share contains only selected_group (2 bytes).
				if len(extData) == 2 {
					out.HasSelectedGroup = true
					out.SelectedGroup = binary.BigEndian.Uint16(extData[0:2])
				}
			} else {
				// ServerHello key_share: group(2) + key_exchange_len(2) + key_exchange bytes (dropped unread).
				if len(extData) >= 4 {
					out.HasSelectedGroup = true
					out.SelectedGroup = binary.BigEndian.Uint16(extData[0:2])
				}
			}
		}
	}
	return out
}

func parseSNIExtension(data []byte) string {
	if len(data) < 2 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) {
		listLen = len(data) - 2
	}
	for off := 2; off+3 <= 2+listLen; {
		nameType := data[off]
		nameLen := int(binary.BigEndian.Uint16(data[off+1 : off+3]))
		off += 3
		if off+nameLen > 2+listLen {
			break
		}
		if nameType == 0x00 {
			return sanitizeSNI(string(data[off : off+nameLen]))
		}
		off += nameLen
	}
	return ""
}

func parseSupportedGroupsExt(data []byte) []uint16 {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen%2 != 0 {
		return nil
	}
	if 2+listLen > len(data) {
		listLen = (len(data) - 2) &^ 1
	}
	count := listLen / 2
	if count > maxTLSListEntries {
		count = maxTLSListEntries
	}
	groups := make([]uint16, 0, count)
	for i := 0; i < count; i++ {
		g := binary.BigEndian.Uint16(data[2+i*2 : 4+i*2])
		if IsGREASE(g) {
			continue
		}
		groups = append(groups, g)
	}
	return groups
}

func parseClientKeyShareGroups(data []byte) []uint16 {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) {
		listLen = len(data) - 2
	}
	var groups []uint16
	for off := 2; off+4 <= 2+listLen && len(groups) < maxTLSListEntries; {
		g := binary.BigEndian.Uint16(data[off : off+2])
		keyLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		off += 4
		if off+keyLen > 2+listLen {
			break
		}
		off += keyLen // drop ephemeral key share bytes unread
		if IsGREASE(g) {
			continue
		}
		groups = append(groups, g)
	}
	return groups
}

func parseClientSupportedVersions(data []byte) uint16 {
	if len(data) < 1 {
		return 0
	}
	listLen := int(data[0])
	if listLen%2 != 0 || 1+listLen > len(data) {
		return 0
	}
	var best uint16
	for off := 1; off+2 <= 1+listLen; off += 2 {
		v := binary.BigEndian.Uint16(data[off : off+2])
		if IsGREASE(v) {
			continue
		}
		if v > best && (v>>8) == 0x03 && (v&0xff) <= 0x04 {
			best = v
		}
	}
	return best
}
