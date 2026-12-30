package pcap

import (
	"bytes"
	"encoding/binary"
	"strings"
)

const (
	sshMsgKexInit       = 20
	maxSSHBannerLen     = 255
	maxSSHPreBannerLine = 8
	maxSSHPacketLen     = 65536
	maxSSHAlgCount      = 256
	maxSSHAlgNameLen    = 128
)

type parsedSSHStream struct {
	Banner      string
	KexAlgs     []string
	HostKeyAlgs []string
	HasKexInit  bool
}

// parseSSHStream extracts an unencrypted SSH-2.0- banner and, when present,
// the KEX & host-key algorithm name-lists from SSH2_MSG_KEXINIT (type 20).
func parseSSHStream(stream []byte) *parsedSSHStream {
	if len(stream) < 8 {
		return nil
	}
	off := 0
	banner := ""
	for lines := 0; lines <= maxSSHPreBannerLine && off < len(stream); lines++ {
		nl := bytes.IndexByte(stream[off:], '\n')
		if nl < 0 {
			// Still allow a trailing banner without newline if it clearly starts with SSH-2.0-.
			rem := stream[off:]
			if bytes.HasPrefix(rem, []byte("SSH-2.0-")) {
				banner = sanitizeText(strings.TrimRight(string(rem), "\r\n"), maxSSHBannerLen)
				off = len(stream)
			}
			break
		}
		if nl > maxSSHBannerLen {
			return nil
		}
		line := bytes.TrimSuffix(stream[off:off+nl], []byte{'\r'})
		off += nl + 1
		if bytes.HasPrefix(line, []byte("SSH-2.0-")) {
			banner = sanitizeText(string(line), maxSSHBannerLen)
			break
		}
		// Pre-banner text lines are only legal before the version string; if the
		// first line doesn't look printable ASCII, this is not an SSH stream.
		if !isPrintableASCII(line) {
			return nil
		}
	}
	if banner == "" {
		return nil
	}
	out := &parsedSSHStream{Banner: banner}

	// Parse RFC 4253 §6 binary packet framing (unencrypted before NEWKEYS).
	if off+6 > len(stream) {
		return out
	}
	pktLen := int(binary.BigEndian.Uint32(stream[off : off+4]))
	if pktLen < 2 || pktLen > maxSSHPacketLen {
		return out
	}
	if off+4+pktLen > len(stream) {
		return out
	}
	padLen := int(stream[off+4])
	payloadLen := pktLen - padLen - 1
	if payloadLen < 1 || 5+payloadLen > 4+pktLen {
		return out
	}
	payload := stream[off+5 : off+5+payloadLen]
	if payload[0] != sshMsgKexInit {
		return out
	}

	// SSH_MSG_KEXINIT: msg_type(1) + cookie(16) + 10 name-lists.
	if len(payload) < 17 {
		return out
	}
	koff := 17
	kexList, next, ok := readSSHNameList(payload, koff)
	if !ok {
		return out
	}
	koff = next
	hostKeyList, _, ok := readSSHNameList(payload, koff)
	if !ok {
		return out
	}
	out.KexAlgs = kexList
	out.HostKeyAlgs = hostKeyList
	out.HasKexInit = true
	return out
}

func readSSHNameList(b []byte, off int) ([]string, int, bool) {
	if off+4 > len(b) {
		return nil, off, false
	}
	n := int(binary.BigEndian.Uint32(b[off : off+4]))
	off += 4
	if n < 0 || off+n > len(b) {
		return nil, off, false
	}
	raw := string(b[off : off+n])
	off += n
	if raw == "" {
		return nil, off, true
	}
	parts := strings.Split(raw, ",")
	if len(parts) > maxSSHAlgCount {
		parts = parts[:maxSSHAlgCount]
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		s := sanitizeText(strings.TrimSpace(p), maxSSHAlgNameLen)
		if s != "" {
			out = append(out, s)
		}
	}
	return out, off, true
}

func isPrintableASCII(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	for _, c := range b {
		if c != '\t' && (c < 0x20 || c > 0x7e) {
			return false
		}
	}
	return true
}

// classifySSHServerKex summarizes a server's offered KEX list.
func classifySSHServerKex(kex []string) string {
	if len(kex) == 0 {
		return "unknown"
	}
	hasHybrid := false
	hasWeak := false
	for _, a := range kex {
		switch ClassifySSHKex(a) {
		case "hybrid-pq":
			hasHybrid = true
		case "weak":
			hasWeak = true
		}
	}
	if hasHybrid {
		return "hybrid-pq"
	}
	if hasWeak {
		return "weak"
	}
	return "classical-only"
}
