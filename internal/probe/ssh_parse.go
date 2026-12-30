package probe

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

// ClientVersionIdentification sent by Lockshift SSH probe (spec 06 §9.3).
const LockshiftSSHBanner = "SSH-2.0-Lockshift"

// SSHKexInit holds the 10 parsed RFC 4253 §7.1 name-lists from SSH_MSG_KEXINIT (type 20).
type SSHKexInit struct {
	KexAlgorithms                  []string `json:"kex_algorithms"`
	ServerHostKeyAlgorithms        []string `json:"server_host_key_algorithms"`
	EncryptionClientToServer       []string `json:"encryption_client_to_server"`
	EncryptionServerToClient       []string `json:"encryption_server_to_client"`
	MACClientToServer              []string `json:"mac_client_to_server"`
	MACServerToClient              []string `json:"mac_server_to_client"`
	CompressionClientToServer      []string `json:"compression_client_to_server"`
	CompressionServerToClient      []string `json:"compression_server_to_client"`
	LanguagesClientToServer        []string `json:"languages_client_to_server"`
	LanguagesServerToClient        []string `json:"languages_server_to_server"`
	FirstKexPacketFollows          bool     `json:"first_kex_packet_follows"`
	TotalAlgorithms                int      `json:"total_algorithms"`
	HasHybridPQKex                 bool     `json:"has_hybrid_pq_kex"`
	HasWeakKex                     bool     `json:"has_weak_kex"`
	HasMLDSAHostKey                bool     `json:"has_mldsa_host_key"`
}

// SSHHostKeyResult records a public host key obtained via a recording HostKeyCallback.
type SSHHostKeyResult struct {
	Algorithm   string `json:"algorithm"`
	KeyFamily   string `json:"key_family"`
	Bits        int    `json:"bits,omitempty"`
	Curve       string `json:"curve,omitempty"`
	Fingerprint string `json:"fingerprint_sha256"`
	Draft       bool   `json:"draft,omitempty"`
}

// SSHProbeResult holds the complete SSH probe result for a host.
type SSHProbeResult struct {
	Banner             string              `json:"banner"`
	PreBannerLines     int                 `json:"pre_banner_lines"`
	KexInit            SSHKexInit          `json:"kex_init"`
	ClientVerdicts     map[string]string   `json:"client_verdicts"` // client name -> negotiated KEX alg (or "none")
	ClientVerdictClass map[string]string   `json:"client_verdict_class"`
	HostKeys           []SSHHostKeyResult  `json:"host_keys,omitempty"`
	Verdict            string              `json:"verdict"` // hybrid-preferred | hybrid-supported | classical-only | weak | protocol-error
	ConnsUsed          int                 `json:"conns_used"`
}

// ClassifySSHKex classifies a single SSH KEX algorithm name per spec 06 §9.3.
func ClassifySSHKex(name string) string {
	switch name {
	case "ext-info-s", "ext-info-c",
		"kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com":
		return "pseudo"
	case "mlkem768x25519-sha256",
		"sntrup761x25519-sha512",
		"sntrup761x25519-sha512@openssh.com",
		"mlkem768nistp256-sha256",
		"mlkem1024nistp384-sha384":
		return "hybrid-pq"
	case "diffie-hellman-group1-sha1",
		"diffie-hellman-group14-sha1",
		"diffie-hellman-group-exchange-sha1":
		return "broken"
	default:
		return "classical"
	}
}

// Named client default KEX preference orders (RFC 4253 §7.1: client's first match wins).
var namedSSHClients = map[string][]string{
	"OpenSSH-10.x": {
		"mlkem768x25519-sha256",
		"sntrup761x25519-sha512",
		"sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256",
		"curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256",
		"diffie-hellman-group16-sha512",
		"diffie-hellman-group18-sha512",
		"diffie-hellman-group14-sha256",
	},
	"OpenSSH-9.6": {
		"sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256",
		"curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256",
		"diffie-hellman-group16-sha512",
		"diffie-hellman-group18-sha512",
		"diffie-hellman-group14-sha256",
	},
	"OpenSSH-8.9": {
		"curve25519-sha256",
		"curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256",
		"diffie-hellman-group16-sha512",
		"diffie-hellman-group18-sha512",
		"diffie-hellman-group14-sha256",
	},
	"PuTTY": {
		"sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256",
		"curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256",
		"diffie-hellman-group16-sha512",
		"diffie-hellman-group14-sha256",
	},
	"x/crypto": {
		"mlkem768x25519-sha256",
		"curve25519-sha256",
		"curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521",
		"diffie-hellman-group14-sha256",
		"diffie-hellman-group16-sha512",
		"diffie-hellman-group14-sha1",
	},
}

// ComputeSSHClientVerdicts computes which KEX algorithm each named client
// selects against serverKex per RFC 4253 §7.1 (first client algorithm present on server).
func ComputeSSHClientVerdicts(serverKex []string) (algByClient map[string]string, classByClient map[string]string) {
	serverSet := make(map[string]struct{}, len(serverKex))
	for _, a := range serverKex {
		if ClassifySSHKex(a) != "pseudo" {
			serverSet[a] = struct{}{}
		}
	}
	algByClient = make(map[string]string, len(namedSSHClients))
	classByClient = make(map[string]string, len(namedSSHClients))
	for client, prefs := range namedSSHClients {
		chosen := "none"
		cls := "none"
		for _, p := range prefs {
			if _, ok := serverSet[p]; ok {
				chosen = p
				cls = ClassifySSHKex(p)
				break
			}
		}
		algByClient[client] = chosen
		classByClient[client] = cls
	}
	return algByClient, classByClient
}

// ReadSSHBanner skips up to MaxSSHPreBannerLines (50) lines capped at
// MaxSSHPreBannerLineLen (255) chars per spec 06 §9.3, returning the SSH-2.0-* banner.
func ReadSSHBanner(r *bufio.Reader) (banner string, preLines int, err error) {
	for i := 0; i <= MaxSSHPreBannerLines; i++ {
		var line []byte
		for {
			chunk, isPrefix, rerr := r.ReadLine()
			if len(line)+len(chunk) > MaxSSHPreBannerLineLen {
				return "", preLines, fmt.Errorf("SSH banner line exceeds %d chars", MaxSSHPreBannerLineLen)
			}
			line = append(line, chunk...)
			if rerr != nil {
				return "", preLines, rerr
			}
			if !isPrefix {
				break
			}
		}
		s := string(bytes.TrimRight(line, "\r"))
		if strings.HasPrefix(s, "SSH-") {
			return s, preLines, nil
		}
		preLines++
	}
	return "", preLines, fmt.Errorf("SSH banner not found within %d pre-banner lines", MaxSSHPreBannerLines)
}

// ReadSSHKexInit reads one unencrypted RFC 4253 binary packet and parses SSH_MSG_KEXINIT (type 20).
// Strictly capped at MaxSSHKEXINITBytes (256 KiB) and MaxSSHKEXAlgs (1000) algorithms.
func ReadSSHKexInit(r io.Reader) (SSHKexInit, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return SSHKexInit{}, err
	}
	pktLen := binary.BigEndian.Uint32(hdr[0:4])
	padLen := int(hdr[4])
	if pktLen == 0 || uint64(pktLen) > MaxSSHKEXINITBytes || int(pktLen) < 1+padLen {
		return SSHKexInit{}, fmt.Errorf("invalid SSH packet length %d (pad %d)", pktLen, padLen)
	}
	payloadLen := int(pktLen) - 1 - padLen
	rest := make([]byte, int(pktLen)-1)
	if _, err := io.ReadFull(r, rest); err != nil {
		return SSHKexInit{}, err
	}
	payload := rest[:payloadLen]
	return ParseSSHKexInitPayload(payload)
}

// ParseSSHKexInitPayload parses the unencrypted payload of SSH_MSG_KEXINIT (msg type 20 + 16-byte cookie + 10 name-lists).
func ParseSSHKexInitPayload(payload []byte) (SSHKexInit, error) {
	var out SSHKexInit
	if len(payload) < 17 {
		return out, errors.New("truncated SSH_MSG_KEXINIT")
	}
	if payload[0] != 20 {
		return out, fmt.Errorf("expected SSH_MSG_KEXINIT (20), got %d", payload[0])
	}
	pos := 1 + 16 // type + cookie
	lists := make([][]string, 10)
	totalAlgs := 0
	for i := 0; i < 10; i++ {
		if pos+4 > len(payload) {
			return out, fmt.Errorf("truncated SSH_MSG_KEXINIT name-list %d", i)
		}
		l := binary.BigEndian.Uint32(payload[pos : pos+4])
		pos += 4
		if uint64(l) > uint64(len(payload)-pos) || uint64(l) > MaxSSHKEXINITBytes {
			return out, fmt.Errorf("invalid SSH_MSG_KEXINIT name-list %d length %d", i, l)
		}
		raw := string(payload[pos : pos+int(l)])
		pos += int(l)
		if raw != "" {
			items := strings.Split(raw, ",")
			totalAlgs += len(items)
			if totalAlgs > MaxSSHKEXAlgs {
				return out, fmt.Errorf("SSH_MSG_KEXINIT exceeded %d algorithms cap", MaxSSHKEXAlgs)
			}
			lists[i] = items
		}
	}
	if pos < len(payload) {
		out.FirstKexPacketFollows = payload[pos] != 0
	}

	out.KexAlgorithms = lists[0]
	out.ServerHostKeyAlgorithms = lists[1]
	out.EncryptionClientToServer = lists[2]
	out.EncryptionServerToClient = lists[3]
	out.MACClientToServer = lists[4]
	out.MACServerToClient = lists[5]
	out.CompressionClientToServer = lists[6]
	out.CompressionServerToClient = lists[7]
	out.LanguagesClientToServer = lists[8]
	out.LanguagesServerToClient = lists[9]
	out.TotalAlgorithms = totalAlgs

	for _, a := range out.KexAlgorithms {
		switch ClassifySSHKex(a) {
		case "hybrid-pq":
			out.HasHybridPQKex = true
		case "broken":
			out.HasWeakKex = true
		}
	}
	for _, hk := range out.ServerHostKeyAlgorithms {
		if hk == "ssh-mldsa44-ed25519" || hk == "ssh-mldsa44-ed25519@openssh.com" {
			out.HasMLDSAHostKey = true
		}
	}
	return out, nil
}

// ExchangeSSHKexInit sends LockshiftSSHBanner, skips pre-banner lines, reads server banner,
// and parses SSH_MSG_KEXINIT without initiating key exchange or authentication.
func ExchangeSSHKexInit(conn net.Conn) (banner string, preLines int, ki SSHKexInit, err error) {
	br := bufio.NewReaderSize(conn, MaxSSHPreBannerLineLen+16)
	if _, err = io.WriteString(conn, LockshiftSSHBanner+"\r\n"); err != nil {
		return "", 0, ki, err
	}
	banner, preLines, err = ReadSSHBanner(br)
	if err != nil {
		return "", preLines, ki, err
	}
	ki, err = ReadSSHKexInit(br)
	if err != nil {
		return banner, preLines, ki, err
	}
	return banner, preLines, ki, nil
}

// SummarizeSSHVerdict returns the overall SSH posture string.
func SummarizeSSHVerdict(ki SSHKexInit, clientClass map[string]string) string {
	if ki.HasWeakKex {
		return "weak"
	}
	if ki.HasHybridPQKex {
		if clientClass["OpenSSH-10.x"] == "hybrid-pq" && clientClass["x/crypto"] == "hybrid-pq" {
			return "hybrid-preferred"
		}
		return "hybrid-supported"
	}
	return "classical-only"
}
