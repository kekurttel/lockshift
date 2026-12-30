package pcap

import (
	"fmt"
	"strings"
)

// PrivacyNotice is included in every analysis output (text, markdown, JSON).
const PrivacyNotice = "Offline passive observation — no decryption, no certificate verification, no live capture."

// Default hostile-input caps for offline PCAP analysis.
const (
	DefaultMaxFileBytes    int64 = 64 << 20 // 64 MiB
	DefaultMaxFlows              = 16384
	DefaultMaxSnaplen      uint32 = 262144 // 256 KiB per packet
	DefaultMaxBytesPerFlow       = 64 << 10 // 64 KiB per direction
	DefaultMaxOOOSegments        = 8
)

// Classic libpcap link-layer header types (DLT_*).
const (
	LinkTypeNull     uint32 = 0   // DLT_NULL (BSD loopback)
	LinkTypeEthernet uint32 = 1   // DLT_EN10MB
	LinkTypeRaw      uint32 = 101 // DLT_RAW
	LinkTypeLinuxSLL uint32 = 113 // DLT_LINUX_SLL
)

// Options configures bounded offline PCAP parsing.
// Zero values fall back to safe defaults.
type Options struct {
	MaxFileBytes    int64
	MaxFlows        int
	MaxSnaplen      uint32
	MaxBytesPerFlow int
	MaxOOOSegments  int
}

func (o Options) withDefaults() Options {
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = DefaultMaxFileBytes
	}
	if o.MaxFlows <= 0 {
		o.MaxFlows = DefaultMaxFlows
	}
	if o.MaxSnaplen == 0 {
		o.MaxSnaplen = DefaultMaxSnaplen
	}
	if o.MaxBytesPerFlow <= 0 {
		o.MaxBytesPerFlow = DefaultMaxBytesPerFlow
	}
	if o.MaxOOOSegments <= 0 {
		o.MaxOOOSegments = DefaultMaxOOOSegments
	}
	return o
}

// Report is the privacy-preserving result of offline PCAP handshake analysis.
// It intentionally contains NO raw payload bytes, NO session IDs/tickets,
// and NO client or server IP addresses.
type Report struct {
	Notice   string        `json:"notice"`
	Coverage Coverage      `json:"coverage"`
	TLS      TLSSummary    `json:"tls"`
	SSH      SSHSummary    `json:"ssh"`
	Flows    []FlowSummary `json:"flows"`
}

// Coverage honestly records parsing completeness, limits, and dropped/truncated counts.
type Coverage struct {
	ByteOrder         string `json:"byte_order"`
	NanoTimestamps    bool   `json:"nano_timestamps"`
	LinkType          uint32 `json:"link_type"`
	LinkTypeName      string `json:"link_type_name"`
	MaxFileBytes      int64  `json:"max_file_bytes"`
	MaxFlows          int    `json:"max_flows"`
	MaxSnaplen        uint32 `json:"max_snaplen"`
	MaxBytesPerFlow   int    `json:"max_bytes_per_flow"`
	BytesRead         int64  `json:"bytes_read"`
	FileTruncated     bool   `json:"file_truncated"`
	PacketsTotal      int    `json:"packets_total"`
	PacketsParsed     int    `json:"packets_parsed"`
	PacketsNonIP      int    `json:"packets_non_ip"`
	PacketsNonTCP     int    `json:"packets_non_tcp"`
	PacketsFragmented int    `json:"packets_fragmented"`
	PacketsTruncated  int    `json:"packets_truncated"`
	PacketsMalformed  int    `json:"packets_malformed"`
	PacketsDropped    int    `json:"packets_dropped"`
	FlowsTotal        int    `json:"flows_total"`
	FlowsDropped      int    `json:"flows_dropped"`
	FlowsTruncated    int    `json:"flows_truncated"`
	FlowsWithTLS      int    `json:"flows_with_tls"`
	FlowsWithSSH      int    `json:"flows_with_ssh"`
	FlowsUnparsed     int    `json:"flows_unparsed"`
	Complete          bool   `json:"complete"`
}

// TLSSummary holds aggregate counts of unencrypted TLS handshake observations.
type TLSSummary struct {
	ClientHellos        int            `json:"client_hellos"`
	ServerHellos        int            `json:"server_hellos"`
	HelloRetryRequests  int            `json:"hello_retry_requests"`
	HybridPQSelected    int            `json:"hybrid_pq_selected"`
	ClassicalSelected   int            `json:"classical_selected"`
	PQCPureSelected     int            `json:"pqc_pure_selected"`
	Versions            map[string]int `json:"versions,omitempty"`
	SupportedGroups     map[string]int `json:"supported_groups,omitempty"`
	KeyShareGroups      map[string]int `json:"key_share_groups,omitempty"`
	SelectedGroups      map[string]int `json:"selected_groups,omitempty"`
	HRRSelectedGroups   map[string]int `json:"hrr_selected_groups,omitempty"`
}

// SSHSummary holds aggregate counts of unencrypted SSH banner & KEXINIT observations.
type SSHSummary struct {
	ClientBanners       int            `json:"client_banners"`
	ServerBanners       int            `json:"server_banners"`
	ClientKexInits      int            `json:"client_kex_inits"`
	ServerKexInits      int            `json:"server_kex_inits"`
	ServerHybridPQ      int            `json:"server_hybrid_pq"`
	ServerClassicalOnly int            `json:"server_classical_only"`
	ServerWeakKex       int            `json:"server_weak_kex"`
	KexAlgorithms       map[string]int `json:"kex_algorithms,omitempty"`
	HostKeyAlgorithms   map[string]int `json:"host_key_algorithms,omitempty"`
	ServerBannersByName map[string]int `json:"server_banners_by_name,omitempty"`
}

// FlowSummary summarizes one observed handshake flow without exposing client/server IPs
// or raw handshake bytes.
type FlowSummary struct {
	Protocol             string   `json:"protocol"` // tls | ssh
	ServerPort           uint16   `json:"server_port"`
	SNI                  string   `json:"sni,omitempty"`
	TLSVersion           string   `json:"tls_version,omitempty"`
	SupportedGroups      []string `json:"supported_groups,omitempty"`
	KeyShareGroups       []string `json:"key_share_groups,omitempty"`
	SelectedGroup        string   `json:"selected_group,omitempty"`
	SelectedGroupClass   string   `json:"selected_group_class,omitempty"`
	HelloRetryRequest    bool     `json:"hello_retry_request,omitempty"`
	HRRSelectedGroup     string   `json:"hrr_selected_group,omitempty"`
	SSHClientBanner      string   `json:"ssh_client_banner,omitempty"`
	SSHServerBanner      string   `json:"ssh_server_banner,omitempty"`
	SSHServerKex         []string `json:"ssh_server_kex,omitempty"`
	SSHServerHostKeys    []string `json:"ssh_server_host_keys,omitempty"`
	SSHClientKex         []string `json:"ssh_client_kex,omitempty"`
	SSHServerKexClass    string   `json:"ssh_server_kex_class,omitempty"`
	Truncated            bool     `json:"truncated,omitempty"`
}

// TLS named group constants (RFC 8446, IANA TLS Supported Groups, RFC 10024).
const (
	GroupSecP256r1           uint16 = 23
	GroupSecP384r1           uint16 = 24
	GroupSecP521r1           uint16 = 25
	GroupX25519              uint16 = 29
	GroupX448                uint16 = 30
	GroupMLKEM512            uint16 = 512
	GroupMLKEM768            uint16 = 513
	GroupMLKEM1024           uint16 = 514
	GroupSecP256MLKEM768     uint16 = 4587
	GroupX25519MLKEM768      uint16 = 4588
	GroupSecP384MLKEM1024    uint16 = 4589
	GroupX25519Kyber768Draft uint16 = 25497
	GroupP256Kyber768Draft   uint16 = 25498
)

// IsGREASE returns true for RFC 8701 GREASE codepoints.
func IsGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && byte(v>>8) == byte(v)
}

// GroupName returns the display name for a TLS named group codepoint.
func GroupName(g uint16) string {
	if IsGREASE(g) {
		return "GREASE"
	}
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
	case GroupX25519Kyber768Draft:
		return "X25519Kyber768Draft00"
	case GroupP256Kyber768Draft:
		return "SecP256r1Kyber768Draft00"
	default:
		return fmt.Sprintf("group(%d)", g)
	}
}

// ClassifyTLSGroup classifies a TLS named group into hybrid-pq, hybrid-pq-draft, pqc-pure, classical, or unknown.
func ClassifyTLSGroup(g uint16) string {
	switch g {
	case GroupX25519MLKEM768, GroupSecP256MLKEM768, GroupSecP384MLKEM1024:
		return "hybrid-pq"
	case GroupX25519Kyber768Draft, GroupP256Kyber768Draft:
		return "hybrid-pq-draft"
	case GroupMLKEM512, GroupMLKEM768, GroupMLKEM1024:
		return "pqc-pure"
	case GroupX25519, GroupX448, GroupSecP256r1, GroupSecP384r1, GroupSecP521r1:
		return "classical"
	default:
		return "unknown"
	}
}

// TLSVersionName formats a TLS protocol version codepoint.
func TLSVersionName(v uint16) string {
	if IsGREASE(v) {
		return "GREASE"
	}
	switch v {
	case 0x0300:
		return "SSL 3.0"
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// LinkTypeName returns a human-readable name for a supported DLT link type.
func LinkTypeName(dlt uint32) string {
	switch dlt {
	case LinkTypeNull:
		return "DLT_NULL"
	case LinkTypeEthernet:
		return "DLT_EN10MB"
	case LinkTypeRaw:
		return "DLT_RAW"
	case LinkTypeLinuxSLL:
		return "DLT_LINUX_SLL"
	default:
		return fmt.Sprintf("DLT_%d", dlt)
	}
}

// ClassifySSHKex classifies a single SSH KEX algorithm name.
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
		return "weak"
	default:
		return "classical"
	}
}

// sanitizeText removes control characters and non-printable bytes from extracted metadata.
func sanitizeText(s string, maxLen int) string {
	if maxLen <= 0 {
		maxLen = 255
	}
	var b strings.Builder
	b.Grow(min(len(s), maxLen))
	for i := 0; i < len(s) && b.Len() < maxLen; i++ {
		c := s[i]
		if c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// sanitizeSNI keeps only valid DNS/hostname characters from an extracted SNI value.
func sanitizeSNI(s string) string {
	if len(s) > 253 {
		s = s[:253]
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	return strings.ToLower(b.String())
}
