package scan

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"syscall"

	"github.com/kekurttel/lockshift/internal/report"
)

const (
	// DefaultMaxLogBytes caps the total bytes read from an NGINX access log.
	DefaultMaxLogBytes int64 = 64 << 20
	// DefaultMaxLogLines caps the total non-empty lines parsed from an NGINX access log.
	DefaultMaxLogLines = 1_000_000
	// MaxLogLineBytes caps the length of any single line read into memory.
	MaxLogLineBytes = 64 << 10
)

// NginxLogOptions configures offline NGINX TLS telemetry parsing bounds.
type NginxLogOptions struct {
	MaxBytes int64
	MaxLines int
}

// GroupCount holds an allowlisted canonical TLS group name and its aggregate count.
type GroupCount struct {
	Group   string  `json:"group"`
	Class   string  `json:"class"` // hybrid | pqc | classical | unknown
	Count   int     `json:"count"`
	Percent float64 `json:"percent"`
}

// VersionCount holds an allowlisted TLS protocol version and its aggregate count.
type VersionCount struct {
	Version string  `json:"version"`
	Count   int     `json:"count"`
	Percent float64 `json:"percent"`
}

// NginxLogStats contains strictly aggregate, PII-free TLS group telemetry.
// No client IP addresses, user agents, cookies, request paths, or raw log tokens
// are ever stored in or emitted from this struct.
type NginxLogStats struct {
	TotalLines      int            `json:"total_lines"`
	ParsedLines     int            `json:"parsed_lines"`
	HybridCount     int            `json:"hybrid_count"`
	PQCCount        int            `json:"pqc_count"`
	ClassicalCount  int            `json:"classical_count"`
	UnknownCount    int            `json:"unknown_count"`
	UnparsedCount   int            `json:"unparsed_count"`
	HybridPercent   float64        `json:"hybrid_percent"`
	PQCPercent      float64        `json:"pqc_percent"`
	ClassicalPercent float64       `json:"classical_percent"`
	UnknownPercent  float64        `json:"unknown_percent"`
	UnparsedPercent float64        `json:"unparsed_percent"`
	Truncated       bool           `json:"truncated,omitempty"`
	TruncateReason  string         `json:"truncate_reason,omitempty"`
	Groups          []GroupCount   `json:"groups"`
	TLSVersions     []VersionCount `json:"tls_versions"`
}

type canonicalGroup struct {
	name  string
	class string // hybrid | pqc | classical
}

// Strictly allowlisted TLS supported group / curve names, hex codes, and IANA IDs.
var nginxGroupAllowlist = map[string]canonicalGroup{
	// Hybrid PQ groups (RFC 10024 / IANA TLS Supported Groups)
	"x25519mlkem768":     {name: "X25519MLKEM768", class: "hybrid"},
	"0x11ec":             {name: "X25519MLKEM768", class: "hybrid"},
	"4588":               {name: "X25519MLKEM768", class: "hybrid"},
	"secp384r1mlkem1024": {name: "SecP384r1MLKEM1024", class: "hybrid"},
	"0x11ed":             {name: "SecP384r1MLKEM1024", class: "hybrid"},
	"4589":               {name: "SecP384r1MLKEM1024", class: "hybrid"},
	"secp256r1mlkem768":  {name: "SecP256r1MLKEM768", class: "hybrid"},
	"0x11eb":             {name: "SecP256r1MLKEM768", class: "hybrid"},
	"4587":               {name: "SecP256r1MLKEM768", class: "hybrid"},

	// Pure ML-KEM groups (if configured)
	"mlkem512":  {name: "MLKEM512", class: "pqc"},
	"0x0200":    {name: "MLKEM512", class: "pqc"},
	"0x200":     {name: "MLKEM512", class: "pqc"},
	"512":       {name: "MLKEM512", class: "pqc"},
	"mlkem768":  {name: "MLKEM768", class: "pqc"},
	"0x0201":    {name: "MLKEM768", class: "pqc"},
	"0x201":     {name: "MLKEM768", class: "pqc"},
	"513":       {name: "MLKEM768", class: "pqc"},
	"mlkem1024": {name: "MLKEM1024", class: "pqc"},
	"0x0202":    {name: "MLKEM1024", class: "pqc"},
	"0x202":     {name: "MLKEM1024", class: "pqc"},
	"514":       {name: "MLKEM1024", class: "pqc"},

	// Classical ECDHE groups
	"x25519":     {name: "X25519", class: "classical"},
	"0x001d":     {name: "X25519", class: "classical"},
	"0x1d":       {name: "X25519", class: "classical"},
	"29":         {name: "X25519", class: "classical"},
	"x448":       {name: "X448", class: "classical"},
	"0x001e":     {name: "X448", class: "classical"},
	"0x1e":       {name: "X448", class: "classical"},
	"30":         {name: "X448", class: "classical"},
	"prime256v1": {name: "secp256r1", class: "classical"},
	"secp256r1":  {name: "secp256r1", class: "classical"},
	"p-256":      {name: "secp256r1", class: "classical"},
	"0x0017":     {name: "secp256r1", class: "classical"},
	"0x17":       {name: "secp256r1", class: "classical"},
	"23":         {name: "secp256r1", class: "classical"},
	"secp384r1":  {name: "secp384r1", class: "classical"},
	"p-384":      {name: "secp384r1", class: "classical"},
	"0x0018":     {name: "secp384r1", class: "classical"},
	"0x18":       {name: "secp384r1", class: "classical"},
	"24":         {name: "secp384r1", class: "classical"},
	"secp521r1":  {name: "secp521r1", class: "classical"},
	"p-521":      {name: "secp521r1", class: "classical"},
	"0x0019":     {name: "secp521r1", class: "classical"},
	"0x19":       {name: "secp521r1", class: "classical"},
	"25":         {name: "secp521r1", class: "classical"},
}

var nginxVersionAllowlist = map[string]string{
	"tlsv1.3": "TLSv1.3",
	"tls1.3":  "TLSv1.3",
	"tlsv1.2": "TLSv1.2",
	"tls1.2":  "TLSv1.2",
	"tlsv1.1": "TLSv1.1",
	"tls1.1":  "TLSv1.1",
	"tlsv1.0": "TLSv1.0",
	"tls1.0":  "TLSv1.0",
	"sslv3":   "SSLv3",
	"ssl3":    "SSLv3",
}

// AnalyzeNginxLogFile opens path without following symlinks and computes PII-free
// aggregate TLS group statistics.
func AnalyzeNginxLogFile(path string, opts NginxLogOptions) (*NginxLogStats, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return AnalyzeNginxLog(f, opts)
}

// AnalyzeNginxLog parses NGINX access logs offline (JSON-line or whitespace key=value
// such as Lockshift's `log_format tls_pqc`). No client IPs, user agents, cookies, paths,
// or unrecognized tokens are ever retained or emitted.
func AnalyzeNginxLog(r io.Reader, opts NginxLogOptions) (*NginxLogStats, error) {
	if r == nil {
		return nil, errors.New("nil log reader")
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxLogBytes
	}
	maxLines := opts.MaxLines
	if maxLines <= 0 {
		maxLines = DefaultMaxLogLines
	}

	stats := &NginxLogStats{
		Groups:      []GroupCount{},
		TLSVersions: []VersionCount{},
	}
	groupCounts := make(map[string]GroupCount)
	versionCounts := make(map[string]int)

	limited := &io.LimitedReader{R: r, N: maxBytes + 1}
	br := bufio.NewReaderSize(limited, 32<<10)

	for {
		line, tooLong, err := readBoundedLine(br, MaxLogLineBytes)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("read nginx log: %w", err)
		}
		if len(line) == 0 && !tooLong && errors.Is(err, io.EOF) {
			break
		}
		if limited.N == 0 {
			stats.Truncated = true
			stats.TruncateReason = fmt.Sprintf("exceeded max log size (%d bytes)", maxBytes)
			break
		}

		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 && !tooLong {
			if errors.Is(err, io.EOF) {
				break
			}
			continue
		}

		if stats.TotalLines >= maxLines {
			stats.Truncated = true
			stats.TruncateReason = fmt.Sprintf("exceeded max log lines (%d)", maxLines)
			break
		}
		stats.TotalLines++

		if tooLong {
			stats.UnparsedCount++
			if errors.Is(err, io.EOF) {
				break
			}
			continue
		}

		rawCurve, rawVer, ok := parseNginxLine(trimmed)
		if !ok {
			stats.UnparsedCount++
			if errors.Is(err, io.EOF) {
				break
			}
			continue
		}
		stats.ParsedLines++

		cg := classifyNginxGroup(rawCurve)
		switch cg.class {
		case "hybrid":
			stats.HybridCount++
		case "pqc":
			stats.PQCCount++
		case "classical":
			stats.ClassicalCount++
		default:
			stats.UnknownCount++
		}
		gc := groupCounts[cg.name]
		gc.Group = cg.name
		gc.Class = cg.class
		gc.Count++
		groupCounts[cg.name] = gc

		ver := classifyNginxVersion(rawVer)
		versionCounts[ver]++

		if errors.Is(err, io.EOF) {
			break
		}
	}

	total := stats.TotalLines
	if total > 0 {
		stats.HybridPercent = roundPct(stats.HybridCount, total)
		stats.PQCPercent = roundPct(stats.PQCCount, total)
		stats.ClassicalPercent = roundPct(stats.ClassicalCount, total)
		stats.UnknownPercent = roundPct(stats.UnknownCount, total)
		stats.UnparsedPercent = roundPct(stats.UnparsedCount, total)
	}

	for _, gc := range groupCounts {
		if total > 0 {
			gc.Percent = roundPct(gc.Count, total)
		}
		stats.Groups = append(stats.Groups, gc)
	}
	sort.Slice(stats.Groups, func(i, j int) bool {
		if stats.Groups[i].Count != stats.Groups[j].Count {
			return stats.Groups[i].Count > stats.Groups[j].Count
		}
		return stats.Groups[i].Group < stats.Groups[j].Group
	})

	for ver, cnt := range versionCounts {
		stats.TLSVersions = append(stats.TLSVersions, VersionCount{
			Version: ver,
			Count:   cnt,
			Percent: roundPct(cnt, total),
		})
	}
	sort.Slice(stats.TLSVersions, func(i, j int) bool {
		if stats.TLSVersions[i].Count != stats.TLSVersions[j].Count {
			return stats.TLSVersions[i].Count > stats.TLSVersions[j].Count
		}
		return stats.TLSVersions[i].Version < stats.TLSVersions[j].Version
	})

	return stats, nil
}

// readBoundedLine reads up to maxBytes before '\n'. If the line exceeds maxBytes,
// the remainder of the line is discarded and tooLong is returned as true.
func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	frag, err := br.ReadSlice('\n')
	if !errors.Is(err, bufio.ErrBufferFull) {
		return frag, false, err
	}
	buf := make([]byte, len(frag))
	copy(buf, frag)
	tooLong := len(buf) > maxBytes
	for errors.Is(err, bufio.ErrBufferFull) {
		frag, err = br.ReadSlice('\n')
		if !tooLong && len(buf)+len(frag) <= maxBytes {
			buf = append(buf, frag...)
		} else {
			tooLong = true
		}
	}
	if tooLong {
		return nil, true, err
	}
	return buf, false, err
}

func parseNginxLine(line []byte) (curve, tlsVer string, ok bool) {
	if line[0] == '{' {
		return parseNginxJSONLine(line)
	}
	return parseNginxKVLine(string(line))
}

// parseNginxJSONLine decodes only allowlisted TLS fields; all PII fields
// (IP, user-agent, cookie, URI/path, headers, etc.) are dropped unread.
func parseNginxJSONLine(line []byte) (curve, tlsVer string, ok bool) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(line, &raw); err != nil {
		return "", "", false
	}
	foundCurve := false
	for _, k := range []string{"curve", "ssl_curve", "tls_curve", "group", "tls_group", "negotiated_group"} {
		if v, exists := raw[k]; exists {
			var s string
			if err := json.Unmarshal(v, &s); err == nil {
				curve = s
				foundCurve = true
				break
			}
			var n json.Number
			if err := json.Unmarshal(v, &n); err == nil {
				curve = n.String()
				foundCurve = true
				break
			}
		}
	}
	foundVer := false
	for _, k := range []string{"tls", "tls_version", "ssl_protocol", "protocol"} {
		if v, exists := raw[k]; exists {
			var s string
			if err := json.Unmarshal(v, &s); err == nil {
				tlsVer = s
				foundVer = true
				break
			}
		}
	}
	if !foundCurve && !foundVer {
		return "", "", false
	}
	return curve, tlsVer, true
}

func parseNginxKVLine(line string) (curve, tlsVer string, ok bool) {
	foundCurve := false
	foundVer := false
	for i := 0; i < len(line); {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) {
			break
		}
		// Read token up to whitespace, respecting double quotes for value.
		start := i
		for i < len(line) && line[i] != ' ' && line[i] != '\t' && line[i] != '=' {
			i++
		}
		if i >= len(line) || line[i] != '=' {
			// Skip non key=value token (e.g. timestamp).
			for i < len(line) && line[i] != ' ' && line[i] != '\t' {
				i++
			}
			continue
		}
		key := strings.ToLower(line[start:i])
		i++ // skip '='
		var val string
		if i < len(line) && (line[i] == '"' || line[i] == '\'') {
			q := line[i]
			i++
			vStart := i
			for i < len(line) && line[i] != q {
				i++
			}
			val = line[vStart:i]
			if i < len(line) {
				i++
			}
		} else {
			vStart := i
			for i < len(line) && line[i] != ' ' && line[i] != '\t' {
				i++
			}
			val = line[vStart:i]
		}
		switch key {
		case "curve", "ssl_curve", "tls_curve", "group", "tls_group", "negotiated_group":
			if !foundCurve {
				curve = val
				foundCurve = true
			}
		case "tls", "tls_version", "ssl_protocol", "protocol":
			if !foundVer {
				tlsVer = val
				foundVer = true
			}
		}
	}
	if !foundCurve && !foundVer {
		return "", "", false
	}
	return curve, tlsVer, true
}

func classifyNginxGroup(raw string) canonicalGroup {
	tok := strings.ToLower(strings.TrimSpace(raw))
	if tok == "" || tok == "-" || tok == "(none)" || tok == "none" {
		return canonicalGroup{name: "unknown", class: "unknown"}
	}
	if g, ok := nginxGroupAllowlist[tok]; ok {
		return g
	}
	// Never retain unrecognized tokens (prevents accidental PII leakage).
	return canonicalGroup{name: "unknown", class: "unknown"}
}

func classifyNginxVersion(raw string) string {
	tok := strings.ToLower(strings.TrimSpace(raw))
	if v, ok := nginxVersionAllowlist[tok]; ok {
		return v
	}
	return "unknown"
}

func roundPct(part, total int) float64 {
	if total <= 0 {
		return 0
	}
	return math.Round((float64(part)/float64(total))*10000) / 100
}

// FormatText renders aggregate PII-free stats as terminal-safe plain text.
func (s *NginxLogStats) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "NGINX TLS PQC telemetry (PII-free): total=%d parsed=%d unparsed=%d\n",
		s.TotalLines, s.ParsedLines, s.UnparsedCount)
	fmt.Fprintf(&b, "  hybrid    : %d (%.2f%%)\n", s.HybridCount, s.HybridPercent)
	if s.PQCCount > 0 {
		fmt.Fprintf(&b, "  pqc-only  : %d (%.2f%%)\n", s.PQCCount, s.PQCPercent)
	}
	fmt.Fprintf(&b, "  classical : %d (%.2f%%)\n", s.ClassicalCount, s.ClassicalPercent)
	fmt.Fprintf(&b, "  unknown   : %d (%.2f%%)\n", s.UnknownCount, s.UnknownPercent)
	fmt.Fprintf(&b, "  unparsed  : %d (%.2f%%)\n", s.UnparsedCount, s.UnparsedPercent)
	if len(s.Groups) > 0 {
		b.WriteString("  groups:\n")
		for _, g := range s.Groups {
			fmt.Fprintf(&b, "    %-20s %-10s %d (%.2f%%)\n", g.Group, g.Class, g.Count, g.Percent)
		}
	}
	if len(s.TLSVersions) > 0 {
		b.WriteString("  tls_versions:\n")
		for _, v := range s.TLSVersions {
			fmt.Fprintf(&b, "    %-20s %d (%.2f%%)\n", v.Version, v.Count, v.Percent)
		}
	}
	if s.Truncated {
		fmt.Fprintf(&b, "  warning: truncated (%s)\n", report.SanitizeTerminal(s.TruncateReason))
	}
	return b.String()
}

// FormatMarkdown renders aggregate PII-free stats as safe Markdown.
func (s *NginxLogStats) FormatMarkdown() string {
	var b strings.Builder
	b.WriteString("## NGINX TLS PQC Telemetry (PII-free)\n\n")
	fmt.Fprintf(&b, "- Total lines: %d (parsed: %d, unparsed: %d)\n", s.TotalLines, s.ParsedLines, s.UnparsedCount)
	fmt.Fprintf(&b, "- Hybrid: **%d** (%.2f%%) | Classical: %d (%.2f%%) | Unknown: %d (%.2f%%) | Unparsed: %d (%.2f%%)\n",
		s.HybridCount, s.HybridPercent,
		s.ClassicalCount, s.ClassicalPercent,
		s.UnknownCount, s.UnknownPercent,
		s.UnparsedCount, s.UnparsedPercent)
	if s.PQCCount > 0 {
		fmt.Fprintf(&b, "- Pure PQC: %d (%.2f%%)\n", s.PQCCount, s.PQCPercent)
	}
	if s.Truncated {
		fmt.Fprintf(&b, "- **Warning:** truncated (%s)\n", report.EscapeMarkdown(s.TruncateReason))
	}
	if len(s.Groups) > 0 {
		b.WriteString("\n### Negotiated Groups\n\n| Group | Class | Count | Share |\n| --- | --- | --- | --- |\n")
		for _, g := range s.Groups {
			fmt.Fprintf(&b, "| `%s` | %s | %d | %.2f%% |\n", g.Group, g.Class, g.Count, g.Percent)
		}
	}
	if len(s.TLSVersions) > 0 {
		b.WriteString("\n### TLS Versions\n\n| Version | Count | Share |\n| --- | --- | --- |\n")
		for _, v := range s.TLSVersions {
			fmt.Fprintf(&b, "| `%s` | %d | %.2f%% |\n", v.Version, v.Count, v.Percent)
		}
	}
	return b.String()
}
