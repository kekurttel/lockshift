package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Hard network/wire caps per spec 06 §9 (AT-05, AT-15).
const (
	MaxConnsPerHost        = 16
	DefaultConnTimeout     = 5 * time.Second
	DefaultHostTimeout     = 60 * time.Second
	MaxTLSFlightBytes      = 256 * 1024
	MaxCertChainCount      = 16
	MaxCertChainBytes      = 512 * 1024
	MaxCertSANs            = 1000
	MaxStapledOCSPBytes    = 64 * 1024
	MaxSTARTTLSBytes       = 64 * 1024
	MaxSTARTTLSLines       = 100
	MaxSTARTTLSLineLen     = 4 * 1024
	MaxSSHKEXINITBytes     = 256 * 1024
	MaxSSHKEXAlgs          = 1000
	MaxSSHPreBannerLines   = 50
	MaxSSHPreBannerLineLen = 255
	MaxSSHHostKeyProbes    = 8
)

var (
	ErrUnconfirmedHost = errors.New("host is not confirmed by local user for this workspace")
	ErrBlockedIP       = errors.New("target resolved to a blocked special-purpose IP address")
	ErrIPMismatch      = errors.New("connected remote IP does not match pinned resolved IP")
	ErrInvalidHost     = errors.New("invalid host or SNI syntax")
	ErrNoTLSAnswer     = errors.New("no TLS answer from host")
	ErrConnBudget      = errors.New("per-host connection budget exceeded")
)

var blockedPrefixes = func() []netip.Prefix {
	cidrs := []string{
		// IPv4 special-purpose / non-global ranges (spec 06 §9)
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10", // CGNAT
		"127.0.0.0/8",   // loopback
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24", // TEST-NET-1
		"192.168.0.0/16",
		"198.18.0.0/15",
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"224.0.0.0/4",
		"240.0.0.0/4",
		"255.255.255.255/32",
		// IPv6 special-purpose / transition / non-global ranges (spec 06 §9)
		"::/128",
		"::1/128",
		"64:ff9b::/96",   // NAT64 well-known
		"64:ff9b:1::/48", // NAT64 local-use
		"2001::/32",      // Teredo
		"2001:db8::/32",  // documentation
		"2002::/16",      // 6to4
		"fc00::/7",       // ULA
		"fe80::/10",      // link-local
		"ff00::/8",       // multicast
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

// CanonicalAddr normalizes an IP or hostname (lowercased, trailing dots stripped,
// IPv4-mapped IPv6 unmapped and canonically formatted).
func CanonicalAddr(addr string) string {
	s := strings.TrimSpace(addr)
	s = strings.TrimSuffix(s, ".")
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Unmap().String()
	}
	return strings.ToLower(s)
}

// ValidateHostOrSNI validates a host or SNI value as either a valid IP literal
// or a strict RFC 1035 LDH/punycode hostname (no control/XML/whitespace chars).
func ValidateHostOrSNI(s string) error {
	if s == "" {
		return fmt.Errorf("%w: empty value", ErrInvalidHost)
	}
	if len(s) > 253 {
		return fmt.Errorf("%w: exceeds 253 bytes", ErrInvalidHost)
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return nil
	}
	trimmed := strings.TrimSuffix(s, ".")
	if trimmed == "" || len(trimmed) > 253 {
		return fmt.Errorf("%w: %q", ErrInvalidHost, s)
	}
	labels := strings.Split(trimmed, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return fmt.Errorf("%w: invalid label length in %q", ErrInvalidHost, s)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return fmt.Errorf("%w: label starts/ends with hyphen in %q", ErrInvalidHost, s)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			isLower := c >= 'a' && c <= 'z'
			isUpper := c >= 'A' && c <= 'Z'
			isDigit := c >= '0' && c <= '9'
			if !isLower && !isUpper && !isDigit && c != '-' {
				return fmt.Errorf("%w: disallowed char %q in %q", ErrInvalidHost, c, s)
			}
		}
	}
	return nil
}

// IsBlockedIP reports whether addr (after Unmap()) falls in any loopback,
// private, link-local, CGNAT, NAT64, Teredo, 6to4, multicast, unspecified, or
// reserved range per spec 06 §9.
func IsBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	// Preserve zone-scoped link-local as blocked even though Unmap keeps zone.
	if addr.Zone() != "" {
		return true
	}
	u := addr.Unmap()
	if !u.IsGlobalUnicast() || u.IsLoopback() || u.IsPrivate() ||
		u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() ||
		u.IsMulticast() || u.IsUnspecified() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(u) {
			return true
		}
	}
	return false
}

// Resolver abstracts DNS lookup for deterministic testing.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// ResolveAndValidate resolves host ONCE (or parses literal IP), unmaps every
// returned address, checks the full SSRF blocklist against ALL returned IPs,
// and checks for public-IP drift relative to confirmedIPs.
func ResolveAndValidate(
	ctx context.Context,
	resolver Resolver,
	host string,
	allowPrivate bool,
	confirmedIPs []string,
) (pinned netip.Addr, allIPs []netip.Addr, ipDrift bool, err error) {
	if err := ValidateHostOrSNI(host); err != nil {
		return netip.Addr{}, nil, false, err
	}

	var raw []netip.Addr
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		raw = []netip.Addr{ip}
	} else {
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		raw, err = resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return netip.Addr{}, nil, false, fmt.Errorf("resolve %s: %w", host, err)
		}
	}
	if len(raw) == 0 {
		return netip.Addr{}, nil, false, fmt.Errorf("resolve %s: no addresses returned", host)
	}

	allIPs = make([]netip.Addr, 0, len(raw))
	for _, a := range raw {
		if !a.IsValid() {
			return netip.Addr{}, nil, false, fmt.Errorf("%w: invalid address for %s", ErrBlockedIP, host)
		}
		u := a.Unmap()
		if !allowPrivate && IsBlockedIP(a) {
			return netip.Addr{}, nil, false, fmt.Errorf("%w: %s resolved to %s (allow_private is false)", ErrBlockedIP, host, u)
		}
		allIPs = append(allIPs, u)
	}

	// Check drift against IPs recorded at confirmation time.
	if len(confirmedIPs) > 0 {
		allowed := make(map[string]struct{}, len(confirmedIPs))
		for _, s := range confirmedIPs {
			if cip, perr := netip.ParseAddr(strings.TrimSpace(s)); perr == nil {
				allowed[cip.Unmap().String()] = struct{}{}
			}
		}
		for _, a := range allIPs {
			if _, ok := allowed[a.String()]; !ok {
				ipDrift = true
				break
			}
		}
	}

	return allIPs[0], allIPs, ipDrift, nil
}

// DialPinned connects strictly to the single pinned IP literal and verifies
// conn.RemoteAddr() matches the pinned IP before returning.
func DialPinned(ctx context.Context, addr netip.Addr, port int, timeout time.Duration) (net.Conn, error) {
	if !addr.IsValid() {
		return nil, ErrBlockedIP
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %d", port)
	}
	if timeout <= 0 {
		timeout = DefaultConnTimeout
	}
	pinned := addr.Unmap()
	target := net.JoinHostPort(pinned.String(), strconv.Itoa(port))

	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	if err := verifyRemoteAddr(conn, pinned); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return conn, nil
}

func verifyRemoteAddr(conn net.Conn, pinned netip.Addr) error {
	ra := conn.RemoteAddr()
	if ra == nil {
		return fmt.Errorf("%w: nil remote addr", ErrIPMismatch)
	}
	tcpAddr, ok := ra.(*net.TCPAddr)
	if !ok {
		host, _, err := net.SplitHostPort(ra.String())
		if err != nil {
			return fmt.Errorf("%w: %s", ErrIPMismatch, ra.String())
		}
		got, err := netip.ParseAddr(host)
		if err != nil || got.Unmap() != pinned.Unmap() {
			return fmt.Errorf("%w: expected %s, got %s", ErrIPMismatch, pinned, ra.String())
		}
		return nil
	}
	got, ok := netip.AddrFromSlice(tcpAddr.IP)
	if !ok || got.Unmap() != pinned.Unmap() {
		return fmt.Errorf("%w: expected %s, got %s", ErrIPMismatch, pinned, tcpAddr.IP.String())
	}
	return nil
}

// connBudget enforces the strict per-host connection cap (<= MaxConnsPerHost).
type connBudget struct {
	used int
	max  int
}

func newConnBudget(max int) *connBudget {
	if max <= 0 || max > MaxConnsPerHost {
		max = MaxConnsPerHost
	}
	return &connBudget{max: max}
}

func (b *connBudget) take() error {
	if b.used >= b.max {
		return fmt.Errorf("%w: limit %d", ErrConnBudget, b.max)
	}
	b.used++
	return nil
}

func (b *connBudget) remaining() int {
	if b.used >= b.max {
		return 0
	}
	return b.max - b.used
}
