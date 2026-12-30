package scan

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/scan/imports"
)

// Default hostile-input caps for Nmap XML (-oX) imports.
const (
	DefaultNmapMaxBytes        int64 = 32 << 20 // 32 MiB
	DefaultNmapMaxHosts              = 10000
	DefaultNmapMaxPortsPerHost       = 2000
)

// ErrNmapUnsafeXML is returned when an Nmap XML input contains DTD or ENTITY declarations.
var ErrNmapUnsafeXML = errors.New("nmap XML rejected: DTD/ENTITY declarations are not allowed")

// ErrNmapTooLarge is returned when an Nmap XML input exceeds MaxBytes.
var ErrNmapTooLarge = errors.New("nmap XML exceeds maximum allowed size")

// NmapOptions configures safe bounded Nmap XML parsing.
type NmapOptions struct {
	MaxBytes        int64
	MaxHosts        int
	MaxPortsPerHost int
	System          string
}

func (o NmapOptions) withDefaults() NmapOptions {
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultNmapMaxBytes
	}
	if o.MaxHosts <= 0 {
		o.MaxHosts = DefaultNmapMaxHosts
	}
	if o.MaxPortsPerHost <= 0 {
		o.MaxPortsPerHost = DefaultNmapMaxPortsPerHost
	}
	if o.System == "" {
		o.System = "default"
	}
	return o
}

// NmapResult holds unconfirmed host entries and source=import findings extracted from Nmap XML.
// It NEVER marks any host as confirmed and NEVER performs network probing.
type NmapResult struct {
	Hosts             []model.Host      `json:"hosts"`
	Findings          []imports.Finding `json:"-"`
	HostsSeen         int               `json:"hosts_seen"`
	HostsSkipped      int               `json:"hosts_skipped"`
	PortsSeen         int               `json:"ports_seen"`
	EndpointsImported int               `json:"endpoints_imported"`
	IgnoredCount      int               `json:"ignored_count"`
	Truncated         bool              `json:"truncated"`
}

// ToImportResult converts NmapResult into the shared imports.Result format.
func (r *NmapResult) ToImportResult() imports.Result {
	return imports.Result{
		Findings:     r.Findings,
		DroppedCount: 0,
		IgnoredCount: r.IgnoredCount,
	}
}

// MergeUnconfirmedHosts appends newly imported hosts that are not already present
// (keyed by address, port, protocol, SNI). It never grants confirmation.
func MergeUnconfirmedHosts(existing, imported []model.Host) ([]model.Host, int) {
	seen := make(map[string]bool, len(existing))
	out := make([]model.Host, 0, len(existing)+len(imported))
	for _, h := range existing {
		seen[nmapHostKey(h)] = true
		out = append(out, h)
	}
	added := 0
	for _, h := range imported {
		k := nmapHostKey(h)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, h)
		added++
	}
	return out, added
}

func nmapHostKey(h model.Host) string {
	return fmt.Sprintf("%s|%d|%s|%s", strings.ToLower(h.Address), h.Port, strings.ToLower(h.Protocol), strings.ToLower(h.SNI))
}

// ImportNmapXML safely parses an Nmap XML (-oX) report with strict size, host, and port caps,
// rejecting DTD/ENTITY declarations. Discovered open TLS/SSH/STARTTLS endpoints are returned
// strictly as unconfirmed model.Host entries and source:import findings.
func ImportNmapXML(r io.Reader, opts NmapOptions) (*NmapResult, error) {
	opts = opts.withDefaults()

	data, err := io.ReadAll(io.LimitReader(r, opts.MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > opts.MaxBytes {
		return nil, fmt.Errorf("%w (limit %d bytes)", ErrNmapTooLarge, opts.MaxBytes)
	}

	if err := rejectNmapDTD(data); err != nil {
		return nil, err
	}

	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	dec.Entity = map[string]string{}

	res := &NmapResult{}
	sawRoot := false
	seenEndpoint := make(map[string]bool)

	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("parse nmap XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			if isUnsafeDirective(t) {
				return nil, ErrNmapUnsafeXML
			}
		case xml.StartElement:
			switch t.Name.Local {
			case "nmaprun":
				sawRoot = true
			case "host":
				if res.HostsSeen >= opts.MaxHosts {
					res.Truncated = true
					res.HostsSkipped++
					if err := dec.Skip(); err != nil {
						return nil, fmt.Errorf("skip excess nmap host: %w", err)
					}
					continue
				}
				res.HostsSeen++
				var nh nmapHostXML
				if err := dec.DecodeElement(&nh, &t); err != nil {
					return nil, fmt.Errorf("decode nmap host: %w", err)
				}
				processNmapHost(nh, opts, res, seenEndpoint)
			}
		}
	}
	if !sawRoot {
		return nil, errors.New("nmap XML rejected: missing <nmaprun> root element")
	}
	return res, nil
}

func rejectNmapDTD(data []byte) error {
	// Fast pre-check + token check to guarantee no DTD/ENTITY slips through even inside odd casing/comments.
	upper := bytes.ToUpper(data)
	if bytes.Contains(upper, []byte("<!DOCTYPE")) || bytes.Contains(upper, []byte("<!ENTITY")) {
		return ErrNmapUnsafeXML
	}
	return nil
}

func isUnsafeDirective(d xml.Directive) bool {
	u := strings.ToUpper(strings.TrimSpace(string(d)))
	return strings.HasPrefix(u, "DOCTYPE") || strings.HasPrefix(u, "ENTITY") || strings.HasPrefix(u, "ELEMENT") || strings.HasPrefix(u, "ATTLIST")
}

type nmapHostXML struct {
	Status    nmapStatusXML    `xml:"status"`
	Addresses []nmapAddressXML `xml:"address"`
	Hostnames struct {
		Items []nmapHostnameXML `xml:"hostname"`
	} `xml:"hostnames"`
	Ports struct {
		Items []nmapPortXML `xml:"port"`
	} `xml:"ports"`
}

type nmapStatusXML struct {
	State string `xml:"state,attr"`
}

type nmapAddressXML struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapHostnameXML struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type nmapPortXML struct {
	Protocol string         `xml:"protocol,attr"`
	PortID   int            `xml:"portid,attr"`
	State    nmapStatusXML  `xml:"state"`
	Service  nmapServiceXML `xml:"service"`
}

type nmapServiceXML struct {
	Name    string `xml:"name,attr"`
	Tunnel  string `xml:"tunnel,attr"`
	Product string `xml:"product,attr"`
	Version string `xml:"version,attr"`
}

func processNmapHost(nh nmapHostXML, opts NmapOptions, res *NmapResult, seen map[string]bool) {
	if nh.Status.State != "" && !strings.EqualFold(nh.Status.State, "up") {
		res.HostsSkipped++
		res.IgnoredCount++
		return
	}
	addr := pickNmapAddress(nh.Addresses)
	sni := pickNmapHostname(nh.Hostnames.Items)
	if addr == "" {
		addr = sni
	}
	if addr == "" {
		res.HostsSkipped++
		res.IgnoredCount++
		return
	}
	ports := nh.Ports.Items
	for i, p := range ports {
		if i >= opts.MaxPortsPerHost {
			res.Truncated = true
			res.IgnoredCount += len(ports) - i
			break
		}
		res.PortsSeen++
		if !strings.EqualFold(p.Protocol, "tcp") || !strings.EqualFold(p.State.State, "open") {
			res.IgnoredCount++
			continue
		}
		if p.PortID < 1 || p.PortID > 65535 {
			res.IgnoredCount++
			continue
		}
		proto, family, matched := classifyNmapEndpoint(p.PortID, p.Service)
		if !matched {
			res.IgnoredCount++
			continue
		}
		host := model.Host{
			Address:  addr,
			Port:     p.PortID,
			Protocol: proto,
			System:   opts.System,
			SNI:      sni,
			Note:     formatNmapNote(p.Service, proto),
		}
		key := nmapHostKey(host)
		if seen[key] {
			continue
		}
		seen[key] = true
		res.Hosts = append(res.Hosts, host)
		res.EndpointsImported++

		svcName := sanitizeNmapAttr(p.Service.Name, 64)
		if svcName == "" {
			svcName = proto
		}
		res.Findings = append(res.Findings, imports.Finding{
			RuleID:     "IMP-NMAP",
			Tool:       "nmap",
			Version:    sanitizeNmapAttr(p.Service.Version, 64),
			Kind:       string(model.KindProtocolConfig),
			Family:     family,
			Name:       fmt.Sprintf("%s:%d (%s)", addr, p.PortID, svcName),
			Role:       string(model.RoleConfigure),
			Use:        string(model.UseTransportKEX),
			Location:   fmt.Sprintf("nmap:%s:%d/%s", addr, p.PortID, proto),
			Line:       1,
			Confidence: string(model.ConfidenceLow),
			Note:       host.Note,
		})
	}
}

func pickNmapAddress(addrs []nmapAddressXML) string {
	var v6 string
	for _, a := range addrs {
		raw := strings.TrimSpace(a.Addr)
		if raw == "" {
			continue
		}
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		if ip.Is4() {
			return ip.String()
		}
		if ip.Is6() && v6 == "" {
			v6 = ip.String()
		}
	}
	return v6
}

func pickNmapHostname(items []nmapHostnameXML) string {
	var ptr string
	for _, h := range items {
		name := sanitizeNmapHostname(h.Name)
		if name == "" {
			continue
		}
		if strings.EqualFold(h.Type, "user") {
			return name
		}
		if ptr == "" {
			ptr = name
		}
	}
	return ptr
}

func classifyNmapEndpoint(port int, svc nmapServiceXML) (proto, family string, ok bool) {
	name := strings.ToLower(strings.TrimSpace(svc.Name))
	tunnel := strings.ToLower(strings.TrimSpace(svc.Tunnel))

	// Explicit TLS tunnel wrapper (e.g. Nmap `-sV` reports tunnel="ssl").
	if tunnel == "ssl" || tunnel == "tls" {
		return "tls", "TLS", true
	}

	// Well-known ports.
	switch port {
	case 22:
		return "ssh", "SSH", true
	case 443, 465, 636, 990, 993, 995, 4443, 6443, 8443, 9443, 10443:
		return "tls", "TLS", true
	case 25, 587:
		return "smtp", "STARTTLS", true
	case 110:
		return "pop3", "STARTTLS", true
	case 143:
		return "imap", "STARTTLS", true
	case 389:
		return "ldap", "STARTTLS", true
	case 5432:
		return "postgresql", "STARTTLS", true
	case 3306:
		return "mysql", "STARTTLS", true
	case 21:
		return "ftp", "STARTTLS", true
	case 5222, 5269:
		return "xmpp", "STARTTLS", true
	}

	// Service name match (catches non-standard ports discovered via -sV).
	switch name {
	case "ssh", "openssh", "dropbear":
		return "ssh", "SSH", true
	case "https", "https-alt", "ssl", "tls", "ssl/http", "smtps", "imaps", "pop3s", "ldaps", "ftps":
		return "tls", "TLS", true
	case "smtp", "submission":
		return "smtp", "STARTTLS", true
	case "imap":
		return "imap", "STARTTLS", true
	case "pop3":
		return "pop3", "STARTTLS", true
	case "ldap":
		return "ldap", "STARTTLS", true
	case "postgresql", "postgres":
		return "postgresql", "STARTTLS", true
	case "mysql", "mariadb":
		return "mysql", "STARTTLS", true
	case "ftp":
		return "ftp", "STARTTLS", true
	case "xmpp", "xmpp-client", "xmpp-server":
		return "xmpp", "STARTTLS", true
	}
	if strings.Contains(name, "https") || strings.Contains(name, "ssl") || strings.Contains(name, "tls") {
		return "tls", "TLS", true
	}
	return "", "", false
}

func formatNmapNote(svc nmapServiceXML, proto string) string {
	parts := []string{"source: import (nmap)", "unconfirmed (requires local confirmation before probing)"}
	if name := sanitizeNmapAttr(svc.Name, 64); name != "" {
		parts = append(parts, "service="+name)
	} else {
		parts = append(parts, "service="+proto)
	}
	if prod := sanitizeNmapAttr(svc.Product, 64); prod != "" {
		parts = append(parts, "product="+prod)
	}
	if ver := sanitizeNmapAttr(svc.Version, 64); ver != "" {
		parts = append(parts, "version="+ver)
	}
	if tun := sanitizeNmapAttr(svc.Tunnel, 32); tun != "" {
		parts = append(parts, "tunnel="+tun)
	}
	return strings.Join(parts, "; ")
}

func sanitizeNmapAttr(s string, maxLen int) string {
	var b strings.Builder
	b.Grow(min(len(s), maxLen))
	for i := 0; i < len(s) && b.Len() < maxLen; i++ {
		c := s[i]
		if c >= 0x20 && c <= 0x7e && c != ';' {
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

func sanitizeNmapHostname(s string) string {
	s = strings.TrimSpace(s)
	if len(s) == 0 || len(s) > 253 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			return ""
		}
	}
	return strings.ToLower(s)
}
