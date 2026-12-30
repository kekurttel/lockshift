package scan

import (
	"errors"
	"strings"
	"testing"

	"github.com/kekurttel/lockshift/internal/model"
)

const sampleNmapXML = `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -oX out.xml" version="7.95">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="198.51.100.10" addrtype="ipv4"/>
    <hostnames>
      <hostname name="edge.example.test" type="user"/>
      <hostname name="ptr.example.test" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.27"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" tunnel="ssl" product="nginx" version="1.27"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.9"/>
      </port>
      <port protocol="tcp" portid="587">
        <state state="open"/>
        <service name="submission" product="Postfix"/>
      </port>
      <port protocol="tcp" portid="5432">
        <state state="open"/>
        <service name="postgresql"/>
      </port>
      <port protocol="tcp" portid="9443">
        <state state="open"/>
        <service name="http" tunnel="ssl"/>
      </port>
      <port protocol="tcp" portid="8443">
        <state state="closed"/>
        <service name="https-alt"/>
      </port>
      <port protocol="udp" portid="443">
        <state state="open"/>
        <service name="https"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="2001:db8::20" addrtype="ipv6"/>
    <ports>
      <port protocol="tcp" portid="2222">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="10.0"/>
      </port>
      <port protocol="tcp" portid="993">
        <state state="open"/>
        <service name="imaps"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="down"/>
    <address addr="198.51.100.99" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https"/>
      </port>
    </ports>
  </host>
</nmaprun>`

func TestImportNmapXML_Valid(t *testing.T) {
	res, err := ImportNmapXML(strings.NewReader(sampleNmapXML), NmapOptions{System: "edge"})
	if err != nil {
		t.Fatalf("ImportNmapXML: %v", err)
	}
	if res.Truncated {
		t.Fatalf("unexpected truncation")
	}
	// Expected open TCP crypto endpoints: 443, 22, 587, 5432, 9443 (host 1) + 2222, 993 (host 2) = 7
	if res.EndpointsImported != 7 || len(res.Hosts) != 7 || len(res.Findings) != 7 {
		t.Fatalf("expected 7 endpoints, got %d hosts=%+v", res.EndpointsImported, res.Hosts)
	}
	if res.HostsSkipped != 1 {
		t.Fatalf("expected 1 down host skipped, got %d", res.HostsSkipped)
	}
	for _, h := range res.Hosts {
		if h.System != "edge" {
			t.Errorf("expected system=edge, got %q", h.System)
		}
		if !strings.Contains(h.Note, "source: import (nmap)") || !strings.Contains(h.Note, "unconfirmed") {
			t.Errorf("host note missing unconfirmed import marker: %q", h.Note)
		}
	}
	for _, f := range res.Findings {
		if f.RuleID != "IMP-NMAP" || f.Tool != "nmap" || f.Confidence != string(model.ConfidenceLow) {
			t.Errorf("unexpected finding metadata: %+v", f)
		}
		if f.Family != "TLS" && f.Family != "SSH" && f.Family != "STARTTLS" {
			t.Errorf("unexpected family: %q", f.Family)
		}
	}

	// Verify merge deduplicates cleanly.
	merged, added := MergeUnconfirmedHosts(res.Hosts[:2], res.Hosts)
	if len(merged) != 7 || added != 5 {
		t.Fatalf("MergeUnconfirmedHosts: len=%d added=%d", len(merged), added)
	}
}

func TestImportNmapXML_RejectsDTDAndEntities(t *testing.T) {
	payloads := []string{
		`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun>&xxe;</nmaprun>`,
		`<?xml version="1.0"?><!doctype nmaprun><nmaprun/>`,
		`<?xml version="1.0"?><!ENTITY lol "lol"><nmaprun/>`,
	}
	for i, p := range payloads {
		if _, err := ImportNmapXML(strings.NewReader(p), NmapOptions{}); !errors.Is(err, ErrNmapUnsafeXML) {
			t.Errorf("case %d: expected ErrNmapUnsafeXML, got %v", i, err)
		}
	}
}

func TestImportNmapXML_CapsAndInvalid(t *testing.T) {
	// Size cap
	if _, err := ImportNmapXML(strings.NewReader(sampleNmapXML), NmapOptions{MaxBytes: 100}); !errors.Is(err, ErrNmapTooLarge) {
		t.Fatalf("expected ErrNmapTooLarge, got %v", err)
	}

	// Host cap
	res, err := ImportNmapXML(strings.NewReader(sampleNmapXML), NmapOptions{MaxHosts: 1})
	if err != nil {
		t.Fatalf("MaxHosts: %v", err)
	}
	if !res.Truncated || res.HostsSeen != 1 || res.EndpointsImported != 5 {
		t.Fatalf("unexpected MaxHosts result: %+v", res)
	}

	// Port cap
	res, err = ImportNmapXML(strings.NewReader(sampleNmapXML), NmapOptions{MaxPortsPerHost: 2})
	if err != nil {
		t.Fatalf("MaxPortsPerHost: %v", err)
	}
	if !res.Truncated {
		t.Fatalf("expected Truncated for MaxPortsPerHost")
	}

	// Missing root
	if _, err := ImportNmapXML(strings.NewReader(`<other><item/></other>`), NmapOptions{}); err == nil {
		t.Fatalf("expected error for missing <nmaprun>")
	}
}
