package diff

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/probe"
)

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func TestDiffInventoryRegressionsAndImprovements(t *testing.T) {
	conflict := "X-POSTURE-CONFLICT"
	oldInv := model.Inventory{
		SchemaVersion: "1.0.0",
		WorkspaceID:   "ws",
		Assets: []model.Asset{
			{
				ID:        "a-1",
				System:    "web",
				Kind:      model.KindProtocolConfig,
				Use:       model.UseTransportKEX,
				Algorithm: model.Algorithm{Family: "X25519MLKEM768"},
				Quantum:   model.QuantumPQC,
				Classical: model.ClassicalOK,
				Posture:   model.PostureHybridPreferred,
				Diversity: model.DiversityHybrid,
				State:     model.StateProved,
			},
			{
				ID:        "a-2",
				System:    "api",
				Kind:      model.KindSignature,
				Use:       model.UseTransportAuth,
				Algorithm: model.Algorithm{Family: "RSA"},
				Quantum:   model.QuantumBroken,
				Classical: model.ClassicalOK,
				Posture:   model.PostureNA,
				State:     model.StateOpen,
			},
			{
				ID:        "a-3",
				System:    "legacy",
				Kind:      model.KindHash,
				Use:       model.UseDataEncryption,
				Algorithm: model.Algorithm{Family: "SHA-1"},
				Quantum:   model.QuantumNA,
				Classical: model.ClassicalBroken,
				Posture:   model.PostureNA,
				State:     model.StateOpen,
			},
		},
	}
	newInv := model.Inventory{
		SchemaVersion: "1.0.0",
		WorkspaceID:   "ws",
		Assets: []model.Asset{
			{
				ID:        "a-1",
				System:    "web",
				Kind:      model.KindProtocolConfig,
				Use:       model.UseDataEncryption, // use changed!
				Algorithm: model.Algorithm{Family: "X25519"},
				Quantum:   model.QuantumBroken, // pqc -> broken!
				Classical: model.ClassicalWarned,
				Posture:   model.PostureClassicalOnly, // hybrid -> classical!
				Diversity: model.DiversityClassical,
				Conflict:  &conflict, // new conflict!
				State:     model.StateOpen, // reopened!
			},
			{
				ID:        "a-2",
				System:    "api",
				Kind:      model.KindSignature,
				Use:       model.UseTransportAuth,
				Algorithm: model.Algorithm{Family: "ML-DSA"},
				Quantum:   model.QuantumPQC, // improved!
				Classical: model.ClassicalOK,
				Posture:   model.PostureNA,
				State:     model.StateProved,
			},
			{
				ID:        "a-4",
				System:    "edge",
				Kind:      model.KindProtocolConfig,
				Use:       model.UseTransportKEX,
				Algorithm: model.Algorithm{Family: "X25519"},
				Quantum:   model.QuantumBroken,
				Classical: model.ClassicalOK,
				Posture:   model.PostureClassicalOnly,
				State:     model.StateOpen,
			},
		},
	}

	d, err := DiffInventory(mustJSON(t, oldInv), mustJSON(t, newInv))
	if err != nil {
		t.Fatalf("DiffInventory failed: %v", err)
	}
	if !d.Summary.HasRegression {
		t.Fatal("expected regressions")
	}
	if d.Summary.Added != 1 || d.Added[0].ID != "a-4" || !d.Added[0].Regression {
		t.Fatalf("unexpected added: %+v", d.Added)
	}
	if d.Summary.Removed != 1 || d.Removed[0].ID != "a-3" {
		t.Fatalf("unexpected removed: %+v", d.Removed)
	}
	if d.Summary.Changed != 2 || d.Summary.Improvements != 1 {
		t.Fatalf("unexpected summary: %+v", d.Summary)
	}
	if !d.Changed[0].Regression || d.Changed[0].Severity != SeverityCritical {
		t.Fatalf("expected critical regression on a-1, got %+v", d.Changed[0])
	}
	seen := map[string]bool{}
	for _, fc := range d.Changed[0].Changes {
		if fc.Regression {
			seen[fc.Field] = true
		}
	}
	for _, want := range []string{"quantum", "classical", "posture", "use", "conflict", "diversity", "state"} {
		if !seen[want] {
			t.Errorf("expected regression flag on field %q; got %+v", want, d.Changed[0].Changes)
		}
	}

	// Determinism check
	d2, err := DiffInventory(mustJSON(t, oldInv), mustJSON(t, newInv))
	if err != nil {
		t.Fatal(err)
	}
	j1, _ := MarshalJSONDeterministic(d)
	j2, _ := MarshalJSONDeterministic(d2)
	if string(j1) != string(j2) {
		t.Fatal("JSON output is not deterministic")
	}
}

func TestDiffInventoryEscapesUntrustedMarkdownAndTerminal(t *testing.T) {
	oldInv := model.Inventory{Assets: []model.Asset{}}
	newInv := model.Inventory{
		Assets: []model.Asset{
			{
				ID:        "a|b<script>alert(1)</script>\n# evil",
				System:    "sys\x1b[31mred\x1b[0m",
				Kind:      model.KindSignature,
				Use:       model.UseTransportAuth,
				Algorithm: model.Algorithm{Family: "RSA"},
				Quantum:   model.QuantumBroken,
				Classical: model.ClassicalOK,
				Posture:   model.PostureNA,
				State:     model.StateOpen,
			},
		},
	}
	d, err := DiffInventory(mustJSON(t, oldInv), mustJSON(t, newInv))
	if err != nil {
		t.Fatal(err)
	}
	mdOut := d.FormatMarkdown()
	if strings.Contains(mdOut, "<script>") || strings.Contains(mdOut, "\n# evil") || !strings.Contains(mdOut, "&lt;script&gt;") || !strings.Contains(mdOut, `a\|b`) {
		t.Fatalf("markdown output not safely escaped:\n%s", mdOut)
	}
	txtOut := d.FormatText()
	if strings.Contains(txtOut, "\x1b[31m") {
		t.Fatalf("text output contains raw ANSI escape:\n%q", txtOut)
	}
}

func TestDiffProbeDowngradesAndCertChange(t *testing.T) {
	oldP := []probe.HostProbeResult{
		{
			Host: model.Host{Address: "example.com", Port: 443, Protocol: "tls"},
			TLS: &probe.TLSVerdictSummary{
				Verdict:     "hybrid-preferred",
				Stable:      true,
				T3Choice:    probe.GroupX25519MLKEM768,
				SupportedPQ: []uint16{probe.GroupX25519MLKEM768, probe.GroupSecP384MLKEM1024},
				Probes: map[string]probe.FlightResult{
					"T1": {Kind: "SH", Version: probe.TLSVersion13, Group: probe.GroupX25519MLKEM768},
					"T2": {Kind: "HRR", Version: probe.TLSVersion13, Group: probe.GroupX25519MLKEM768},
				},
			},
			CertChain: &probe.CertChainResult{
				Certs: []probe.CertInfo{
					{Position: 0, KeyFamily: "ECDSA", Curve: "P-384", KeyBits: 384, Issuer: "CN=OldCA", SPKISHA256: "aaa"},
					{Position: 1, IsCA: true, KeyFamily: "ECDSA", Curve: "P-384", KeyBits: 384, SPKISHA256: "ca1"},
				},
			},
		},
	}
	newP := []probe.HostProbeResult{
		{
			Host: model.Host{Address: "example.com", Port: 443, Protocol: "tls"},
			TLS: &probe.TLSVerdictSummary{
				Verdict:       "classical-only",
				Stable:        true,
				T3Choice:      probe.GroupX25519,
				SupportedPQ:   nil,
				TLS12Accepted: true,
				OldTLS10:      true,
				Probes: map[string]probe.FlightResult{
					"T1": {Kind: "SH", Version: probe.TLSVersion12, Group: probe.GroupX25519},
					"T2": {Kind: "SH", Version: probe.TLSVersion12, Group: probe.GroupX25519},
				},
			},
			CertChain: &probe.CertChainResult{
				HasP256CA: true,
				Certs: []probe.CertInfo{
					{Position: 0, KeyFamily: "RSA", KeyBits: 2048, Issuer: "CN=NewCA", SPKISHA256: "bbb"},
					{Position: 1, IsCA: true, KeyFamily: "ECDSA", Curve: "P-256", KeyBits: 256, SPKISHA256: "ca2"},
				},
			},
		},
	}

	d, err := DiffProbe(mustJSON(t, oldP), mustJSON(t, newP))
	if err != nil {
		t.Fatalf("DiffProbe failed: %v", err)
	}
	if !d.Summary.HasRegression || d.Summary.Changed != 1 {
		t.Fatalf("unexpected summary: %+v", d.Summary)
	}
	fields := map[string]FieldChange{}
	for _, fc := range d.Hosts[0].Changes {
		fields[fc.Field] = fc
	}
	for _, f := range []string{"tls.verdict", "tls.group", "tls.version", "tls.hrr.T2", "tls.old_tls10_accepted", "cert.has_p256_ca"} {
		fc, ok := fields[f]
		if !ok || !fc.Regression {
			t.Errorf("expected regression for %s, got %+v", f, fc)
		}
	}
	for _, f := range []string{"cert.leaf_key", "cert.leaf_issuer", "cert.ca_spki_sha256"} {
		if _, ok := fields[f]; !ok {
			t.Errorf("expected change for %s", f)
		}
	}
}

func TestCheckDrift(t *testing.T) {
	classicalProbe := mustJSON(t, probe.HostProbeResult{
		Host: model.Host{Address: "edge.example", Port: 443, Protocol: "tls"},
		TLS: &probe.TLSVerdictSummary{
			Verdict:  "classical-only",
			T3Choice: probe.GroupX25519,
			Probes: map[string]probe.FlightResult{
				"T1": {Kind: "SH", Version: probe.TLSVersion13, Group: probe.GroupX25519},
			},
		},
	})
	rep, err := CheckDrift("X25519MLKEM768/X25519:secp384r1", classicalProbe)
	if err != nil {
		t.Fatalf("CheckDrift failed: %v", err)
	}
	if !rep.Summary.HasDrift || rep.Summary.Drifted != 1 {
		t.Fatalf("expected drift, got %+v", rep.Summary)
	}
	if rep.Findings[0].Conflict != "X-POSTURE-CONFLICT" || rep.Findings[0].Status != DriftFound {
		t.Fatalf("expected X-POSTURE-CONFLICT DRIFT, got %+v", rep.Findings[0])
	}

	// Tiered config vs hybrid-supported live fallback => DRIFT warning
	supportedProbe := mustJSON(t, probe.TLSVerdictSummary{
		Verdict:  "hybrid-supported",
		T3Choice: probe.GroupX25519MLKEM768,
	})
	rep2, err := CheckDrift("X25519MLKEM768/X25519", supportedProbe)
	if err != nil {
		t.Fatal(err)
	}
	if !rep2.Summary.HasDrift || rep2.Findings[0].Severity != SeverityWarning {
		t.Fatalf("expected warning drift for tiered vs hybrid-supported, got %+v", rep2.Findings[0])
	}

	// In-sync case
	hybridProbe := mustJSON(t, probe.HostProbeResult{
		Host: model.Host{Address: "edge.example", Port: 443, Protocol: "tls"},
		TLS: &probe.TLSVerdictSummary{
			Verdict:  "hybrid-preferred",
			T3Choice: probe.GroupX25519MLKEM768,
		},
	})
	rep3, err := CheckDrift("X25519MLKEM768/X25519", hybridProbe)
	if err != nil {
		t.Fatal(err)
	}
	if rep3.Summary.HasDrift || rep3.Summary.InSync != 1 {
		t.Fatalf("expected IN_SYNC, got %+v", rep3)
	}

	// Family mismatch case
	wrongFamProbe := mustJSON(t, probe.HostProbeResult{
		Host: model.Host{Address: "edge.example", Port: 443, Protocol: "tls"},
		TLS: &probe.TLSVerdictSummary{
			Verdict:  "hybrid-preferred",
			T3Choice: probe.GroupX25519MLKEM768,
		},
	})
	rep4, err := CheckDrift("SecP384r1MLKEM1024/secp384r1", wrongFamProbe)
	if err != nil {
		t.Fatal(err)
	}
	if !rep4.Summary.HasDrift || rep4.Findings[0].Conflict != "X-POSTURE-CONFLICT" {
		t.Fatalf("expected family mismatch drift, got %+v", rep4.Findings[0])
	}

	// ExtractConfigGroup from nginx.conf
	nginxCfg := []byte(`
http {
  server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768/X25519:secp384r1;
  }
}
`)
	grp, err := ExtractConfigGroup("nginx.conf", nginxCfg)
	if err != nil {
		t.Fatalf("ExtractConfigGroup failed: %v", err)
	}
	if grp != "X25519MLKEM768/X25519:secp384r1" {
		t.Fatalf("unexpected group: %q", grp)
	}
}

func TestInvalidInputsAndAutoDetect(t *testing.T) {
	if _, err := DiffInventory([]byte(`{}`), []byte(`{"assets":[]}`)); err == nil {
		t.Fatal("expected error for missing assets field")
	}
	if _, err := DiffInventory([]byte(`not json`), []byte(`{"assets":[]}`)); err == nil {
		t.Fatal("expected error for malformed JSON")
	}
	if _, err := DiffProbe([]byte(`{}`), []byte(`[]`)); err == nil {
		t.Fatal("expected error for invalid probe object")
	}
	if _, err := CheckDrift("   ", []byte(`{"verdict":"classical-only"}`)); err == nil {
		t.Fatal("expected error for empty intended config group")
	}
	if k, err := AutoDetectKind([]byte(`{"assets":[]}`), []byte(`{"assets":[]}`)); err != nil || k != "inventory" {
		t.Fatalf("expected inventory, got %q %v", k, err)
	}
	if k, err := AutoDetectKind([]byte(`[{"host":{"address":"a"}}]`), []byte(`{"host":{"address":"a"}}`)); err != nil || k != "probe" {
		t.Fatalf("expected probe, got %q %v", k, err)
	}
	if _, err := AutoDetectKind([]byte(`{"assets":[]}`), []byte(`[{"host":{"address":"a"}}]`)); err == nil {
		t.Fatal("expected mismatch error")
	}
}
