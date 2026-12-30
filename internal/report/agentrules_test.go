package report

import (
	"strings"
	"testing"

	"github.com/kekurttel/lockshift/internal/model"
)

func TestRenderAgentRules_ENAndTR(t *testing.T) {
	inv := &model.Inventory{
		WorkspaceID: "ws-rules",
		ToolVersion: "0.6.0",
		KBDate:      "2026-10-01", // stale on 2026-12-26
		Assets: []model.Asset{
			{
				ID:        "1",
				Kind:      model.KindProtocolConfig,
				Scope:     model.ScopeProd,
				State:     model.StateOpen,
				Flags:     []string{"mlkem-512-discouraged"},
				Algorithm: model.Algorithm{Family: "ML-KEM", Name: "ML-KEM-512"},
				Locator:   model.Locator{File: "deploy/nginx.conf"},
				Sources:   []model.SourceRecord{{RuleID: "CFG-NGINX-TLS"}},
			},
			{
				ID:        "2",
				Kind:      model.KindSignature,
				Scope:     model.ScopeProd,
				State:     model.StateOpen,
				Algorithm: model.Algorithm{Family: "ECDSA", Name: "ES256"},
				Locator:   model.Locator{File: "cmd/api/auth.go"},
				Sources:   []model.SourceRecord{{RuleID: "GO-JWT-TOK"}},
			},
			{
				ID:        "3",
				Kind:      model.KindProtocolConfig,
				Scope:     model.ScopeProd,
				State:     model.StateOpen,
				Algorithm: model.Algorithm{Family: "ECDH", Name: "curve25519"},
				Locator:   model.Locator{File: "etc/ssh/sshd_config", Protocol: "ssh"},
				Sources:   []model.SourceRecord{{RuleID: "CFG-SSH-KEX"}},
			},
		},
		Coverage: model.CoverageRecord{FilesSeen: 10, FilesParsed: 9, Complete: false},
	}

	ws := &model.Workspace{
		Workspace: model.WorkspaceMeta{
			ID:       "ws-rules",
			Name:     "acme-gateway (/home/alice/acme) -----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
			Profiles: []string{"baseline-nist"},
		},
	}

	enBytes, err := RenderAgentRules(ReportInput{
		Workspace: ws,
		Inventory: inv,
		AsOf:      "2026-12-26",
		Lang:      "en",
	})
	if err != nil {
		t.Fatalf("RenderAgentRules(en): %v", err)
	}
	en := string(enBytes)

	for _, want := range []string{
		"AGENTS.md",
		"CLAUDE.md",
		"baseline-nist",
		"X25519MLKEM768",
		"`/`",
		"ML-KEM-512",
		"lockshift ci",
		"private key",
		"Go",
		"OpenSSH",
		"nginx / OpenSSL",
		"INCOMPLETE",
		"45 days",
		"NOT a formal audit",
	} {
		if !strings.Contains(en, want) {
			t.Errorf("EN agent rules missing %q:\n%s", want, en)
		}
	}
	for _, forbidden := range []string{"/home/alice", "BEGIN PRIVATE KEY"} {
		if strings.Contains(en, forbidden) {
			t.Errorf("EN agent rules leaked %q", forbidden)
		}
	}

	trBytes, err := RenderAgentRules(ReportInput{
		Workspace: ws,
		Inventory: inv,
		AsOf:      "2026-12-26",
		Lang:      "tr",
	})
	if err != nil {
		t.Fatalf("RenderAgentRules(tr): %v", err)
	}
	tr := string(trBytes)
	for _, want := range []string{
		"Kriptografi Koruma Kuralları (Lockshift)",
		"X25519MLKEM768",
		"`/`",
		"ML-KEM-512",
		"lockshift ci",
		"EKSİK",
		"45 günden eski",
		"sertifikasyon",
		"OpenSSH",
	} {
		if !strings.Contains(tr, want) {
			t.Errorf("TR agent rules missing %q:\n%s", want, tr)
		}
	}
}

func TestRenderAgentRules_NilInventory(t *testing.T) {
	if _, err := RenderAgentRules(ReportInput{}); err == nil {
		t.Fatal("expected error for nil inventory")
	}
}
