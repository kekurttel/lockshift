package report

import (
	"strings"
	"testing"

	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/risk"
)

func TestEscapePromLabel(t *testing.T) {
	got := escapePromLabel("a\\b\"c\nd\r\ne /home/alice/key.pem -----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----")
	wantContains := []string{`a\\b\"c\nd\ne`, `[redacted-path]`, `[redacted-secret]`}
	for _, w := range wantContains {
		if !strings.Contains(got, w) {
			t.Errorf("escapePromLabel(%q) missing %q", got, w)
		}
	}
	for _, bad := range []string{"/home/alice", "BEGIN PRIVATE KEY", "\n", "\r"} {
		if strings.Contains(got, bad) {
			t.Errorf("escapePromLabel leaked %q in %q", bad, got)
		}
	}
}

func TestExportPrometheus_FormatAndMetrics(t *testing.T) {
	inv := &model.Inventory{
		WorkspaceID: "ws-prom",
		ToolVersion: "0.6.0",
		KBDate:      "2026-10-01", // > 45 days before 2026-12-26
		Assets: []model.Asset{
			{
				ID:        "1",
				Kind:      model.KindProtocolConfig,
				Quantum:   model.QuantumBroken,
				Classical: model.ClassicalWarned,
				State:     model.StateOpen,
				Locator:   model.Locator{Canonical: "edge:/home/alice/secret.conf", File: "/home/alice/secret.conf"},
				OperationalDeadline: &model.OperationalDeadline{
					Date:   "2027-03-15",
					Scope:  "public-pki",
					Vendor: "chrome",
				},
			},
			{
				ID:        "2",
				Kind:      model.KindProtocolConfig,
				Quantum:   model.QuantumBroken,
				Classical: model.ClassicalWarned,
				State:     model.StateOpen,
				Locator:   model.Locator{Canonical: "edge:tls2.conf", File: "tls2.conf"},
			},
			{
				ID:        "3",
				Kind:      model.KindSignature,
				Quantum:   model.QuantumBroken,
				Classical: model.ClassicalBroken,
				State:     model.StateGone, // excluded
				Locator:   model.Locator{Canonical: "old:md5"},
			},
		},
		Coverage: model.CoverageRecord{Complete: false},
	}

	in := ReportInput{
		Inventory: inv,
		Risk: &risk.Report{
			AsOf: "2026-12-26",
			Items: []risk.Item{
				{AssetID: "1", Lane: risk.LaneQuantumReadLater},
				{AssetID: "2", Lane: risk.LaneQuantumReadLater},
			},
			Deadlines: []risk.DeadlineRef{
				{ID: `chrome-"p256"\2027`, Scope: "public-pki", Vendor: "chrome", Date: "2027-03-15", DaysRemaining: 79},
				{ID: "private-ca-2028", Scope: "private-pki", Vendor: "internal", Date: "2028-01-01", DaysRemaining: 371},
			},
		},
		Exceptions: &model.ExceptionsFile{
			Exceptions: []model.Exception{
				{ID: "e1", Until: "2027-06-01", State: model.ExceptionActive},
				{ID: "e2", Until: "2027-01-10", State: model.ExceptionActive}, // expiring-soon
				{ID: "e3", Until: "2026-06-01", State: model.ExceptionActive}, // expired
			},
		},
		AsOf: "2026-12-26",
	}

	data, err := ExportPrometheus(in)
	if err != nil {
		t.Fatalf("ExportPrometheus: %v", err)
	}
	raw := string(data)

	if !strings.HasSuffix(raw, "\n") || strings.Contains(raw, "\r") {
		t.Errorf("Prometheus output must use LF line endings and end with newline")
	}
	for _, want := range []string{
		"# HELP lockshift_assets_total ",
		"# TYPE lockshift_assets_total gauge",
		`lockshift_assets_total{lane="quantum-read-later",kind="protocol-config",quantum="broken",classical="warned"} 2`,
		"# HELP lockshift_coverage_complete ",
		"# TYPE lockshift_coverage_complete gauge",
		"lockshift_coverage_complete 0",
		"# HELP lockshift_kb_age_days ",
		"lockshift_kb_age_days 86",
		"# HELP lockshift_kb_stale ",
		"lockshift_kb_stale 1",
		"# HELP lockshift_operational_deadline_days ",
		`lockshift_operational_deadline_days{target="chrome-\"p256\"\\2027"} 79`,
		"# HELP lockshift_exceptions_total ",
		`lockshift_exceptions_total{state="active"} 1`,
		`lockshift_exceptions_total{state="expiring-soon"} 1`,
		`lockshift_exceptions_total{state="expired"} 1`,
		`lockshift_exceptions_total{state="revoked"} 0`,
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("missing %q in:\n%s", want, raw)
		}
	}

	for _, forbidden := range []string{"private-ca-2028", "/home/alice", "secret.conf", "BEGIN PRIVATE KEY"} {
		if strings.Contains(raw, forbidden) {
			t.Errorf("Prometheus output leaked %q:\n%s", forbidden, raw)
		}
	}
}

func TestExportPrometheus_NilInventory(t *testing.T) {
	if _, err := ExportPrometheus(ReportInput{}); err == nil {
		t.Fatal("expected error for nil inventory")
	}
}
