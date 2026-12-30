package scan

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAnalyzeNginxLogKVAndHexTokensAndPrivacy(t *testing.T) {
	logData := strings.Join([]string{
		`2026-12-30T08:00:00Z tls=TLSv1.3 curve=X25519MLKEM768 offered=X25519MLKEM768:X25519 cipher=TLS_AES_256_GCM_SHA384 status=200`,
		`2026-12-30T08:00:01Z tls=TLSv1.3 curve=0x11ec status=200`,
		`2026-12-30T08:00:02Z tls=TLSv1.3 curve=4588 status=200`,
		`2026-12-30T08:00:03Z tls=TLSv1.3 curve=SecP384r1MLKEM1024 status=200`,
		`2026-12-30T08:00:04Z tls=TLSv1.3 curve=0x11ed status=200`,
		`2026-12-30T08:00:05Z tls=TLSv1.3 curve=4589 status=200`,
		`2026-12-30T08:00:06Z tls=TLSv1.3 curve=SecP256r1MLKEM768 status=200`,
		`2026-12-30T08:00:07Z tls=TLSv1.3 curve=X25519 status=200`,
		`2026-12-30T08:00:08Z tls=TLSv1.3 curve=0x001d status=200`,
		`2026-12-30T08:00:09Z tls=TLSv1.3 curve=29 status=200`,
		`2026-12-30T08:00:10Z tls=TLSv1.2 curve=prime256v1 status=200`,
		`2026-12-30T08:00:11Z tls=TLSv1.2 curve=secp384r1 status=200`,
		// Privacy trap: IP, UA, cookie, secret path, and unknown token containing PII
		`203.0.113.42 - - tls=TLSv1.3 curve=203.0.113.42 ua="SecretAgent/9.9" cookie="session=SUPERSECRET" path="/private/token"`,
		`malformed line with 198.51.100.77 /admin/secret`,
	}, "\n")

	stats, err := AnalyzeNginxLog(strings.NewReader(logData), NginxLogOptions{})
	if err != nil {
		t.Fatalf("AnalyzeNginxLog failed: %v", err)
	}
	if stats.TotalLines != 14 {
		t.Fatalf("expected 14 lines, got %d", stats.TotalLines)
	}
	if stats.HybridCount != 7 {
		t.Fatalf("expected 7 hybrid, got %d", stats.HybridCount)
	}
	if stats.ClassicalCount != 5 {
		t.Fatalf("expected 5 classical, got %d", stats.ClassicalCount)
	}
	if stats.UnknownCount != 1 {
		t.Fatalf("expected 1 unknown, got %d", stats.UnknownCount)
	}
	if stats.UnparsedCount != 1 {
		t.Fatalf("expected 1 unparsed, got %d", stats.UnparsedCount)
	}

	// Verify canonical grouping of aliases
	byGroup := map[string]int{}
	for _, g := range stats.Groups {
		byGroup[g.Group] = g.Count
	}
	if byGroup["X25519MLKEM768"] != 3 || byGroup["SecP384r1MLKEM1024"] != 3 || byGroup["SecP256r1MLKEM768"] != 1 {
		t.Fatalf("unexpected hybrid group counts: %+v", byGroup)
	}
	if byGroup["X25519"] != 3 || byGroup["secp256r1"] != 1 || byGroup["secp384r1"] != 1 {
		t.Fatalf("unexpected classical group counts: %+v", byGroup)
	}

	// Strict privacy assertions across JSON, text, and markdown outputs.
	jBytes, _ := json.Marshal(stats)
	for _, out := range []string{string(jBytes), stats.FormatText(), stats.FormatMarkdown()} {
		for _, forbidden := range []string{
			"203.0.113.42", "198.51.100.77", "SecretAgent", "SUPERSECRET", "/private/token", "/admin/secret",
		} {
			if strings.Contains(out, forbidden) {
				t.Fatalf("PII leaked into output (%q): %s", forbidden, out)
			}
		}
	}
}

func TestAnalyzeNginxLogJSONLines(t *testing.T) {
	logData := strings.Join([]string{
		`{"time":"2026-12-30T08:00:00Z","remote_addr":"192.0.2.99","user_agent":"Mozilla/5.0","request":"GET /api/key?token=abc","ssl_protocol":"TLSv1.3","ssl_curve":"0x11ec"}`,
		`{"remote_addr":"192.0.2.100","tls_version":"TLSv1.2","group":"prime256v1","cookie":"sid=xyz"}`,
		`{"remote_addr":"192.0.2.101","tls_version":"TLSv1.3","curve":"-"}`,
		`{"remote_addr":"192.0.2.102","status":200}`,
		`{"tls_version":"NOT_A_VERSION_192.0.2.103","curve":"4589"}`,
	}, "\n")

	stats, err := AnalyzeNginxLog(strings.NewReader(logData), NginxLogOptions{})
	if err != nil {
		t.Fatalf("AnalyzeNginxLog failed: %v", err)
	}
	if stats.HybridCount != 2 || stats.ClassicalCount != 1 || stats.UnknownCount != 1 || stats.UnparsedCount != 1 {
		t.Fatalf("unexpected counts: %+v", stats)
	}
	jBytes, _ := json.Marshal(stats)
	for _, forbidden := range []string{"192.0.2.", "Mozilla", "/api/key", "token=abc", "sid=xyz", "NOT_A_VERSION"} {
		if strings.Contains(string(jBytes), forbidden) {
			t.Fatalf("PII or raw token leaked in JSON (%q): %s", forbidden, string(jBytes))
		}
	}
}

func TestAnalyzeNginxLogCaps(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 10; i++ {
		b.WriteString("tls=TLSv1.3 curve=0x11ec\n")
	}
	stats, err := AnalyzeNginxLog(strings.NewReader(b.String()), NginxLogOptions{MaxLines: 4})
	if err != nil {
		t.Fatal(err)
	}
	if !stats.Truncated || stats.TotalLines != 4 {
		t.Fatalf("expected truncated at 4 lines, got %+v", stats)
	}

	// Byte cap
	stats2, err := AnalyzeNginxLog(strings.NewReader(b.String()), NginxLogOptions{MaxBytes: 30})
	if err != nil {
		t.Fatal(err)
	}
	if !stats2.Truncated {
		t.Fatalf("expected byte-cap truncation, got %+v", stats2)
	}
}
