package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kekurttel/lockshift/internal/evidence"
	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
)

func fixedClock(iso string) model.Clock {
	t, err := time.Parse("2006-01-02T15:04:05Z", iso)
	if err != nil {
		panic(err)
	}
	return func() time.Time { return t }
}

func setupTestWorkspace(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	lockshiftDir := filepath.Join(dir, ".lockshift")
	if err := os.MkdirAll(filepath.Join(lockshiftDir, "patches", "step-nginx"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(lockshiftDir, "rehearsals"), 0o755); err != nil {
		t.Fatal(err)
	}

	ws := &model.Workspace{
		SchemaVersion: model.SchemaVersion,
		Workspace: model.WorkspaceMeta{
			ID:       "11111111-2222-4333-8444-555555555555",
			Name:     "test-acme",
			Path:     model.PathCompany,
			Regions:  []string{"eu"},
			Profiles: []string{"baseline-nist"},
		},
		Systems: []model.System{
			{ID: "edge", Name: "Edge Proxy", Tier: "critical", Exposure: "internet", DependsOn: []string{"api"}},
			{ID: "api", Name: "Core API", Tier: "critical", Exposure: "internal"},
		},
		DataClasses: []model.DataClass{
			{ID: "pii", Name: "Customer PII", SecretFor: "10y"},
		},
		Vendors: []model.Vendor{
			{
				ID:      "acme-cdn",
				Name:    "Acme CDN",
				Product: "Edge TLS",
				Contact: "sec@acme.example",
				Status:  "contacted",
				AskedAt: "2026-11-01",
				Due:     "2026-12-01",
				Answer:  "<script>alert('vendor-xss')</script>",
			},
		},
	}
	if err := model.SaveWorkspaceDoc(filepath.Join(lockshiftDir, "workspace.yaml"), ws, nil); err != nil {
		t.Fatal(err)
	}

	bits2048 := 2048
	p256 := "P-256"
	inv := &model.Inventory{
		SchemaVersion: model.SchemaVersion,
		WorkspaceID:   ws.Workspace.ID,
		GeneratedAt:   "2026-12-26T10:00:00Z",
		ToolVersion:   "0.4.0",
		KBDate:        "2026-12-26",
		Assets: []model.Asset{
			{
				ID:         "a00000000001",
				System:     "edge",
				Kind:       model.KindProtocolConfig,
				Use:        model.UseTransportKEX,
				Role:       model.RoleConfigure,
				Scope:      model.ScopeProd,
				Algorithm:  model.Algorithm{Family: "ECDH", Name: "X25519", Curve: &p256, Params: "resolved"},
				Quantum:    model.QuantumBroken,
				Classical:  model.ClassicalWarned,
				Posture:    model.PostureOffExplicit,
				Diversity:  model.DiversityClassical,
				Locator:    model.Locator{Canonical: "repo:nginx.conf#cfg:tls:ssl_ecdh_curve", File: "<img src=x onerror=alert(1)>.conf", Line: 12, Symbol: "<svg/onload=alert('sym')>"},
				Confidence: model.ConfidenceHigh,
				State:      model.StateOpen,
			},
			{
				ID:         "a00000000002",
				System:     "api",
				Kind:       model.KindCertificate,
				Use:        model.UseUnknown,
				Role:       model.RoleVerify,
				Scope:      model.ScopeProd,
				Algorithm:  model.Algorithm{Family: "RSA", Name: "RSA-2048", Bits: &bits2048, Params: "resolved"},
				Quantum:    model.QuantumBroken,
				Classical:  model.ClassicalOK,
				Posture:    model.PostureNA,
				Diversity:  model.DiversityClassical,
				Locator:    model.Locator{Canonical: "net:tls://api.example.com:443", Host: "<script>alert('san')</script>.example.com", Port: 443, Symbol: "SSH-2.0-<script>alert('ssh')</script>"},
				Confidence: model.ConfidenceHigh,
				State:      model.StateOpen,
			},
		},
		Coverage: model.CoverageRecord{
			Scan:        "scan-1",
			FilesSeen:   10,
			FilesParsed: 9,
			Skipped:     []model.SkippedFile{{Path: "legacy/a.py", Why: model.SkipParseError, Detail: "syntax error"}},
			NotLookedAt: []string{"third-party vendor: api.stripe.com"},
			Complete:    false,
		},
	}
	if err := model.SaveInventory(filepath.Join(lockshiftDir, "inventory.json"), inv); err != nil {
		t.Fatal(err)
	}

	pl := &model.Plan{
		SchemaVersion: model.SchemaVersion,
		Steps: []model.Step{
			{
				ID:      "step-nginx",
				Title:   "Enable hybrid TLS in nginx",
				Recipe:  "nginx-hybrid",
				Assets:  []string{"a00000000001"},
				Wave:    0,
				Band:    "now",
				Owner:   "platform",
				Due:     "2027-01-20",
				Notes:   "<script>alert('yaml-note')</script>",
				State:   model.StepRehearsed,
				Version: 1,
			},
		},
	}
	if err := model.SavePlanDoc(filepath.Join(lockshiftDir, "plan.yaml"), nil, pl); err != nil {
		t.Fatal(err)
	}

	_ = os.WriteFile(filepath.Join(lockshiftDir, "patches", "step-nginx", "forward.patch"), []byte("--- a/nginx.conf\n+++ b/nginx.conf\n+ssl_ecdh_curve X25519MLKEM768/X25519:secp384r1:secp256r1;\n"), 0o644)
	_ = os.WriteFile(filepath.Join(lockshiftDir, "patches", "step-nginx", "back.patch"), []byte("--- a/nginx.conf\n+++ b/nginx.conf\n-ssl_ecdh_curve X25519MLKEM768/X25519:secp384r1:secp256r1;\n"), 0o644)
	_ = os.WriteFile(filepath.Join(lockshiftDir, "patches", "step-nginx", "README.md"), []byte("# step-nginx\n"), 0o644)
	_ = os.WriteFile(filepath.Join(lockshiftDir, "rehearsals", "step-nginx.json"), []byte(`{"step_id":"step-nginx","verdict":"go with conditions","rollback_verified":true,"notes":["IW10 extra RTT computed, not measured"]}`), 0o644)

	_, _, err := evidence.Append(filepath.Join(lockshiftDir, "evidence.jsonl"), evidence.AppendInput{
		WorkspaceID: ws.Workspace.ID,
		Actor:       "scanner",
		ActorKind:   model.ActorMachine,
		Type:        model.EvidenceScan,
		Subject:     "repo",
		Facts:       map[string]any{"files_parsed": 9},
	}, fixedClock("2026-12-26T10:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func startTestServer(t *testing.T, dir string, clk model.Clock) *Server {
	t.Helper()
	srv, err := New(Config{
		WorkspaceDir: dir,
		BindAddr:     "127.0.0.1",
		Port:         0,
		Clock:        clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return srv
}

func assertSecurityHeaders(t *testing.T, h http.Header) {
	t.Helper()
	csp := h.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self' data:", "connect-src 'self'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP missing %q; got %q", want, csp)
		}
	}
	if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := h.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy = %q, want no-referrer", got)
	}
	if got := h.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
}

func TestLoopbackOnlyBindRejected(t *testing.T) {
	dir := t.TempDir()
	for _, addr := range []string{"0.0.0.0", "::", "192.168.1.10", "evil.example", "10.0.0.1"} {
		_, err := New(Config{WorkspaceDir: dir, BindAddr: addr})
		if err == nil {
			t.Errorf("expected error for non-loopback bind %q", addr)
		}
	}
	for _, addr := range []string{"", "127.0.0.1", "::1"} {
		srv, err := New(Config{WorkspaceDir: dir, BindAddr: addr})
		if err != nil {
			t.Errorf("unexpected error for loopback bind %q: %v", addr, err)
		}
		if srv == nil {
			t.Errorf("nil server for %q", addr)
		}
	}
}

func TestUnauthenticated401EveryRouteAndFreshTokens(t *testing.T) {
	dir := setupTestWorkspace(t)
	s1 := startTestServer(t, dir, fixedClock("2026-12-26T12:00:00Z"))
	s2 := startTestServer(t, dir, fixedClock("2026-12-26T12:00:00Z"))

	if s1.BearerToken() == s2.BearerToken() || s1.CSRFToken() == s2.CSRFToken() || s1.AuthURL() == s2.AuthURL() {
		t.Fatal("expected distinct fresh cryptographic tokens per server start")
	}

	routes := []string{
		"/", "/assets/app.css", "/assets/app.js",
		"/api/session", "/api/overview", "/api/assets",
		"/api/plan", "/api/steps/step-nginx", "/api/exceptions",
		"/api/vendors", "/api/evidence", "/api/knowledge", "/api/settings",
	}
	client := &http.Client{Timeout: 5 * time.Second}
	for _, path := range routes {
		resp, err := client.Get(s1.BaseURL() + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		assertSecurityHeaders(t, resp.Header)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("GET %s without auth = %d, want 401", path, resp.StatusCode)
		}
	}
}

func TestOneTimeCodeExchangeAndReplayRejected(t *testing.T) {
	dir := setupTestWorkspace(t)
	srv := startTestServer(t, dir, fixedClock("2026-12-26T12:00:00Z"))

	noRedirect := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{DisableKeepAlives: true},
	}
	// First exchange succeeds with 303 See Other -> / and HttpOnly; SameSite=Strict cookie.
	authURL := srv.AuthURL()
	resp, err := noRedirect.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	assertSecurityHeaders(t, resp.Header)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("first /auth exchange = %d, want 303", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Fatalf("Location = %q, want /", loc)
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 session cookie, got %d", len(cookies))
	}
	c := cookies[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie flags wrong: HttpOnly=%v SameSite=%v", c.HttpOnly, c.SameSite)
	}
	if !strings.HasPrefix(c.Name, fmt.Sprintf("lockshift_%d_", srv.Port())) {
		t.Fatalf("expected port-prefixed cookie name, got %q", c.Name)
	}

	// Cookie grants access to / and /assets/app.js.
	req, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/assets/app.js", nil)
	req.AddCookie(c)
	ar, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	ar.Body.Close()
	if ar.StatusCode != http.StatusOK {
		t.Fatalf("GET /assets/app.js with session cookie = %d, want 200", ar.StatusCode)
	}

	// Replay MUST be rejected with 401.
	replay, err := noRedirect.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	replay.Body.Close()
	if replay.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed /auth code = %d, want 401", replay.StatusCode)
	}
}

func TestHostAllowlistCSRFAndContentType(t *testing.T) {
	dir := setupTestWorkspace(t)
	srv, err := New(Config{WorkspaceDir: dir, BindAddr: "127.0.0.1", Port: 43219, Clock: fixedClock("2026-12-26T12:00:00Z")})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	validHost := "127.0.0.1:43219"
	validOrigin := "http://127.0.0.1:43219"

	// Host DNS rebinding checks -> 403.
	for _, badHost := range []string{"evil.example", "127.0.0.1.nip.io", "localhost:9999", ""} {
		req := httptest.NewRequest(http.MethodGet, "/api/session", nil)
		req.Host = badHost
		req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		assertSecurityHeaders(t, rec.Header())
		if rec.Code != http.StatusForbidden {
			t.Errorf("Host %q -> %d, want 403", badHost, rec.Code)
		}
	}

	// OPTIONS -> 405 with zero CORS headers.
	optReq := httptest.NewRequest(http.MethodOptions, "/api/steps/step-nginx", nil)
	optReq.Host = validHost
	optRec := httptest.NewRecorder()
	h.ServeHTTP(optRec, optReq)
	if optRec.Code != http.StatusMethodNotAllowed {
		t.Errorf("OPTIONS -> %d, want 405", optRec.Code)
	}
	if optRec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("unexpected CORS header on OPTIONS")
	}

	// Foreign / null / missing Origin -> 403.
	for _, badOrigin := range []string{"https://evil.example", "http://127.0.0.1:9999", "null", ""} {
		req := httptest.NewRequest(http.MethodPatch, "/api/steps/step-nginx", strings.NewReader(`{"owner":"bob","expected_version":1}`))
		req.Host = validHost
		req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
		if badOrigin != "" {
			req.Header.Set("Origin", badOrigin)
		}
		req.Header.Set("X-Lockshift-CSRF", srv.CSRFToken())
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Origin %q -> %d, want 403", badOrigin, rec.Code)
		}
	}

	// Cross-site Sec-Fetch-Site -> 403.
	req := httptest.NewRequest(http.MethodPatch, "/api/steps/step-nginx", strings.NewReader(`{"owner":"bob","expected_version":1}`))
	req.Host = validHost
	req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
	req.Header.Set("Origin", validOrigin)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("X-Lockshift-CSRF", srv.CSRFToken())
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("Sec-Fetch-Site cross-site -> %d, want 403", rec.Code)
	}

	// Missing CSRF header -> 403.
	req = httptest.NewRequest(http.MethodPatch, "/api/steps/step-nginx", strings.NewReader(`{"owner":"bob","expected_version":1}`))
	req.Host = validHost
	req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
	req.Header.Set("Origin", validOrigin)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("missing CSRF -> %d, want 403", rec.Code)
	}

	// Simple-form content types -> 415.
	for _, ct := range []string{"application/x-www-form-urlencoded", "multipart/form-data; boundary=abc", "text/plain"} {
		req := httptest.NewRequest(http.MethodPatch, "/api/steps/step-nginx", strings.NewReader("owner=bob"))
		req.Host = validHost
		req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
		req.Header.Set("Origin", validOrigin)
		req.Header.Set("X-Lockshift-CSRF", srv.CSRFToken())
		req.Header.Set("Content-Type", ct)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("Content-Type %q -> %d, want 415", ct, rec.Code)
		}
	}
}

func TestTraversalOversizedAndForbiddenRoutes(t *testing.T) {
	dir := setupTestWorkspace(t)
	srv, err := New(Config{WorkspaceDir: dir, BindAddr: "127.0.0.1", Port: 43220, Clock: fixedClock("2026-12-26T12:00:00Z")})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	host := "127.0.0.1:43220"
	origin := "http://127.0.0.1:43220"

	// Traversal -> 400.
	for _, path := range []string{"/api/steps/../../etc/passwd", "/api/steps/%2e%2e%2fsecret", "/api/vendors/..\\win.ini"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = host
		req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest && rec.Code != http.StatusNotFound {
			t.Errorf("traversal %s -> %d, want 400/404", path, rec.Code)
		}
	}

	// Oversized body (> 1 MiB) -> 413.
	big := `{"owner":"` + strings.Repeat("a", MaxRequestBodyBytes+100) + `","expected_version":1}`
	req := httptest.NewRequest(http.MethodPatch, "/api/steps/step-nginx", strings.NewReader(big))
	req.Host = host
	req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
	req.Header.Set("Origin", origin)
	req.Header.Set("X-Lockshift-CSRF", srv.CSRFToken())
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body -> %d, want 413", rec.Code)
	}

	// Forbidden endpoints MUST return 404 or 405.
	forbidden := []struct{ method, path string }{
		{http.MethodPost, "/api/apply"},
		{http.MethodPost, "/api/steps/step-nginx/apply"},
		{http.MethodPost, "/api/patch/apply"},
		{http.MethodPost, "/api/hosts/confirm"},
		{http.MethodPost, "/api/probe"},
		{http.MethodGet, "/api/files?path=/etc/passwd"},
		{http.MethodGet, "/api/read?path=/etc/passwd"},
	}
	for _, f := range forbidden {
		req := httptest.NewRequest(f.method, f.path, strings.NewReader(`{}`))
		req.Host = host
		req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
		req.Header.Set("Origin", origin)
		req.Header.Set("X-Lockshift-CSRF", srv.CSRFToken())
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("forbidden route %s %s -> %d, want 404/405", f.method, f.path, rec.Code)
		}
	}
	for _, route := range RegisteredRoutes() {
		low := strings.ToLower(route)
		for _, banned := range []string{"apply", "confirm", "probe", "/files", "/read"} {
			if strings.Contains(low, banned) {
				t.Errorf("registered route %q violates forbidden surface (%q)", route, banned)
			}
		}
	}
}

func TestOptimisticConcurrency428And409(t *testing.T) {
	dir := setupTestWorkspace(t)
	srv := startTestServer(t, dir, fixedClock("2026-12-26T12:00:00Z"))
	client := &http.Client{Timeout: 5 * time.Second}

	patchStep := func(body string, ifMatch string) *http.Response {
		req, _ := http.NewRequest(http.MethodPatch, srv.BaseURL()+"/api/steps/step-nginx", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
		req.Header.Set("Origin", srv.BaseURL())
		req.Header.Set("X-Lockshift-CSRF", srv.CSRFToken())
		req.Header.Set("Content-Type", "application/json")
		if ifMatch != "" {
			req.Header.Set("If-Match", ifMatch)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Missing both If-Match and expected_version -> 428.
	r428 := patchStep(`{"owner":"alice"}`, "")
	r428.Body.Close()
	if r428.StatusCode != http.StatusPreconditionRequired {
		t.Fatalf("missing version -> %d, want 428", r428.StatusCode)
	}

	// Tab 1 edits step v1 -> 200 (becomes v2).
	r1 := patchStep(`{"owner":"alice","notes":"updated by tab 1"}`, `"1"`)
	r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("tab 1 edit -> %d, want 200", r1.StatusCode)
	}

	// Tab 2 tries stale v1 -> 409 Conflict!
	r2 := patchStep(`{"owner":"mallory","notes":"stale overwrite"}`, `"1"`)
	defer r2.Body.Close()
	if r2.StatusCode != http.StatusConflict {
		t.Fatalf("tab 2 stale edit -> %d, want 409", r2.StatusCode)
	}
	var conflict map[string]any
	if err := json.NewDecoder(r2.Body).Decode(&conflict); err != nil {
		t.Fatal(err)
	}
	if conflict["your_version"].(float64) != 1 || conflict["current_version"].(float64) != 2 {
		t.Fatalf("unexpected conflict payload: %+v", conflict)
	}

	// Verify tab 1's update was NOT lost.
	getReq, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/api/steps/step-nginx", nil)
	getReq.Header.Set("Authorization", "Bearer "+srv.BearerToken())
	gr, err := client.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Body.Close()
	var stepResp struct {
		Step model.Step `json:"step"`
	}
	if err := json.NewDecoder(gr.Body).Decode(&stepResp); err != nil {
		t.Fatal(err)
	}
	if stepResp.Step.Owner != "alice" || stepResp.Step.Version != 2 {
		t.Fatalf("lost update detected: got %+v", stepResp.Step)
	}
}

func TestXSSSafetyAndFrontendStaticAudit(t *testing.T) {
	dir := setupTestWorkspace(t)
	srv := startTestServer(t, dir, fixedClock("2026-12-26T12:00:00Z"))
	client := &http.Client{Timeout: 5 * time.Second}

	for _, path := range []string{"/api/assets", "/api/vendors", "/api/steps/step-nginx"} {
		req, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+path, nil)
		req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if strings.Contains(string(raw), "<script>") || strings.Contains(string(raw), "<img src=x") {
			t.Errorf("%s leaked unescaped HTML tags in JSON response: %s", path, string(raw))
		}
	}

	// Verify embedded frontend JS has zero unsafe DOM sinks and zero external origins.
	jsBytes, err := os.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	for _, banned := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "style:"} {
		if strings.Contains(js, banned) {
			t.Errorf("assets/app.js contains unsafe sink %q", banned)
		}
	}
	htmlBytes, err := os.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	if strings.Contains(html, "style=") {
		t.Error("assets/index.html must not contain inline style= attributes")
	}
	if !strings.Contains(html, `rel="icon"`) {
		t.Error("assets/index.html should embed a data-URI SVG favicon to prevent /favicon.ico 404")
	}
	// Strip the allowed data:image/svg+xml favicon URL before checking for external URLs.
	htmlNoIcon := strings.ReplaceAll(html, "http://www.w3.org/2000/svg", "")
	if strings.Contains(htmlNoIcon, "http://") || strings.Contains(htmlNoIcon, "https://") {
		t.Error("assets/index.html must not reference external URLs or CDNs")
	}

	// Verify sanitizePatchText preserves indentation tabs while escaping control/bidi chars.
	gotPatch := sanitizePatchText("+\tline\x1b[31m\u202e\n")
	if !strings.HasPrefix(gotPatch, "+\tline") || !strings.Contains(gotPatch, "<U+001B>") || !strings.Contains(gotPatch, "<U+202E>") || strings.Contains(gotPatch, "<U+0009>") {
		t.Errorf("sanitizePatchText failed: %q", gotPatch)
	}

	// Verify knowledge endpoint only emits https:// source links.
	kReq, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/api/knowledge", nil)
	kReq.Header.Set("Authorization", "Bearer "+srv.BearerToken())
	kr, err := client.Do(kReq)
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Body.Close()
	var kResp struct {
		Items []struct {
			SourceURL string `json:"source_url"`
		} `json:"items"`
	}
	if err := json.NewDecoder(kr.Body).Decode(&kResp); err != nil {
		t.Fatal(err)
	}
	for _, it := range kResp.Items {
		if it.SourceURL != "" && !strings.HasPrefix(it.SourceURL, "https://") {
			t.Errorf("non-https source_url leaked in /api/knowledge: %q", it.SourceURL)
		}
	}
}

func TestKBStalenessAndApprovalAndEvidence(t *testing.T) {
	dir := setupTestWorkspace(t)
	kdb, _ := kb.Default()
	staleDate := kdb.CheckedDate().AddDate(0, 0, 50).Format("2006-01-02") + "T12:00:00Z"
	srv := startTestServer(t, dir, fixedClock(staleDate))
	client := &http.Client{Timeout: 5 * time.Second}

	get := func(path string) map[string]any {
		req, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+path, nil)
		req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	ov := get("/api/overview")
	if ov["kb_stale"] != true {
		t.Fatalf("expected kb_stale=true at +50d, got %v", ov["kb_stale"])
	}

	// Verify GET never mutates workspace state on disk.
	beforeWS, _ := os.ReadFile(filepath.Join(dir, ".lockshift", "workspace.yaml"))
	beforePlan, _ := os.ReadFile(filepath.Join(dir, ".lockshift", "plan.yaml"))
	for _, path := range []string{"/api/overview", "/api/assets", "/api/plan", "/api/steps/step-nginx", "/api/vendors", "/api/evidence", "/api/knowledge", "/api/settings"} {
		gr, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+path, nil)
		gr.Header.Set("Authorization", "Bearer "+srv.BearerToken())
		gRes, err := client.Do(gr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, gRes.Body)
		gRes.Body.Close()
	}
	afterWS, _ := os.ReadFile(filepath.Join(dir, ".lockshift", "workspace.yaml"))
	afterPlan, _ := os.ReadFile(filepath.Join(dir, ".lockshift", "plan.yaml"))
	if !bytes.Equal(beforeWS, afterWS) || !bytes.Equal(beforePlan, afterPlan) {
		t.Fatal("GET request mutated workspace.yaml or plan.yaml")
	}

	// Test onboarding/settings conservative fallback ("unknown" -> solo / 10y / baseline-nist).
	sReq, _ := http.NewRequest(http.MethodPatch, srv.BaseURL()+"/api/settings", bytes.NewBufferString(`{"path":"unknown","secret_years":"unknown","profiles":["unknown"],"expected_version":0}`))
	sReq.Header.Set("Authorization", "Bearer "+srv.BearerToken())
	sReq.Header.Set("Origin", srv.BaseURL())
	sReq.Header.Set("X-Lockshift-CSRF", srv.CSRFToken())
	sReq.Header.Set("Content-Type", "application/json")
	sResp, err := client.Do(sReq)
	if err != nil {
		t.Fatal(err)
	}
	var sOut struct {
		Workspace model.WorkspaceMeta `json:"workspace"`
		Version   int                 `json:"version"`
	}
	if err := json.NewDecoder(sResp.Body).Decode(&sOut); err != nil {
		t.Fatal(err)
	}
	sResp.Body.Close()
	if sResp.StatusCode != http.StatusOK || sOut.Workspace.Path != model.PathSolo || sOut.Workspace.Profiles[0] != "baseline-nist" || sOut.Version != 1 {
		t.Fatalf("unexpected settings fallback response: status=%d %+v", sResp.StatusCode, sOut)
	}

	// Test vendor answer update, exception creation, and asset use classification.
	vReq, _ := http.NewRequest(http.MethodPatch, srv.BaseURL()+"/api/vendors/acme-cdn", bytes.NewBufferString(`{"status":"replied","answer":"Roadmap Q2 2027","expected_version":0}`))
	vReq.Header.Set("Authorization", "Bearer "+srv.BearerToken())
	vReq.Header.Set("Origin", srv.BaseURL())
	vReq.Header.Set("X-Lockshift-CSRF", srv.CSRFToken())
	vReq.Header.Set("Content-Type", "application/json")
	vResp, err := client.Do(vReq)
	if err != nil {
		t.Fatal(err)
	}
	vResp.Body.Close()
	if vResp.StatusCode != http.StatusOK {
		t.Fatalf("vendor PATCH -> %d, want 200", vResp.StatusCode)
	}

	eReq, _ := http.NewRequest(http.MethodPost, srv.BaseURL()+"/api/exceptions", bytes.NewBufferString(`{"id":"exc-1","asset_id":"a00000000001","system":"edge","owner":"platform","rule_id":"CFG-NGINX","reason":"maintenance window","approved_by":"ciso","until":"2027-06-01","expected_version":0}`))
	eReq.Header.Set("Authorization", "Bearer "+srv.BearerToken())
	eReq.Header.Set("Origin", srv.BaseURL())
	eReq.Header.Set("X-Lockshift-CSRF", srv.CSRFToken())
	eReq.Header.Set("Content-Type", "application/json")
	eResp, err := client.Do(eReq)
	if err != nil {
		t.Fatal(err)
	}
	eResp.Body.Close()
	if eResp.StatusCode != http.StatusCreated {
		t.Fatalf("exception POST -> %d, want 201", eResp.StatusCode)
	}

	uReq, _ := http.NewRequest(http.MethodPatch, srv.BaseURL()+"/api/assets/a00000000002/use", bytes.NewBufferString(`{"use":"transport-auth","reason":"server cert","expected_version":0}`))
	uReq.Header.Set("Authorization", "Bearer "+srv.BearerToken())
	uReq.Header.Set("Origin", srv.BaseURL())
	uReq.Header.Set("X-Lockshift-CSRF", srv.CSRFToken())
	uReq.Header.Set("Content-Type", "application/json")
	uResp, err := client.Do(uReq)
	if err != nil {
		t.Fatal(err)
	}
	uResp.Body.Close()
	if uResp.StatusCode != http.StatusOK {
		t.Fatalf("asset use PATCH -> %d, want 200", uResp.StatusCode)
	}

	// Record dashboard approval -> actor_kind must be dashboard-unverified.
	body := `{"actor":"alice","reason":"CHG-101","expected_version":1}`
	req, _ := http.NewRequest(http.MethodPost, srv.BaseURL()+"/api/steps/step-nginx/approve", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
	req.Header.Set("Origin", srv.BaseURL())
	req.Header.Set("X-Lockshift-CSRF", srv.CSRFToken())
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve -> %d, want 200", resp.StatusCode)
	}

	ev := get("/api/evidence")
	ver := ev["verification"].(map[string]any)
	if ver["valid"] != true {
		t.Fatalf("expected valid evidence chain, got %+v", ver)
	}
	if !strings.Contains(ver["limitation"].(string), "does NOT prove unrecorded events did not occur") {
		t.Fatalf("missing honest limitation notice: %v", ver["limitation"])
	}
	entries := ev["entries"].([]any)
	if len(entries) < 2 {
		t.Fatalf("expected at least 2 evidence entries, got %d", len(entries))
	}
	latest := entries[0].(map[string]any)
	if latest["type"] != "approval" || latest["actor_kind"] != "dashboard-unverified" {
		t.Fatalf("unexpected approval record: %+v", latest)
	}
}

func TestTenThousandAssetsPerformanceAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	lockshiftDir := filepath.Join(dir, ".lockshift")
	if err := os.MkdirAll(lockshiftDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ws := &model.Workspace{
		SchemaVersion: model.SchemaVersion,
		Workspace: model.WorkspaceMeta{
			ID:       "99999999-2222-4333-8444-555555555555",
			Name:     "perf-test",
			Path:     model.PathCompany,
			Profiles: []string{"baseline-nist"},
		},
	}
	_ = model.SaveWorkspaceDoc(filepath.Join(lockshiftDir, "workspace.yaml"), ws, nil)

	assets := make([]model.Asset, 10000)
	bits := 2048
	for i := range assets {
		assets[i] = model.Asset{
			ID:         fmt.Sprintf("a%011d", i),
			System:     fmt.Sprintf("svc-%d", i%10),
			Kind:       model.KindSignature,
			Use:        model.UseCodeSigning,
			Role:       model.RoleSign,
			Scope:      model.ScopeProd,
			Algorithm:  model.Algorithm{Family: "RSA", Name: "RSA-2048", Bits: &bits, Params: "resolved"},
			Quantum:    model.QuantumBroken,
			Classical:  model.ClassicalOK,
			Posture:    model.PostureNA,
			Diversity:  model.DiversityClassical,
			Locator:    model.Locator{Canonical: fmt.Sprintf("repo:f%d.go#fn#0", i), File: fmt.Sprintf("pkg/f%d.go", i), Line: 10},
			Confidence: model.ConfidenceHigh,
			State:      model.StateOpen,
		}
	}
	inv := &model.Inventory{
		SchemaVersion: model.SchemaVersion,
		WorkspaceID:   ws.Workspace.ID,
		KBDate:        "2026-12-26",
		Assets:        assets,
		Coverage:      model.CoverageRecord{FilesSeen: 10000, FilesParsed: 10000, Complete: true},
	}
	if err := model.SaveInventory(filepath.Join(lockshiftDir, "inventory.json"), inv); err != nil {
		t.Fatal(err)
	}

	srv := startTestServer(t, dir, fixedClock("2026-12-26T12:00:00Z"))
	client := &http.Client{Timeout: 30 * time.Second}
	get := func(query string) time.Duration {
		t.Helper()
		start := time.Now()
		req, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/api/assets?"+query, nil)
		req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("10k /api/assets?%s -> %d", query, resp.StatusCode)
		}
		return time.Since(start)
	}
	// Median of 5, as spec/14 §11 asks: one sample measures the other programs on the machine.
	median := func(sample func() time.Duration) time.Duration {
		var d []time.Duration
		for range 5 {
			d = append(d, sample())
		}
		slices.Sort(d)
		return d[2]
	}

	if raceDetector {
		// The first view is mostly JSON decoding, which the race detector slows about tenfold.
		t.Logf("10k assets cold first view: %v (race detector on, budget not applied)", get("limit=100"))
	} else {
		cold := median(func() time.Duration {
			srv.invalidateCache()
			return get("limit=100")
		})
		t.Logf("10k assets cold first view: %v", cold)
		if cold > time.Second {
			t.Fatalf("10k assets cold first view took %v (> 1s budget)", cold)
		}
	}
	warm := median(func() time.Duration { return get("system=svc-3&limit=50") })
	t.Logf("10k assets warm filter: %v", warm)
	if warm > 200*time.Millisecond {
		t.Fatalf("10k assets warm filter took %v (> 200ms budget)", warm)
	}

	// Parallel stress check (200 concurrent requests across goroutines, race detector active).
	var wg sync.WaitGroup
	errs := make(chan error, 100)
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/assets?system=svc-%d&limit=20", srv.BaseURL(), i%10), nil)
			r.Header.Set("Authorization", "Bearer "+srv.BearerToken())
			res, err := client.Do(r)
			if err != nil {
				errs <- err
				return
			}
			res.Body.Close()
			if res.StatusCode != http.StatusOK {
				errs <- fmt.Errorf("status %d", res.StatusCode)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent request error: %v", err)
	}
}

// The page loads several views at once; after a change they must share one evaluation.
func TestParallelViewsShareOneEvaluation(t *testing.T) {
	dir := setupTestWorkspace(t)
	srv := startTestServer(t, dir, fixedClock("2026-12-26T12:00:00Z"))
	got := make([]*workspaceSnapshot, 16)
	var wg sync.WaitGroup
	for i := range got {
		wg.Go(func() {
			snap, err := srv.loadSnapshot()
			if err != nil {
				t.Error(err)
			}
			got[i] = snap
		})
	}
	wg.Wait()
	for _, snap := range got {
		if snap != got[0] {
			t.Fatal("parallel requests evaluated the same workspace more than once")
		}
	}
}

func TestEvidenceDetachedUnverifiedUsesPubkeyFlag(t *testing.T) {
	dir := setupTestWorkspace(t)
	clk := fixedClock("2026-12-26T12:00:00Z")
	keyDir := t.TempDir()
	priv, _, _, _, err := evidence.Keygen(keyDir, clk)
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, ".lockshift", "evidence.jsonl")
	if _, err := evidence.SignHead(logPath, priv, evidence.SignOptions{Clock: clk}); err != nil {
		t.Fatal(err)
	}

	srv := startTestServer(t, dir, clk)

	req, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/api/evidence", nil)
	req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		DetachedSigUnverified bool `json:"detached_sig_unverified"`
		Verification          struct {
			Valid           bool     `json:"valid"`
			SignatureSource string   `json:"signature_source"`
			Notes           []string `json:"notes"`
		} `json:"verification"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if !body.DetachedSigUnverified || !body.Verification.Valid || body.Verification.SignatureSource != "detached-unverified" {
		t.Fatalf("unexpected detached evidence payload: %+v", body)
	}
	joined := strings.Join(body.Verification.Notes, "\n")
	if !strings.Contains(joined, "--pubkey <pub.json>") || strings.Contains(joined, "--key <pub.json>") {
		t.Fatalf("expected --pubkey <pub.json> note without --key <pub.json>, got: %q", joined)
	}

	// The interface keeps its texts in i18n.js.
	var js string
	for _, name := range []string{"app.js", "i18n.js"} {
		b, err := os.ReadFile(filepath.Join("assets", name))
		if err != nil {
			t.Fatal(err)
		}
		js += string(b)
	}
	if !strings.Contains(js, "--pubkey <pub.json>") || strings.Contains(js, "--key <pub.json>") {
		t.Fatalf("the detached signature notice should use --pubkey <pub.json>, not --key <pub.json>")
	}
}
