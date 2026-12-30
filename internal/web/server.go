package web

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
)

//go:embed assets/index.html assets/app.css assets/app.js assets/i18n.js
var embeddedAssets embed.FS

// Config configures the embedded loopback dashboard server.
type Config struct {
	// WorkspaceDir is the workspace root (containing .lockshift/) or the .lockshift directory itself.
	WorkspaceDir string
	// BindAddr must be strictly loopback ("127.0.0.1" or "::1"). Defaults to "127.0.0.1".
	BindAddr string
	// Port specifies the TCP port (0 selects an ephemeral loopback port).
	Port int
	// DefaultLang sets the initial UI language ("en" or "tr"). Defaults to "en".
	DefaultLang string
	// Clock injects time for risk/plan/freshness checks. Defaults to time.Now.
	Clock model.Clock
	// KB supplies the embedded knowledge base. Defaults to kb.Default().
	KB *kb.DB
}

// Server serves Lockshift's hardened local-only dashboard and JSON API.
type Server struct {
	workspaceRoot string
	lockshiftDir     string
	bindAddr      string
	reqPort       int
	port          int
	defaultLang   string
	clock         model.Clock
	kb            *kb.DB
	auth          *authState
	httpServer    *http.Server
	listener      net.Listener
	sem           chan struct{}
	assetsFS      fs.FS

	cacheMu    sync.RWMutex
	cachedSnap *workspaceSnapshot
	loadMu     sync.Mutex   // one snapshot is computed at a time; the others wait for it
	fileMu     sync.RWMutex // write lock: a dashboard write together with its new version

	verMu    sync.Mutex
	versions versionState
	seen     map[string]string // record key -> fingerprint when last read

	evMu    sync.Mutex
	evCache evidenceCache

	stateMu sync.RWMutex
	started bool

	// Connections that were accepted but have not delivered a request yet.
	// Browsers open these ahead of time ("preconnect"); see Shutdown.
	connMu   sync.Mutex
	newConns map[net.Conn]struct{}
	stopping bool
}

// New constructs a hardened loopback Server without starting it.
func New(cfg Config) (*Server, error) {
	bindAddr, err := validateLoopbackAddr(cfg.BindAddr)
	if err != nil {
		return nil, err
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return nil, fmt.Errorf("web: invalid port %d", cfg.Port)
	}
	wsDir := strings.TrimSpace(cfg.WorkspaceDir)
	if wsDir == "" {
		wsDir, err = os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("web: resolve workspace dir: %w", err)
		}
	}
	absDir, err := filepath.Abs(wsDir)
	if err != nil {
		return nil, fmt.Errorf("web: abs workspace dir: %w", err)
	}
	rootDir := absDir
	lockshiftDir := filepath.Join(absDir, ".lockshift")
	if filepath.Base(absDir) == ".lockshift" {
		lockshiftDir = absDir
		rootDir = filepath.Dir(absDir)
	}

	lang := strings.ToLower(strings.TrimSpace(cfg.DefaultLang))
	if lang != "tr" {
		lang = "en"
	}
	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}
	kdb := cfg.KB
	if kdb == nil {
		kdb, err = kb.Default()
		if err != nil {
			return nil, fmt.Errorf("web: load embedded kb: %w", err)
		}
	}
	auth, err := newAuthState()
	if err != nil {
		return nil, err
	}
	sub, err := fs.Sub(embeddedAssets, "assets")
	if err != nil {
		return nil, fmt.Errorf("web: embedded assets: %w", err)
	}

	s := &Server{
		workspaceRoot: rootDir,
		lockshiftDir:     lockshiftDir,
		bindAddr:      bindAddr,
		reqPort:       cfg.Port,
		port:          cfg.Port,
		defaultLang:   lang,
		clock:         clk,
		kb:            kdb,
		auth:          auth,
		sem:           make(chan struct{}, MaxConcurrentConns),
		assetsFS:      sub,
		versions:      newVersionState(),
		seen:          make(map[string]string),
	}
	if cfg.Port > 0 {
		s.auth.setPort(cfg.Port)
	}
	return s, nil
}

// Start binds strictly on loopback and begins serving HTTP requests.
func (s *Server) Start() error {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if s.started {
		return errors.New("web: server already started")
	}

	addr := net.JoinHostPort(s.bindAddr, strconv.Itoa(s.reqPort))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("web: listen %s: %w", addr, err)
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || !tcpAddr.IP.IsLoopback() {
		_ = ln.Close()
		return ErrNonLoopbackBind
	}
	s.listener = ln
	s.port = tcpAddr.Port
	s.auth.setPort(s.port)

	srv := &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ConnState:         s.trackConn,
	}
	s.httpServer = srv
	s.started = true

	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

// trackConn remembers connections that have not sent a full request header yet.
func (s *Server) trackConn(c net.Conn, st http.ConnState) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if st != http.StateNew {
		delete(s.newConns, c)
		return
	}
	if s.stopping {
		_ = c.Close()
		return
	}
	if s.newConns == nil {
		s.newConns = make(map[net.Conn]struct{})
	}
	s.newConns[c] = struct{}{}
}

// closeUnusedConns closes connections that never carried a request. net/http
// only treats them as idle after 5 seconds, so without this a browser's spare
// connection keeps Shutdown waiting for as long as a typical stop deadline.
func (s *Server) closeUnusedConns() {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	s.stopping = true
	for c := range s.newConns {
		_ = c.Close()
	}
	s.newConns = nil
}

// Shutdown stops the HTTP server: it stops accepting, drops unused connections
// at once and lets running requests finish until ctx expires. A request that is
// still open then is cut off, so Shutdown never leaves the server running; the
// returned context error tells the caller that this happened.
func (s *Server) Shutdown(ctx context.Context) error {
	s.stateMu.Lock()
	srv := s.httpServer
	s.stateMu.Unlock()
	if srv == nil {
		return nil
	}
	s.closeUnusedConns()
	err := srv.Shutdown(ctx)
	if err == nil {
		return nil
	}
	if cerr := srv.Close(); cerr != nil {
		return cerr
	}
	return err
}

// Addr returns the bound loopback host:port string.
func (s *Server) Addr() string {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return net.JoinHostPort(s.bindAddr, strconv.Itoa(s.port))
}

// Port returns the bound TCP port.
func (s *Server) Port() int {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.port
}

// BaseURL returns http://<loopback>:<port>.
func (s *Server) BaseURL() string {
	return "http://" + s.Addr()
}

// AuthURL returns the single-use launch URL carrying the one-time exchange code.
func (s *Server) AuthURL() string {
	s.auth.mu.Lock()
	code := s.auth.launchCode
	s.auth.mu.Unlock()
	return s.BaseURL() + "/auth?code=" + code
}

// BearerToken returns the per-instance API bearer token (for --token-file or tests).
func (s *Server) BearerToken() string {
	return s.auth.bearerToken
}

// CSRFToken returns the per-instance CSRF token required in X-Lockshift-CSRF on writes.
func (s *Server) CSRFToken() string {
	return s.auth.csrfToken
}

// CookieName returns the port-prefixed HttpOnly session cookie name.
func (s *Server) CookieName() string {
	return s.auth.getCookieName()
}

// RegisteredRoutes returns the canonical list of HTTP routes exposed by the server.
// Used by security route-audit tests (spec/14 §10).
func RegisteredRoutes() []string {
	return []string{
		"GET /auth",
		"GET /",
		"GET /assets/app.css",
		"GET /assets/app.js",
		"GET /assets/i18n.js",
		"GET /api/session",
		"GET /api/overview",
		"GET /api/assets",
		"PATCH /api/assets/{id}/use",
		"GET /api/plan",
		"GET /api/steps/{id}",
		"PATCH /api/steps/{id}",
		"POST /api/steps/{id}/approve",
		"GET /api/exceptions",
		"POST /api/exceptions",
		"GET /api/vendors",
		"PATCH /api/vendors/{id}",
		"GET /api/evidence",
		"GET /api/knowledge",
		"GET /api/settings",
		"PATCH /api/settings",
	}
}

// Handler returns the root http.Handler enforcing all security invariants.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Attach strict security headers to EVERY response, including errors.
		applySecurityHeaders(w)

		// Enforce concurrency cap (128 simultaneous requests).
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		default:
			writeError(w, http.StatusServiceUnavailable, "overloaded", "too many concurrent requests")
			return
		}

		// Reject OPTIONS with 405 and zero CORS headers (spec/12 §5.5).
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, POST, PATCH")
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "OPTIONS is not permitted")
			return
		}

		// DNS rebinding defense: strict Host allowlist (403 on evil.example, nip.io, missing Host).
		if !isAllowedHost(r.Host, s.Port()) {
			writeError(w, http.StatusForbidden, "forbidden_host", "Host header is not an allowed loopback origin")
			return
		}

		// Reject path traversal before any mux/path normalization.
		if hasPathTraversal(r) {
			writeError(w, http.StatusBadRequest, "invalid_path", "path traversal characters are rejected")
			return
		}

		// Single-use launch code exchange route (GET /auth?code=<one-time-code>).
		if r.URL.Path == "/auth" {
			if r.Method != http.MethodGet {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "use GET /auth?code=...")
				return
			}
			code := r.URL.Query().Get("code")
			// Opening the link again in a signed-in browser (second tab, reload) just goes on.
			if !s.auth.consumeLaunchCode(code) && !s.auth.isAuthenticated(r) {
				if wantsPage(r) {
					writePage(w, http.StatusUnauthorized, signedOutPage)
					return
				}
				writeError(w, http.StatusUnauthorized, "invalid_code", "launch code is missing, invalid, or already used")
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     s.auth.getCookieName(),
				Value:    s.auth.sessionToken,
				Path:     "/",
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
				Secure:   false, // strictly loopback http://
			})
			// `serve --open` arrives here from a local file. A browser treats that whole
			// redirect chain as cross-site and would withhold the SameSite=Strict cookie on
			// "/", so continue from a page of this origin instead.
			if sfs := r.Header.Get("Sec-Fetch-Site"); wantsPage(r) && (sfs == "cross-site" || sfs == "same-site") {
				writePage(w, http.StatusOK, enterPage)
				return
			}
			w.Header().Set("Location", "/")
			w.WriteHeader(http.StatusSeeOther)
			return
		}

		// Authentication REQUIRED on EVERY route, including static assets (/assets/*).
		if !s.auth.isAuthenticated(r) {
			if wantsPage(r) && r.URL.Path == "/" {
				writePage(w, http.StatusUnauthorized, signedOutPage)
				return
			}
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required; open the one-time URL printed by lockshift serve")
			return
		}

		// CSRF, Origin, Sec-Fetch-Site, and Content-Type enforcement on EVERY write request.
		if isMutatingMethod(r.Method) {
			if !isAllowedOrigin(r.Header.Get("Origin"), s.Port()) {
				writeError(w, http.StatusForbidden, "forbidden_origin", "Origin header must match this loopback server")
				return
			}
			if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" && !strings.EqualFold(sfs, "same-origin") {
				writeError(w, http.StatusForbidden, "forbidden_fetch_site", "cross-site request rejected")
				return
			}
			if !s.auth.validCSRF(r) {
				writeError(w, http.StatusForbidden, "invalid_csrf", "missing or invalid X-Lockshift-CSRF header")
				return
			}
			if !isJSONContentType(r.Header.Get("Content-Type")) {
				writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
				return
			}
		}

		s.route(w, r)
	})
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/" || path == "/index.html":
		s.serveStatic(w, r, "index.html", "text/html; charset=utf-8")
	case path == "/assets/app.css":
		s.serveStatic(w, r, "app.css", "text/css; charset=utf-8")
	case path == "/assets/i18n.js":
		s.serveStatic(w, r, "i18n.js", "application/javascript; charset=utf-8")
	case path == "/assets/app.js":
		s.serveStatic(w, r, "app.js", "application/javascript; charset=utf-8")
	case path == "/api/session":
		if requireMethod(w, r, http.MethodGet) {
			s.handleSession(w, r)
		}
	case path == "/api/overview":
		if requireMethod(w, r, http.MethodGet) {
			s.handleOverview(w, r)
		}
	case path == "/api/assets":
		if requireMethod(w, r, http.MethodGet) {
			s.handleAssets(w, r)
		}
	case strings.HasPrefix(path, "/api/assets/") && strings.HasSuffix(path, "/use"):
		if requireMethod(w, r, http.MethodPatch) {
			id := strings.TrimSuffix(strings.TrimPrefix(path, "/api/assets/"), "/use")
			if strings.Contains(id, "/") {
				writeError(w, http.StatusNotFound, "not_found", "route not found")
				return
			}
			s.handleAssetUsePatch(w, r, id)
		}
	case path == "/api/plan":
		if requireMethod(w, r, http.MethodGet) {
			s.handlePlan(w, r)
		}
	case strings.HasPrefix(path, "/api/steps/") && strings.HasSuffix(path, "/approve"):
		if requireMethod(w, r, http.MethodPost) {
			id := strings.TrimSuffix(strings.TrimPrefix(path, "/api/steps/"), "/approve")
			if strings.Contains(id, "/") {
				writeError(w, http.StatusNotFound, "not_found", "route not found")
				return
			}
			s.handleStepApprove(w, r, id)
		}
	case strings.HasPrefix(path, "/api/steps/"):
		id := strings.TrimPrefix(path, "/api/steps/")
		if strings.Contains(id, "/") || id == "" {
			writeError(w, http.StatusNotFound, "not_found", "route not found")
			return
		}
		switch r.Method {
		case http.MethodGet:
			s.handleStepGet(w, r, id)
		case http.MethodPatch:
			s.handleStepPatch(w, r, id)
		default:
			w.Header().Set("Allow", "GET, PATCH")
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		}
	case path == "/api/exceptions":
		switch r.Method {
		case http.MethodGet:
			s.handleExceptionsGet(w, r)
		case http.MethodPost:
			s.handleExceptionsPost(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		}
	case path == "/api/vendors":
		if requireMethod(w, r, http.MethodGet) {
			s.handleVendorsGet(w, r)
		}
	case strings.HasPrefix(path, "/api/vendors/"):
		id := strings.TrimPrefix(path, "/api/vendors/")
		if strings.Contains(id, "/") || id == "" {
			writeError(w, http.StatusNotFound, "not_found", "route not found")
			return
		}
		if requireMethod(w, r, http.MethodPatch) {
			s.handleVendorPatch(w, r, id)
		}
	case path == "/api/evidence":
		if requireMethod(w, r, http.MethodGet) {
			s.handleEvidenceGet(w, r)
		}
	case path == "/api/knowledge":
		if requireMethod(w, r, http.MethodGet) {
			s.handleKnowledgeGet(w, r)
		}
	case path == "/api/settings":
		switch r.Method {
		case http.MethodGet:
			s.handleSettingsGet(w, r)
		case http.MethodPatch:
			s.handleSettingsPatch(w, r)
		default:
			w.Header().Set("Allow", "GET, PATCH")
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		}
	default:
		// All forbidden endpoints (apply patch, confirm host, probe, arbitrary file read) fall through to 404.
		writeError(w, http.StatusNotFound, "not_found", "route not found")
	}
}

func requireMethod(w http.ResponseWriter, r *http.Request, want string) bool {
	if r.Method != want {
		w.Header().Set("Allow", want)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return false
	}
	return true
}

func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request, name, contentType string) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	data, err := fs.ReadFile(s.assetsFS, name)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "asset not found")
		return
	}
	applySecurityHeaders(w)
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
