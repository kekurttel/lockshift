package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/kekurttel/lockshift/internal/report"
)

const (
	// MaxRequestBodyBytes caps HTTP write request payloads to 1 MiB (spec/12 §5.5).
	MaxRequestBodyBytes = 1 << 20
	// MaxConcurrentConns bounds simultaneous in-flight HTTP requests (spec/12 §5.5).
	MaxConcurrentConns = 128

	// ContentSecurityPolicy is attached to EVERY response (zero external assets/CDNs).
	ContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors 'none'"

	csrfHeaderName    = "X-Lockshift-CSRF"
	sessionHeaderName = "X-Lockshift-Session"
)

// ErrNonLoopbackBind is returned when a server attempts to bind outside 127.0.0.1 / ::1.
var ErrNonLoopbackBind = errors.New("web: bind address must be strictly loopback (127.0.0.1 or ::1)")

// validateLoopbackAddr accepts only explicit loopback IP literals ("127.0.0.1" or "::1").
func validateLoopbackAddr(addr string) (string, error) {
	clean := strings.TrimSpace(addr)
	if clean == "" {
		return "127.0.0.1", nil
	}
	clean = strings.TrimPrefix(strings.TrimSuffix(clean, "]"), "[")
	ip := net.ParseIP(clean)
	if ip == nil {
		return "", fmt.Errorf("%w: %q", ErrNonLoopbackBind, addr)
	}
	if !ip.IsLoopback() {
		return "", fmt.Errorf("%w: %q", ErrNonLoopbackBind, addr)
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String(), nil
	}
	return "::1", nil
}

// randomToken256 returns a URL-safe base64-encoded 256-bit cryptographic random token.
func randomToken256() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("web: generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf[:]), nil
}

// constantTimeEqual compares two strings in constant time.
func constantTimeEqual(a, b string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// authState holds per-instance cryptographic secrets and single-use launch code state.
type authState struct {
	mu           sync.Mutex
	launchCode   string
	codeUsed     bool
	bearerToken  string
	sessionToken string
	csrfToken    string
	cookieName   string
}

func newAuthState() (*authState, error) {
	code, err := randomToken256()
	if err != nil {
		return nil, err
	}
	bearer, err := randomToken256()
	if err != nil {
		return nil, err
	}
	sid, err := randomToken256()
	if err != nil {
		return nil, err
	}
	csrf, err := randomToken256()
	if err != nil {
		return nil, err
	}
	return &authState{
		launchCode:   code,
		bearerToken:  bearer,
		sessionToken: sid,
		csrfToken:    csrf,
		cookieName:   "lockshift_sid",
	}, nil
}

func (a *authState) setPort(port int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cookieName = fmt.Sprintf("lockshift_%d_sid", port)
}

func (a *authState) getCookieName() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cookieName
}

// consumeLaunchCode atomically validates and invalidates the single-use launch code.
func (a *authState) consumeLaunchCode(candidate string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.codeUsed || candidate == "" {
		return false
	}
	if !constantTimeEqual(candidate, a.launchCode) {
		return false
	}
	a.codeUsed = true
	a.launchCode = ""
	return true
}

func (a *authState) isAuthenticated(r *http.Request) bool {
	// 1. Authorization: Bearer <token>
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			tok := strings.TrimSpace(auth[7:])
			if constantTimeEqual(tok, a.bearerToken) {
				return true
			}
		}
	}
	// 2. X-Lockshift-Session header (in-memory session secret)
	if hdr := strings.TrimSpace(r.Header.Get(sessionHeaderName)); hdr != "" {
		if constantTimeEqual(hdr, a.sessionToken) {
			return true
		}
	}
	// 3. Port-prefixed HttpOnly; SameSite=Strict session cookie
	// Cookies are shared between ports of the same host, so another local app can plant one with
	// our name. Check every one of them, or such a cookie would lock the user out.
	for _, c := range r.CookiesNamed(a.getCookieName()) {
		if constantTimeEqual(c.Value, a.sessionToken) {
			return true
		}
	}
	return false
}

func (a *authState) validCSRF(r *http.Request) bool {
	tok := strings.TrimSpace(r.Header.Get(csrfHeaderName))
	return constantTimeEqual(tok, a.csrfToken)
}

// applySecurityHeaders attaches strict security headers to EVERY HTTP response.
func applySecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", ContentSecurityPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
	h.Set("Vary", "Origin, Host")
}

// allowedHosts returns exact valid Host header values for a given loopback port.
func allowedHosts(port int) map[string]bool {
	p := strconv.Itoa(port)
	return map[string]bool{
		"127.0.0.1:" + p: true,
		"[::1]:" + p:     true,
		"localhost:" + p: true,
	}
}

func isAllowedHost(host string, port int) bool {
	if host == "" {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(host))
	return allowedHosts(port)[lower]
}

func isAllowedOrigin(origin string, port int) bool {
	if origin == "" || strings.EqualFold(origin, "null") {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return isAllowedHost(u.Host, port)
}

func isJSONContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType := strings.TrimSpace(strings.SplitN(ct, ";", 2)[0])
	return strings.EqualFold(mediaType, "application/json")
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

// hasPathTraversal checks raw URI/path segments before mux normalization so traversal
// attempts are always rejected loudly with 400 instead of silently redirected.
func hasPathTraversal(r *http.Request) bool {
	rawTargets := []string{r.URL.Path, r.URL.RawPath}
	if r.RequestURI != "" {
		pathPart := strings.SplitN(r.RequestURI, "?", 2)[0]
		rawTargets = append(rawTargets, pathPart)
	}
	for _, raw := range rawTargets {
		if raw == "" {
			continue
		}
		lower := strings.ToLower(raw)
		if strings.Contains(lower, "..") ||
			strings.Contains(lower, "%2e") ||
			strings.Contains(lower, "%2f") ||
			strings.Contains(lower, "%5c") ||
			strings.Contains(lower, "\\") ||
			strings.Contains(raw, "\x00") ||
			strings.Contains(lower, "%00") {
			return true
		}
	}
	return false
}

// parseExpectedVersion extracts the monotonic revision version from If-Match header
// or JSON expected_version field. Returns (version, provided, error).
func parseExpectedVersion(r *http.Request, jsonVer *int) (int, bool, error) {
	if ifMatch := strings.TrimSpace(r.Header.Get("If-Match")); ifMatch != "" {
		if ifMatch == "*" {
			return 0, false, errors.New("wildcard If-Match is not allowed; provide an exact version")
		}
		clean := strings.TrimPrefix(ifMatch, "W/")
		clean = strings.Trim(clean, `" `)
		v, err := strconv.Atoi(clean)
		if err != nil || v < 0 {
			return 0, false, fmt.Errorf("invalid If-Match version %q", ifMatch)
		}
		return v, true, nil
	}
	if jsonVer != nil {
		if *jsonVer < 0 {
			return 0, false, errors.New("expected_version must be >= 0")
		}
		return *jsonVer, true, nil
	}
	return 0, false, nil
}

// decodeJSONStrict reads at most MaxRequestBodyBytes and decodes a single JSON object.
func decodeJSONStrict(w http.ResponseWriter, r *http.Request, dst any) (int, string) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge, "request body exceeds 1 MiB limit"
		}
		if errors.Is(err, io.EOF) {
			return http.StatusBadRequest, "empty JSON body"
		}
		return http.StatusBadRequest, "invalid JSON payload: " + sanitizeText(err.Error())
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return http.StatusBadRequest, "unexpected trailing content after JSON object"
	}
	return 0, ""
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	applySecurityHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error":   code,
		"message": sanitizeText(message),
	})
}

// wantsPage tells a browser navigation from a script or API request.
func wantsPage(r *http.Request) bool {
	return r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html")
}

func writePage(w http.ResponseWriter, status int, page string) {
	applySecurityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, page)
}

// signedOutPage is what a person sees after a restart of the server or in a second browser.
const signedOutPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Lockshift</title></head><body>
<h1>This dashboard is locked</h1>
<p>Open the link that <code>lockshift serve</code> printed when it started. The link works once, in one browser.
If it was already used elsewhere, stop <code>lockshift serve</code> and start it again to get a new one.</p>
<div lang="tr"><h1>Bu panel kilitli</h1>
<p><code>lockshift serve</code> başlarken yazdırdığı bağlantıyı açın. Bağlantı bir kez ve tek tarayıcıda çalışır.
Başka bir yerde kullanıldıysa yeni bağlantı için <code>lockshift serve</code> komutunu durdurup yeniden başlatın.</p></div>
</body></html>
`

// enterPage continues to the dashboard from a page of our own origin; see the /auth route.
const enterPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=/"><title>Lockshift</title></head>
<body><p><a href="/">Open the dashboard / Paneli aç</a></p></body></html>
`

func writeConflict(w http.ResponseWriter, message string, yourVer, currentVer int, changedFields []string, current any) {
	writeJSON(w, http.StatusConflict, map[string]any{
		"error":           "conflict",
		"message":         sanitizeText(message),
		"your_version":    yourVer,
		"current_version": currentVer,
		"changed_fields":  changedFields,
		"current":         current,
	})
}

func sanitizeText(s string) string {
	return report.SanitizeTerminalMultiline(s)
}

// sanitizePatchText preserves indentation tabs and newlines for read-only unified diff
// previews while still escaping ANSI/OSC/bidi/control characters as <U+XXXX>.
func sanitizePatchText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	parts := strings.Split(s, "\t")
	for i, part := range parts {
		if i > 0 {
			b.WriteByte('\t')
		}
		b.WriteString(report.SanitizeTerminalMultiline(part))
	}
	return b.String()
}

func safeHTTPS(raw string) string {
	if report.IsSafeHTTPSURL(raw) {
		return strings.TrimSpace(raw)
	}
	return ""
}

// withWorkspaceLock acquires a cross-process advisory flock on .lockshift/state/workspace.lock
// (spec/12 §5.3) to serialize dashboard writes against concurrent CLI or tab mutations.
func withWorkspaceLock(lockshiftDir string, fn func() error) error {
	if err := os.MkdirAll(lockshiftDir, 0o755); err != nil {
		return fmt.Errorf("create .lockshift: %w", err)
	}
	root, err := os.OpenRoot(lockshiftDir)
	if err != nil {
		return fmt.Errorf("open .lockshift: %w", err)
	}
	defer root.Close()
	// A repository could ship .lockshift/state as a symlink to a folder outside it.
	if st, err := root.Lstat("state"); err == nil && !st.IsDir() {
		return errors.New(".lockshift/state is not a directory")
	}
	if err := root.MkdirAll("state", 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	f, err := root.OpenFile("state/workspace.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("open workspace lock: %w", err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("lock workspace: %w", err)
	}
	defer func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	}()
	return fn()
}

// readRegularNoFollow reads a regular file without following symlinks up to maxBytes.
func readRegularNoFollow(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return readRegularFile(f, maxBytes)
}

// readInside reads .lockshift/<rel>, refusing symlinks in the last element and any directory
// symlink that leaves .lockshift.
func readInside(lockshiftDir, rel string, maxBytes int64) ([]byte, error) {
	root, err := os.OpenRoot(lockshiftDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return readRegularFile(f, maxBytes)
}

// readRegularFile reads and closes f. O_NONBLOCK in the callers keeps a FIFO from hanging the open.
func readRegularFile(f *os.File, maxBytes int64) ([]byte, error) {
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", filepath.Base(f.Name()))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds max preview size (%d bytes)", maxBytes)
	}
	return data, nil
}

// writeAtomicNoFollow writes bytes atomically inside dir without following symlinks.
// An existing file keeps its permissions; perm applies to a new one.
func writeAtomicNoFollow(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if lst, err := root.Lstat(base); err == nil {
		if lst.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write symlink %s", base)
		}
		perm = lst.Mode().Perm()
	}
	tmp := fmt.Sprintf(".%s.tmp.%d", base, os.Getpid())
	_ = root.Remove(tmp)
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := root.Rename(tmp, base); err != nil {
		return err
	}
	cleanup = false
	return nil
}
