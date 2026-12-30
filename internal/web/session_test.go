package web

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func browse(srv *Server, path string, header map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = "127.0.0.1:43230"
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func launchPath(srv *Server) string {
	return strings.TrimPrefix(srv.AuthURL(), srv.BaseURL())
}

func TestLaunchLinkInSeveralTabsAndBrowsers(t *testing.T) {
	srv := newHandlerServer(t, setupTestWorkspace(t))
	link := launchPath(srv)
	first := browse(srv, link, nil)
	if first.Code != http.StatusSeeOther {
		t.Fatalf("first open -> %d", first.Code)
	}
	cookie := first.Result().Cookies()[0]
	if again := browse(srv, link, nil, cookie); again.Code != http.StatusSeeOther {
		t.Errorf("same browser, second tab -> %d, want 303", again.Code)
	}
	other := browse(srv, link, nil)
	if other.Code != http.StatusUnauthorized || len(other.Result().Cookies()) != 0 {
		t.Errorf("another browser with a used link -> %d %v, want 401 without a cookie", other.Code, other.Result().Cookies())
	}
	if !strings.Contains(other.Header().Get("Content-Type"), "text/html") || !strings.Contains(other.Body.String(), "lockshift serve") {
		t.Errorf("a person gets %q instead of an explanation", other.Body.String())
	}
	// The code itself must not open a second session through a guess at an empty code.
	if e := browse(srv, "/auth?code=", nil); e.Code != http.StatusUnauthorized {
		t.Errorf("empty code after use -> %d", e.Code)
	}
}

func TestLaunchFromLocalFileStaysSignedIn(t *testing.T) {
	srv := newHandlerServer(t, setupTestWorkspace(t))
	rec := browse(srv, launchPath(srv), map[string]string{"Sec-Fetch-Site": "cross-site"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `content="0;url=/"`) || len(rec.Result().Cookies()) != 1 {
		t.Errorf("open from a local file -> %d %v %q; a redirect would lose the strict cookie", rec.Code, rec.Result().Cookies(), rec.Body.String())
	}
	assertSecurityHeaders(t, rec.Header())
}

func TestCookieFromAnotherServerOrPort(t *testing.T) {
	dir := setupTestWorkspace(t)
	before, after := newHandlerServer(t, dir), newHandlerServer(t, dir)
	stale := &http.Cookie{Name: before.CookieName(), Value: before.auth.sessionToken}
	if rec := browse(after, "/", nil, stale); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "lockshift serve") {
		t.Errorf("cookie of the previous run -> %d %.80q", rec.Code, rec.Body.String())
	}
	good := &http.Cookie{Name: after.CookieName(), Value: after.auth.sessionToken}
	if rec := browse(after, "/", nil, stale, good); rec.Code != http.StatusOK {
		t.Errorf("a stray cookie of the same name locks the user out: %d", rec.Code)
	}
}

func TestHostHeaderVariants(t *testing.T) {
	srv := newHandlerServer(t, setupTestWorkspace(t))
	for host, want := range map[string]int{
		"127.0.0.1:43230": 200, "localhost:43230": 200, "LOCALHOST:43230": 200, "[::1]:43230": 200,
		"localhost.:43230": 403, "localhost": 403, "127.0.0.1": 403, "127.0.0.1:43231": 403, "127.0.0.1:043230": 403,
		"127.1:43230": 403, "2130706433:43230": 403, "0.0.0.0:43230": 403, "[::ffff:127.0.0.1]:43230": 403,
		"127.0.0.1:43230.evil.example": 403, "evil.example:43230": 403, "user@127.0.0.1:43230": 403, "": 403,
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/session", nil)
		req.Host = host
		req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
		req.Header.Set("X-Forwarded-Host", "127.0.0.1:43230")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("Host %q -> %d, want %d", host, rec.Code, want)
		}
		if rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("Host %q: CORS header", host)
		}
	}
}

// Without a session no method and no spelling of a path says more than 401.
func TestNoRouteOrMethodAnswersWithoutASession(t *testing.T) {
	srv := newHandlerServer(t, setupTestWorkspace(t))
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "TRACE", "PROPFIND"} {
		for _, path := range []string{"/", "/index.html", "/assets/app.js", "/assets/nope", "/api/session", "/api/session/", "//api/session", "/api/steps/x", "/api/vendors/x", "/API/session", "/nope"} {
			req := httptest.NewRequest(method, "http://127.0.0.1:43230"+path, strings.NewReader("{}"))
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s -> %d, want 401", method, path, rec.Code)
			}
		}
	}
}

// 1,000 parallel requests with silent and slow clients in between: answers stay 200 or 503,
// and the server still works afterwards.
func TestManyParallelAndSlowClients(t *testing.T) {
	srv := startTestServer(t, setupTestWorkspace(t), fixedClock(testToday))
	for i := 0; i < 150; i++ {
		c, err := net.Dial("tcp", srv.Addr())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if i%2 == 0 {
			fmt.Fprintf(c, "GET /api/overview HTTP/1.1\r\nHost: %s\r\n", srv.Addr()) // never finishes
		}
	}
	client := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 200}}
	get := func() (int, error) {
		req, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/api/overview", nil)
		req.Header.Set("Authorization", "Bearer "+srv.BearerToken())
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	var wg sync.WaitGroup
	var ok, busy atomic.Int32
	for range 1000 {
		wg.Go(func() {
			switch code, err := get(); {
			case err != nil:
				t.Error(err)
			case code == http.StatusOK:
				ok.Add(1)
			case code == http.StatusServiceUnavailable:
				busy.Add(1)
			default:
				t.Errorf("unexpected status %d", code)
			}
		})
	}
	wg.Wait()
	t.Logf("%d answered, %d told to retry", ok.Load(), busy.Load())
	if code, err := get(); err != nil || code != http.StatusOK {
		t.Errorf("after the storm: %d %v", code, err)
	}
}

// Two requests glued together or an ambiguous length must not smuggle a write past the checks.
func TestAmbiguousRequestFraming(t *testing.T) {
	srv := startTestServer(t, setupTestWorkspace(t), fixedClock(testToday))
	for _, headers := range []string{
		"Content-Length: 5\r\nContent-Length: 6\r\n",
		"Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n",
		"Content-Length: +5\r\n",
		"Host: evil.example\r\n",
	} {
		c, err := net.Dial("tcp", srv.Addr())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c, "PATCH /api/settings HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\n%s\r\nhello", srv.Addr(), srv.BearerToken(), headers)
		line, err := bufio.NewReader(c).ReadString('\n')
		c.Close()
		if err != nil || !(strings.Contains(line, " 400 ") || strings.Contains(line, " 501 ")) {
			t.Errorf("%q -> %q %v, want 400 or 501", headers, line, err)
		}
	}
}
