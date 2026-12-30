package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/report"
	"github.com/kekurttel/lockshift/internal/web"
)

// serveShutdownFn lets tests supply a controlled shutdown context for runServe.
var serveContextFactory = func() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func runServe(g globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	port := fs.Int("port", 0, "loopback TCP port (0 for ephemeral, or 1024-65535)")
	tokenFile := fs.String("token-file", "", "write bearer token to a new 0600 file (O_CREATE|O_EXCL|O_NOFOLLOW)")
	openBrowser := fs.Bool("open", false, "open dashboard via short-lived 0600 local redirect file (no token in argv)")
	if code, stop := parseFlags(fs, args, 0, g.lang, stdout, stderr); stop {
		return code
	}
	tr := g.lang == "tr"
	if *port < 0 || *port > 65535 || (*port > 0 && *port < 1024) {
		fmt.Fprintf(stderr, "error: invalid --port %d (must be 0 or 1024-65535)\n", *port)
		return ExitUsage
	}

	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}
	if fi, serr := os.Stat(root); serr != nil || !fi.IsDir() {
		fmt.Fprintf(stderr, "error: %s is not a directory\n", report.SanitizeTerminal(root))
		return ExitUsage
	}
	db, err := kb.Default()
	if err != nil {
		fmt.Fprintf(stderr, "error: load kb: %v\n", err)
		return ExitUsage
	}

	srv, err := web.New(web.Config{
		WorkspaceDir: root,
		BindAddr:     "127.0.0.1",
		Port:         *port,
		DefaultLang:  g.lang,
		Clock:        g.clock,
		KB:           db,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: init server: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	if err := srv.Start(); err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			if tr {
				fmt.Fprintf(stderr, "error: 127.0.0.1:%d kullanımda; başka bir --port verin veya boş bir port için --port değerini yazmayın\n", *port)
			} else {
				fmt.Fprintf(stderr, "error: 127.0.0.1:%d is already in use; choose another --port, or leave --port out to get a free one\n", *port)
			}
			return ExitUsage
		}
		fmt.Fprintf(stderr, "error: start server: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	// Write bearer token securely if --token-file is specified (AT-07: O_CREATE|O_EXCL|O_NOFOLLOW, mode 0600).
	if strings.TrimSpace(*tokenFile) != "" {
		if err := writeTokenFileExclusive(*tokenFile, srv.BearerToken()); err != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = srv.Shutdown(shutCtx)
			cancel()
			shown := report.SanitizeTerminal(*tokenFile)
			switch {
			case errors.Is(err, os.ErrExist) && tr:
				fmt.Fprintf(stderr, "error: token-file: %s zaten var ve üzerine yazılmaz; silin veya başka bir yol verin\n", shown)
			case errors.Is(err, os.ErrExist):
				fmt.Fprintf(stderr, "error: token-file: %s already exists and is never overwritten; delete it or choose another path\n", shown)
			default:
				fmt.Fprintf(stderr, "error: token-file: %s\n", report.SanitizeTerminal(err.Error()))
			}
			return ExitUsage
		}
		// The token dies with this server, so its file goes too. Otherwise the same
		// command would refuse to start the next time.
		defer removeTokenFile(*tokenFile, srv.BearerToken())
	}

	ctx, stop := serveContextFactory()
	defer stop()

	if g.jsonOut {
		_ = writeJSON(stdout, stderr, map[string]any{
			"launch_url": srv.AuthURL(),
			"base_url":   srv.BaseURL(),
			"token_file": *tokenFile,
		})
	} else if tr {
		fmt.Fprintf(stdout, "Lockshift yerel paneli başlatıldı (yalnızca 127.0.0.1 loopback):\n")
		fmt.Fprintf(stdout, "  Açılış URL (tek kullanımlık): %s\n", srv.AuthURL())
		fmt.Fprintf(stdout, "  Temel URL                   : %s\n", srv.BaseURL())
		fmt.Fprintln(stdout, "  Güvenlik notu: Bu URL'deki tek kullanımlık kod ilk girişte tüketilir ve oturum çerezine dönüştürülür.")
		fmt.Fprintln(stdout, "                 Panel yama uygulamaz ve doğrulanmamış ana bilgisayarları taramaz.")
		if *tokenFile != "" {
			fmt.Fprintf(stdout, "  Token dosyası (0600)        : %s\n", report.SanitizeTerminal(*tokenFile))
		}
		fmt.Fprintln(stdout, "  Durdurmak için Ctrl+C (SIGINT / SIGTERM).")
	} else {
		fmt.Fprintf(stdout, "Lockshift local dashboard listening (127.0.0.1 loopback only):\n")
		fmt.Fprintf(stdout, "  Launch URL (single-use) : %s\n", srv.AuthURL())
		fmt.Fprintf(stdout, "  Base URL                : %s\n", srv.BaseURL())
		fmt.Fprintln(stdout, "  Security notice: The one-time code is invalidated on first use and exchanged for a session cookie.")
		fmt.Fprintln(stdout, "                   The dashboard never applies patches and never probes unconfirmed hosts.")
		if *tokenFile != "" {
			fmt.Fprintf(stdout, "  Token file (0600)       : %s\n", report.SanitizeTerminal(*tokenFile))
		}
		fmt.Fprintln(stdout, "  Press Ctrl+C (SIGINT / SIGTERM) to stop gracefully.")
	}

	if *openBrowser {
		cleanup, oerr := openBrowserViaRedirectFile(srv.AuthURL())
		if oerr != nil {
			fmt.Fprintf(stderr, "warning: could not open browser: %s\n", report.SanitizeTerminal(oerr.Error()))
		} else {
			defer cleanup()
		}
	}

	<-ctx.Done()
	stop() // a second Ctrl+C ends the program at once

	shutCtx, cancel := context.WithTimeout(context.Background(), serveShutdownGrace)
	defer cancel()
	err = srv.Shutdown(shutCtx)
	if errors.Is(err, context.DeadlineExceeded) {
		// The server is down; only a request that did not finish in time was cut off.
		if tr {
			fmt.Fprintln(stderr, "note: bitmeyen bir istek kesildi")
		} else {
			fmt.Fprintln(stderr, "note: a request that did not finish in time was cut off")
		}
		err = nil
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: shutdown: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitFindings
	}
	if g.jsonOut || g.quiet {
		return ExitOK
	}
	if tr {
		fmt.Fprintln(stdout, "Lockshift yerel paneli düzgün şekilde kapatıldı.")
	} else {
		fmt.Fprintln(stdout, "Lockshift local dashboard shut down cleanly.")
	}
	return ExitOK
}

// serveShutdownGrace is how long running requests may finish after Ctrl+C.
const serveShutdownGrace = 3 * time.Second

// removeTokenFile deletes the token file, but only while it still holds this
// server's token: someone may have replaced it meanwhile.
func removeTokenFile(path, token string) {
	data, err := readFileRegularNoFollow(path, 4096)
	if err == nil && strings.TrimSpace(string(data)) == token {
		_ = os.Remove(path)
	}
}

// writeTokenFileExclusive creates path with O_CREATE|O_EXCL|O_NOFOLLOW and mode 0600 (AT-07).
func writeTokenFileExclusive(path, token string) error {
	clean := filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(clean), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(clean, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(clean)
		return err
	}
	if _, err := io.WriteString(f, token+"\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(clean)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(clean)
		return err
	}
	return f.Close()
}

// openBrowserViaRedirectFile writes a short-lived 0600 HTML redirect file in a 0700 temp dir
// so the raw launch code/token is NEVER passed in external process argv (spec/12 §4.20, AT-07).
func openBrowserViaRedirectFile(authURL string) (func(), error) {
	dir, err := os.MkdirTemp("", "lockshift-open-*")
	if err != nil {
		return nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	if err := os.Chmod(dir, 0o700); err != nil {
		cleanup()
		return nil, err
	}
	escURL := strings.ReplaceAll(authURL, "&", "&amp;")
	escURL = strings.ReplaceAll(escURL, "\"", "&quot;")
	html := fmt.Sprintf("<!doctype html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url=%s\"><title>Lockshift</title></head><body><a href=\"%s\">Open Lockshift Dashboard</a></body></html>\n", escURL, escURL)
	redirPath := filepath.Join(dir, "launch.html")
	f, err := os.OpenFile(redirPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		cleanup()
		return nil, err
	}
	if _, err := io.WriteString(f, html); err != nil {
		_ = f.Close()
		cleanup()
		return nil, err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return nil, err
	}
	opener, err := exec.LookPath("xdg-open")
	if err != nil {
		cleanup()
		return nil, err
	}
	cmd := exec.Command(opener, "file://"+redirPath)
	if err := cmd.Start(); err != nil {
		cleanup()
		return nil, err
	}
	return cleanup, nil
}
