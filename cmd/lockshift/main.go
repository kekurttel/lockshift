package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/probe"
	"github.com/kekurttel/lockshift/internal/report"
	"github.com/kekurttel/lockshift/internal/scan"
	"github.com/kekurttel/lockshift/internal/scan/imports"
)

const (
	ExitOK         = 0
	ExitFindings   = 1
	ExitUsage      = 2
	ExitIncomplete = 3

	rulesVersion = "2026.12.1"
)

var (
	toolVersion = "0.6.0"
	commitSHA   = "dev"
)

type globalOpts struct {
	workspace string
	system    string
	scope     string
	profile   string
	asOf      string
	ignoreXDG bool
	jsonOut   bool
	noColor   bool
	lang      string
	quiet     bool
	verbose   bool
	clock     model.Clock
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func main() {
	os.Exit(runChecked(os.Args[1:], os.Stdout, os.Stderr))
}

// writeErrorCatcher remembers the first failed write to stdout.
type writeErrorCatcher struct {
	w   io.Writer
	err error
}

func (c *writeErrorCatcher) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if err != nil && c.err == nil {
		c.err = err
	}
	return n, err
}

// runChecked runs lockshift and never reports success when the result did not
// arrive: `lockshift report > file` on a full disk leaves half a report behind.
func runChecked(args []string, stdout, stderr io.Writer) int {
	out := &writeErrorCatcher{w: stdout}
	code := run(args, out, stderr)
	if out.err != nil {
		fmt.Fprintf(stderr, "error: writing the result failed, it is incomplete: %v\n", out.err)
		if code == ExitOK {
			return ExitUsage
		}
	}
	return code
}

func run(args []string, stdout, stderr io.Writer) int {
	g, cmd, rest, err := parseGlobal(args)
	if err != nil {
		fmt.Fprintf(stderr, "error: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}
	if cmd == "help" || cmd == "-h" || cmd == "--help" {
		if len(rest) > 0 {
			if _, ok := commandDocFor(rest[0]); !ok {
				return unknownCommand(g, rest[0], stderr)
			}
			cmd, rest = rest[0], []string{"--help"}
		} else {
			printUsage(stdout, g.lang)
			return ExitOK
		}
	}
	if cmd == "" {
		noteDiscoveredWorkspace(g, stderr)
		warnLegacyRelockDir(g, stderr)
		return runGuided(g, rest, stdout, stderr)
	}
	switch cmd {
	case "risk", "plan", "report":
		if g.scope != "prod" && g.scope != "all" {
			fmt.Fprintf(stderr, "error: lockshift %s supports --scope prod or all (got %s)\n", cmd, g.scope)
			return ExitUsage
		}
	}
	if g.profile != "" && cmd != "init" {
		if db, err := kb.Default(); err == nil {
			for _, p := range splitCSV(g.profile) {
				if _, ok := db.Profile(p); !ok {
					fmt.Fprintf(stderr, "error: unknown profile %q (expected one of: %s)\n", report.SanitizeTerminal(p), strings.Join(profileIDs(db), ", "))
					return ExitUsage
				}
			}
		}
	}
	switch cmd {
	case "version", "doctor", "init", "explain":
	default:
		if _, ok := commandDocFor(cmd); ok && !wantsHelp(rest) {
			noteDiscoveredWorkspace(g, stderr)
			warnLegacyRelockDir(g, stderr)
		}
	}

	switch cmd {
	case "version":
		return cmdVersion(g, rest, stdout, stderr)
	case "doctor":
		return cmdDoctor(g, rest, stdout, stderr)
	case "init":
		return cmdInit(g, rest, stdout, stderr)
	case "scan":
		return cmdScan(g, rest, stdout, stderr)
	case "probe":
		return cmdProbe(g, rest, stdout, stderr)
	case "import":
		return cmdImport(g, rest, stdout, stderr)
	case "pcap":
		return cmdPCAP(g, rest, stdout, stderr)
	case "map":
		return cmdMap(g, rest, stdout, stderr)
	case "risk":
		return cmdRisk(g, rest, stdout, stderr)
	case "plan":
		return cmdPlan(g, rest, stdout, stderr)
	case "rehearse":
		return cmdRehearse(g, rest, stdout, stderr)
	case "explain":
		return cmdExplain(g, rest, stdout, stderr)
	case "fix":
		return cmdFix(g, rest, stdout, stderr)
	case "apply":
		return cmdApply(g, rest, stdout, stderr)
	case "back":
		return cmdBack(g, rest, stdout, stderr)
	case "prove":
		return cmdProve(g, rest, stdout, stderr)
	case "report":
		return cmdReportStage3(g, rest, stdout, stderr)
	case "vendor":
		return cmdVendor(g, rest, stdout, stderr)
	case "evidence":
		return cmdEvidence(g, rest, stdout, stderr)
	case "ci":
		return cmdCI(g, rest, stdout, stderr)
	case "diff":
		return cmdDiff(g, rest, stdout, stderr)
	case "drift":
		return cmdDrift(g, rest, stdout, stderr)
	case "nginx-stats":
		return cmdNginxStats(g, rest, stdout, stderr)
	case "serve":
		return runServe(g, rest, stdout, stderr)
	case "agent":
		return cmdAgent(g, rest, stdout, stderr)
	case "mcp":
		return cmdMCP(g, rest, stdout, stderr)
	default:
		return unknownCommand(g, cmd, stderr)
	}
}

func unknownCommand(g globalOpts, cmd string, stderr io.Writer) int {
	names := make([]string, 0, len(commandDocs))
	for _, c := range commandDocs {
		names = append(names, c.name)
	}
	near := closestName(cmd, names)
	name := report.SanitizeTerminal(cmd)
	switch {
	case g.lang == "tr" && near != "":
		fmt.Fprintf(stderr, "error: bilinmeyen komut %q (şunu mu demek istediniz: %s?). Komutlar: lockshift --help\n", name, near)
	case g.lang == "tr":
		fmt.Fprintf(stderr, "error: bilinmeyen komut %q. Komutlar: lockshift --help\n", name)
	case near != "":
		fmt.Fprintf(stderr, "error: unknown command %q (did you mean %s?). Commands: lockshift --help\n", name, near)
	default:
		fmt.Fprintf(stderr, "error: unknown command %q. Commands: lockshift --help\n", name)
	}
	return ExitUsage
}

func wantsHelp(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "-help" || a == "--help" {
			return true
		}
	}
	return false
}

// noteDiscoveredWorkspace says which workspace is used when it is not the
// current directory, so nobody wonders whose results they are looking at.
func noteDiscoveredWorkspace(g globalOpts, stderr io.Writer) {
	if g.workspace != "" || g.quiet {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		return
	}
	root := discoverWorkspace(cwd)
	if root == cwd {
		return
	}
	if g.lang == "tr" {
		fmt.Fprintf(stderr, "note: %s içindeki çalışma alanı kullanılıyor (yalnızca bu dizin için: --workspace .)\n", report.SanitizeTerminal(root))
	} else {
		fmt.Fprintf(stderr, "note: using the workspace in %s (for this directory only: --workspace .)\n", report.SanitizeTerminal(root))
	}
}

// warnLegacyRelockDir emits a migration hint when a directory still has .relock/
// from pre-v0.6.0 releases without a .lockshift/ workspace directory.
func warnLegacyRelockDir(g globalOpts, stderr io.Writer) {
	if g.quiet {
		return
	}
	dir := g.workspace
	if dir == "" {
		var err error
		dir, err = os.Getwd()
		if err != nil {
			return
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, ".lockshift")); err == nil {
		return
	}
	if _, err := os.Lstat(filepath.Join(dir, ".relock")); err != nil {
		return
	}
	if g.lang == "tr" {
		fmt.Fprintln(stderr, "note: .relock/ bulundu ancak .lockshift/ yok; araç v0.6.0 ile Lockshift olarak yeniden adlandırıldı. Çalışma alanınızı .lockshift/ olarak taşıyın (örn. mv .relock .lockshift) ve yapılandırmayı gözden geçirin.")
	} else {
		fmt.Fprintln(stderr, "note: found .relock/ without .lockshift/; this tool was renamed to Lockshift in v0.6.0. Rename .relock/ to .lockshift/ (e.g. mv .relock .lockshift) to continue using that workspace.")
	}
}

func parseGlobal(args []string) (globalOpts, string, []string, error) {
	g := globalOpts{
		scope: "prod",
		lang:  langFromEnv(),
		clock: func() time.Time { return time.Now().UTC() },
	}
	var cmd string
	var rest []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") || a == "-" {
			if cmd == "" {
				cmd = a
			} else {
				rest = append(rest, a)
			}
			continue
		}
		// Match global flags anywhere on the command line (before or after subcommand).
		name, val, hasEq := splitFlag(a)
		takeVal := func() (string, error) {
			if hasEq {
				return val, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("flag %s requires a value", name)
			}
			i++
			return args[i], nil
		}
		switch name {
		case "--workspace":
			v, err := takeVal()
			if err != nil {
				return g, "", nil, err
			}
			g.workspace = v
		case "--system":
			v, err := takeVal()
			if err != nil {
				return g, "", nil, err
			}
			g.system = v
		case "--scope":
			v, err := takeVal()
			if err != nil {
				return g, "", nil, err
			}
			if v != "all" && !model.Scope(v).Valid() {
				return g, "", nil, fmt.Errorf("unsupported --scope %q (expected prod, all, test, example, vendor, generated, minified or docs)", v)
			}
			g.scope = v
		case "--profile":
			v, err := takeVal()
			if err != nil {
				return g, "", nil, err
			}
			g.profile = v
		case "--as-of":
			v, err := takeVal()
			if err != nil {
				return g, "", nil, err
			}
			t, err := time.Parse("2006-01-02", v)
			if err != nil {
				return g, "", nil, fmt.Errorf("invalid --as-of %q (expected YYYY-MM-DD)", v)
			}
			g.asOf = v
			fixed := t.UTC()
			g.clock = func() time.Time { return fixed }
		case "--ignore-xdg":
			g.ignoreXDG = true
		case "--json":
			g.jsonOut = true
		case "--no-color":
			g.noColor = true
		case "--lang":
			v, err := takeVal()
			if err != nil {
				return g, "", nil, err
			}
			if v != "en" && v != "tr" {
				return g, "", nil, fmt.Errorf("unsupported --lang %q (expected en or tr)", v)
			}
			g.lang = v
		case "--quiet":
			g.quiet = true
		case "--verbose":
			g.verbose = true
		default:
			if cmd == "" {
				if name == "--help" || name == "-h" {
					cmd = "help"
					continue
				}
				if name == "--non-interactive" {
					rest = append(rest, a)
					continue
				}
				if name == "--path" {
					rest = append(rest, a)
					if !hasEq && i+1 < len(args) {
						i++
						rest = append(rest, args[i])
					}
					continue
				}
				return g, "", nil, fmt.Errorf("unknown global flag %s", name)
			}
			rest = append(rest, a)
		}
	}
	return g, cmd, rest, nil
}

func splitFlag(arg string) (name, val string, hasEq bool) {
	if idx := strings.IndexByte(arg, '='); idx >= 0 {
		return arg[:idx], arg[idx+1:], true
	}
	return arg, "", false
}

func resolveWorkspaceRoot(g globalOpts) (string, error) {
	if g.workspace != "" {
		return filepath.Abs(g.workspace)
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return discoverWorkspace(cwd), nil
}

func cmdVersion(g globalOpts, args []string, stdout, stderr io.Writer) int {
	if code, stop := parseFlags(flag.NewFlagSet("version", flag.ContinueOnError), args, 0, g.lang, stdout, stderr); stop {
		return code
	}
	db, err := kb.Default()
	if err != nil {
		fmt.Fprintf(stderr, "error: load kb: %v\n", err)
		return ExitUsage
	}
	fresh := db.FreshnessCheck(g.clock())
	info := map[string]any{
		"version":       toolVersion,
		"commit":        commitSHA,
		"rules_version": rulesVersion,
		"kb_date":       fresh.CheckedDate,
		"kb_age_days":   fresh.AgeDays,
		"kb_stale":      fresh.Stale,
		"go_version":    runtime.Version(),
		"cgo_enabled":   false,
	}
	if g.jsonOut {
		return writeJSON(stdout, stderr, info)
	}
	fmt.Fprintf(stdout, "lockshift %s (commit %s)\n", toolVersion, commitSHA)
	if g.lang == "tr" {
		fmt.Fprintf(stdout, "kurallar: %s | bilgi tabanı denetimi: %s (%d gün önce)\n", rulesVersion, fresh.CheckedDate, fresh.AgeDays)
	} else {
		fmt.Fprintf(stdout, "rules: %s | kb checked: %s (%d days old)\n", rulesVersion, fresh.CheckedDate, fresh.AgeDays)
	}
	fmt.Fprintf(stdout, "go: %s | os/arch: %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	warnStaleKB(g, stdout)
	return ExitOK
}

func cmdDoctor(g globalOpts, args []string, stdout, stderr io.Writer) int {
	if code, stop := parseFlags(flag.NewFlagSet("doctor", flag.ContinueOnError), args, 0, g.lang, stdout, stderr); stop {
		return code
	}
	db, err := kb.Default()
	if err != nil {
		fmt.Fprintf(stderr, "error: load kb: %v\n", err)
		return ExitUsage
	}
	fresh := db.FreshnessCheck(g.clock())
	root, _ := resolveWorkspaceRoot(g)
	cfgDir, cfgErr := model.ResolveSafeConfigDir(g.ignoreXDG, []string{root})
	if cfgErr == nil {
		cfgErr = checkWritableDir(cfgDir)
	}
	osslVer := "not found"
	if path, err := exec.LookPath("openssl"); err == nil {
		if out, err := exec.Command(path, "version").Output(); err == nil {
			osslVer = strings.TrimSpace(string(out))
		}
	}
	res := map[string]any{
		"go_version":  runtime.Version(),
		"openssl":     osslVer,
		"kb_date":     fresh.CheckedDate,
		"kb_age_days": fresh.AgeDays,
		"kb_stale":    fresh.Stale,
		"config_dir":  cfgDir,
	}
	if cfgErr != nil {
		res["config_dir_error"] = cfgErr.Error()
	}
	if g.jsonOut {
		code := ExitOK
		if cfgErr != nil {
			code = ExitUsage
		}
		_ = writeJSON(stdout, stderr, res)
		return code
	}
	lbl := []string{"Built with Go", "OpenSSL", "KB checked", "Config dir"}
	kbLine := fmt.Sprintf("%s (%d days old, stale=%v)", fresh.CheckedDate, fresh.AgeDays, fresh.Stale)
	note := "ok"
	if g.lang == "tr" {
		lbl = []string{"Derleyen Go", "OpenSSL", "KB denetimi", "Ayar dizini"}
		kbLine = fmt.Sprintf("%s (%d gün önce, bayat=%v)", fresh.CheckedDate, fresh.AgeDays, fresh.Stale)
		note = "tamam"
	}
	fmt.Fprintf(stdout, "%-13s: %s\n", lbl[0], runtime.Version())
	fmt.Fprintf(stdout, "%-13s: %s\n", lbl[1], report.SanitizeTerminal(osslVer))
	fmt.Fprintf(stdout, "%-13s: %s\n", lbl[2], kbLine)
	if cfgErr != nil {
		fmt.Fprintf(stderr, "%-13s: ERROR: %s\n", lbl[3], report.SanitizeTerminal(cfgErr.Error()))
		fmt.Fprintf(stderr, "%-13s  %s\n", "", homeHint(g.lang))
		return ExitUsage
	}
	fmt.Fprintf(stdout, "%-13s: %s (%s)\n", lbl[3], report.SanitizeTerminal(cfgDir), note)
	return ExitOK
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func cmdInit(g globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	pathKind := fs.String("path", "solo", "workspace path: solo|community|company")
	profile := fs.String("profile", "baseline-nist", "canonical profile id")
	name := fs.String("name", "", "workspace name")
	if code, stop := parseFlags(fs, args, 0, g.lang, stdout, stderr); stop {
		return code
	}
	if *pathKind != "solo" && *pathKind != "community" && *pathKind != "company" {
		fmt.Fprintf(stderr, "error: invalid --path %q (expected solo|community|company)\n", report.SanitizeTerminal(*pathKind))
		return ExitUsage
	}
	given := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if g.profile != "" {
		*profile = g.profile
		given["profile"] = true
	}
	db, err := kb.Default()
	if err != nil {
		fmt.Fprintf(stderr, "error: load kb: %v\n", err)
		return ExitUsage
	}
	profiles := normalizeProfilesWithPairing(splitCSV(*profile))
	for _, p := range profiles {
		if _, ok := db.Profile(p); !ok {
			fmt.Fprintf(stderr, "error: unknown profile %q (expected one of: %s)\n", report.SanitizeTerminal(p), strings.Join(profileIDs(db), ", "))
			return ExitUsage
		}
	}
	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}
	lockshiftDir := filepath.Join(root, ".lockshift")
	if err := os.MkdirAll(lockshiftDir, 0o755); err != nil {
		fmt.Fprintf(stderr, "error: mkdir .lockshift: %v\n", err)
		return ExitUsage
	}
	wsPath := filepath.Join(lockshiftDir, "workspace.yaml")

	// An existing workspace holds the team's own answers (systems, vendors, hosts,
	// roles) and the id that evidence and host confirmations are bound to. init
	// then changes only what was asked for.
	ws, doc, lerr := model.LoadWorkspaceDoc(wsPath)
	existed := lerr == nil
	switch {
	case existed:
	case os.IsNotExist(lerr):
		doc = nil
		ws = &model.Workspace{
			SchemaVersion: model.SchemaVersion,
			Workspace: model.WorkspaceMeta{
				ID:       newWorkspaceID(root),
				Name:     filepath.Base(root),
				Path:     model.PathKind(*pathKind),
				Profiles: profiles,
			},
		}
	default:
		fmt.Fprintf(stderr, "error: %s exists but cannot be read, so it was left unchanged: %s\n",
			report.SanitizeTerminal(wsPath), report.SanitizeTerminal(lerr.Error()))
		return ExitUsage
	}
	changed := !existed
	if existed {
		if given["path"] && ws.Workspace.Path != model.PathKind(*pathKind) {
			ws.Workspace.Path = model.PathKind(*pathKind)
			changed = true
		}
		if given["profile"] && strings.Join(ws.Workspace.Profiles, ",") != strings.Join(profiles, ",") {
			ws.Workspace.Profiles = profiles
			changed = true
		}
		if ws.Workspace.ID == "" {
			ws.Workspace.ID = newWorkspaceID(root)
			changed = true
		}
	}
	if *name != "" && ws.Workspace.Name != *name {
		ws.Workspace.Name = *name
		changed = true
	}
	if changed {
		if err := model.SaveWorkspaceDoc(wsPath, ws, doc); err != nil {
			fmt.Fprintf(stderr, "error: save workspace.yaml: %v\n", err)
			return ExitUsage
		}
	}

	if g.jsonOut {
		return writeJSON(stdout, stderr, map[string]any{
			"workspace_path": wsPath,
			"created":        !existed,
			"changed":        changed,
			"workspace":      ws.Workspace,
		})
	}
	verb := "Initialized"
	switch {
	case existed && changed:
		verb = "Updated"
	case existed:
		verb = "Already initialized, nothing changed:"
	}
	next := "Next: lockshift scan"
	if g.lang == "tr" {
		verb = "Oluşturuldu:"
		switch {
		case existed && changed:
			verb = "Güncellendi:"
		case existed:
			verb = "Zaten kurulu, değişiklik yapılmadı:"
		}
		next = "Sıradaki: lockshift scan"
	}
	fmt.Fprintf(stdout, "%s %s (id=%s, path=%s, profile=%s)\n", verb, report.SanitizeTerminal(wsPath),
		report.SanitizeTerminal(ws.Workspace.ID), ws.Workspace.Path, strings.Join(ws.Workspace.Profiles, ","))
	fmt.Fprintln(stdout, next)
	return ExitOK
}

func profileIDs(db *kb.DB) []string {
	ids := make([]string, 0, len(db.Profiles))
	for _, p := range db.Profiles {
		ids = append(ids, p.ID)
	}
	sort.Strings(ids)
	return ids
}

func loadWorkspaceIfExists(root string) (*model.Workspace, []string, error) {
	wsPath := filepath.Join(root, ".lockshift", "workspace.yaml")
	ws, doc, err := model.LoadWorkspaceDoc(wsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	var warns []string
	if doc != nil {
		warns = doc.Warnings
	}
	return ws, warns, nil
}

func cmdScan(g globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	var excludes multiFlag
	fs.Var(&excludes, "exclude", "glob to exclude (repeatable)")
	timeout := fs.Duration("timeout", 10*time.Minute, "whole-scan timeout")
	osStores := fs.Bool("os-stores", false, "opt-in read of /etc/ssl, /etc/ssh")
	systemPaths := fs.Bool("system-paths", false, "alias for --os-stores")
	repoID := fs.String("repo", "default", "repository id")
	scopeFlag := fs.String("scope", g.scope, "scope filter: prod|all")
	if code, stop := parseFlags(fs, args, 1, g.lang, stdout, stderr); stop {
		return code
	}
	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}
	otherRoot := false
	if fs.NArg() > 0 {
		target, aerr := filepath.Abs(fs.Arg(0))
		if aerr != nil {
			fmt.Fprintf(stderr, "error: %v\n", aerr)
			return ExitUsage
		}
		otherRoot = target != root
		root = target
	}
	if fi, serr := os.Stat(root); serr != nil || !fi.IsDir() {
		if g.lang == "tr" {
			fmt.Fprintf(stderr, "error: %s bir dizin değil; taranacak depo dizinini verin\n", report.SanitizeTerminal(root))
		} else {
			fmt.Fprintf(stderr, "error: %s is not a directory; give the repository directory to scan\n", report.SanitizeTerminal(root))
		}
		return ExitUsage
	}
	wsID := "local"
	if ws, warns, werr := loadWorkspaceIfExists(root); werr != nil {
		fmt.Fprintf(stderr, "error: load workspace.yaml: %v\n", werr)
		return ExitUsage
	} else if ws != nil {
		wsID = ws.Workspace.ID
		for _, w := range warns {
			fmt.Fprintf(stderr, "warning: %s\n", report.SanitizeTerminal(w))
		}
	}
	sys := g.system
	if sys == "" {
		sys = "default"
	}
	inv, err := scan.New().Scan(context.Background(), scan.Options{
		Root:        root,
		WorkspaceID: wsID,
		RepoID:      *repoID,
		System:      sys,
		ToolVersion: toolVersion,
		Excludes:    excludes,
		Scope:       *scopeFlag,
		OStores:     *osStores || *systemPaths,
		Timeout:     *timeout,
		Clock:       g.clock,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: scan failed: %s\n", report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}
	lockshiftDir := filepath.Join(root, ".lockshift")
	if err := os.MkdirAll(lockshiftDir, 0o755); err != nil {
		fmt.Fprintf(stderr, "error: mkdir .lockshift: %v\n", err)
		return ExitUsage
	}
	invPath := filepath.Join(lockshiftDir, "inventory.json")
	kept := keepImportedAndProbed(invPath, inv)
	if err := model.SaveInventory(invPath, inv); err != nil {
		fmt.Fprintf(stderr, "error: save inventory.json: %v\n", err)
		return ExitUsage
	}
	warnStaleKB(g, stderr)

	tr := g.lang == "tr"
	if g.jsonOut {
		_ = writeJSON(stdout, stderr, inv)
	} else {
		format := "Scanned %s (files_parsed=%d, assets=%d, complete=%v)\n"
		if tr {
			format = "Tarandı: %s (ayrıştırılan dosya=%d, varlık=%d, tam=%v)\n"
		}
		fmt.Fprintf(stdout, format, report.SanitizeTerminal(root), inv.Coverage.FilesParsed, len(inv.Assets), inv.Coverage.Complete)
		if kept > 0 && tr {
			fmt.Fprintf(stdout, "  bunların %d tanesi daha önceki import/probe sonucudur ve bu taramada yeniden denetlenmedi\n", kept)
		} else if kept > 0 {
			fmt.Fprintf(stdout, "  %d of them come from an earlier import/probe and were not checked again by this scan\n", kept)
		}
	}
	if !inv.Coverage.Complete {
		printIncomplete(stderr, inv.Coverage, tr)
	}
	if !g.jsonOut && !g.quiet && otherRoot {
		where := shellQuote(root)
		if tr {
			fmt.Fprintf(stdout, "Sıradaki: lockshift --workspace %s risk\n", where)
		} else {
			fmt.Fprintf(stdout, "Next: lockshift --workspace %s risk\n", where)
		}
	}
	if !inv.Coverage.Complete {
		return ExitIncomplete
	}
	return ExitOK
}

func parseHostPort(raw, defaultProto string) (host string, port int, proto string, err error) {
	proto = strings.ToLower(strings.TrimSpace(defaultProto))
	if proto == "" {
		proto = "tls"
	}
	h, pStr, splitErr := net.SplitHostPort(raw)
	if splitErr != nil {
		return "", 0, "", fmt.Errorf("invalid --host %q (expected host:port)", raw)
	}
	p, perr := strconv.Atoi(pStr)
	if perr != nil || p < 1 || p > 65535 {
		return "", 0, "", fmt.Errorf("invalid port in --host %q", raw)
	}
	return h, p, proto, nil
}

func cmdProbe(g globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	hostFlag := fs.String("host", "", "target host:port")
	starttls := fs.String("starttls", "", "STARTTLS protocol (smtp|imap|pop3|ldap|postgresql|mysql|ftp|xmpp)")
	protoFlag := fs.String("protocol", "", "protocol (tls|ssh|smtp|...)")
	sniFlag := fs.String("sni", "", "override SNI hostname")
	confirmFlag := fs.Bool("confirm", false, "save local user-bound confirmation")
	allowPrivate := fs.Bool("allow-private", false, "allow private/loopback IPs in local confirmation store")
	listConfirmed := fs.Bool("list-confirmed", false, "list confirmed hosts")
	listUnconfirmed := fs.Bool("list-unconfirmed", false, "list unconfirmed workspace hosts")
	revokeFlag := fs.String("revoke", "", "revoke confirmation for host:port")
	timeout := fs.Duration("timeout", probe.DefaultHostTimeout, "per-host timeout")
	withCerts := fs.Bool("with-certs", true, "capture TLS certificate chain (T11)")
	verifyStability := fs.Bool("verify-stability", false, "run 3x AT-21 stability check")
	if code, stop := parseFlags(fs, args, 0, g.lang, stdout, stderr); stop {
		return code
	}

	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}
	ws, warns, werr := loadWorkspaceIfExists(root)
	if werr != nil {
		fmt.Fprintf(stderr, "error: load workspace.yaml: %v\n", werr)
		return ExitUsage
	}
	for _, w := range warns {
		fmt.Fprintf(stderr, "warning: %s\n", report.SanitizeTerminal(w))
	}
	wsID := "local"
	if ws != nil && ws.Workspace.ID != "" {
		wsID = ws.Workspace.ID
	}

	store, err := model.OpenConfirmationStore(model.ConfirmationConfig{
		IgnoreXDG:      g.ignoreXDG,
		ForbiddenRoots: []string{root},
		Clock:          g.clock,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: confirmation store rejected: %s. %s\n", report.SanitizeTerminal(err.Error()), homeHint(g.lang))
		return ExitUsage
	}
	wsKey := store.WorkspaceKey(wsID, root)

	proto := *protoFlag
	if *starttls != "" {
		proto = *starttls
	}
	if proto == "" {
		proto = "tls"
	}

	if *revokeFlag != "" {
		h, p, pr, perr := parseHostPort(*revokeFlag, proto)
		if perr != nil {
			fmt.Fprintf(stderr, "error: %v\n", perr)
			return ExitUsage
		}
		ok, rerr := store.Revoke(wsKey, h, p, pr, *sniFlag)
		if rerr != nil {
			fmt.Fprintf(stderr, "error: revoke failed: %v\n", rerr)
			return ExitUsage
		}
		if g.jsonOut {
			_ = writeJSON(stdout, stderr, map[string]any{"revoked": ok, "address": h, "port": p, "protocol": pr, "sni": *sniFlag})
		} else {
			fmt.Fprintf(stdout, "revoked=%v host=%s (%s)\n", ok, report.SanitizeTerminal(net.JoinHostPort(h, strconv.Itoa(p))), pr)
		}
		if !ok {
			fmt.Fprintln(stderr, "error: nothing was revoked: no confirmation matches this host, port, protocol and SNI in this workspace. See: lockshift probe --list-confirmed")
			return ExitFindings
		}
		return ExitOK
	}

	if *confirmFlag {
		if *hostFlag == "" {
			fmt.Fprintln(stderr, "error: --confirm requires --host <addr:port>")
			return ExitUsage
		}
		h, p, pr, perr := parseHostPort(*hostFlag, proto)
		if perr != nil {
			fmt.Fprintf(stderr, "error: %v\n", perr)
			return ExitUsage
		}
		if err := probe.ValidateHostOrSNI(h); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitUsage
		}
		entry, cerr := store.Confirm(wsKey, root, "", h, p, pr, *sniFlag, *allowPrivate, nil, "confirmed via CLI")
		if cerr != nil {
			fmt.Fprintf(stderr, "error: confirm failed: %v\n", cerr)
			return ExitUsage
		}
		if g.jsonOut {
			return writeJSON(stdout, stderr, entry)
		}
		fmt.Fprintf(stdout, "confirmed %s (%s) for uid %d (allow_private=%v)\n",
			report.SanitizeTerminal(net.JoinHostPort(entry.Address, strconv.Itoa(entry.Port))), entry.Protocol, entry.OSUID, entry.AllowPrivate)
		next := model.Host{Address: h, Port: p, Protocol: pr, SNI: *sniFlag}
		if ip, perr := netip.ParseAddr(h); perr == nil && !entry.AllowPrivate && isInternalIP(ip) {
			fmt.Fprintf(stderr, "warning: %s is a private or loopback address, so a probe will still refuse it. Run: %s --confirm --allow-private\n",
				report.SanitizeTerminal(h), probeCommand(g, next))
			return ExitOK
		}
		if !g.quiet {
			fmt.Fprintf(stdout, "Next: %s\n", probeCommand(g, next))
		}
		return ExitOK
	}

	if *listConfirmed || *listUnconfirmed {
		out := []model.Host{}
		listed := make(map[string]bool)
		if ws != nil {
			for _, h := range ws.Hosts {
				if h.Protocol == "" {
					h.Protocol = "tls"
				}
				e, ok := store.IsConfirmed(wsKey, h.Address, h.Port, h.Protocol, h.SNI)
				if ok {
					listed[confirmationKey(e)] = true
				}
				if (*listConfirmed && ok) || (*listUnconfirmed && !ok) {
					out = append(out, h)
				}
			}
		}
		if *listConfirmed {
			// Hosts confirmed with --host alone are not in workspace.yaml.
			for _, e := range store.Confirmed(wsKey) {
				if !listed[confirmationKey(e)] {
					out = append(out, model.Host{Address: e.Address, Port: e.Port, Protocol: e.Protocol, SNI: e.SNI})
				}
			}
		}
		if g.jsonOut {
			return writeJSON(stdout, stderr, out)
		}
		for _, h := range out {
			line := fmt.Sprintf("%s (%s)", net.JoinHostPort(h.Address, strconv.Itoa(h.Port)), h.Protocol)
			if h.SNI != "" {
				line += " sni=" + h.SNI
			}
			if h.System != "" {
				line += " system=" + h.System
			}
			fmt.Fprintln(stdout, report.SanitizeTerminal(line))
		}
		if len(out) == 0 && !g.quiet {
			fmt.Fprintln(stderr, "note: none")
		}
		return ExitOK
	}

	// Build target list: explicit --host or workspace.yaml hosts[].
	var targets []model.Host
	if *hostFlag != "" {
		h, p, pr, perr := parseHostPort(*hostFlag, proto)
		if perr != nil {
			fmt.Fprintf(stderr, "error: %v\n", perr)
			return ExitUsage
		}
		sys := g.system
		if sys == "" {
			sys = "default"
		}
		targets = append(targets, model.Host{
			Address:  h,
			Port:     p,
			Protocol: pr,
			System:   sys,
			SNI:      *sniFlag,
		})
	} else if ws != nil && len(ws.Hosts) > 0 {
		targets = ws.Hosts
	} else {
		// Nothing to probe must not look like a finished probe (exit 0).
		if g.lang == "tr" {
			fmt.Fprintln(stderr, "error: yoklanacak sunucu yok; --host <adres:port> verin veya .lockshift/workspace.yaml içinde hosts[] tanımlayın")
		} else {
			fmt.Fprintln(stderr, "error: no host to probe; specify --host <addr:port> or define hosts[] in .lockshift/workspace.yaml")
		}
		return ExitUsage
	}

	db, _ := kb.Default()
	prober := probe.NewProber(store)
	results := []*probe.HostProbeResult{}
	var newAssets []model.Asset
	incomplete := false
	probedCount := 0

	for _, t := range targets {
		r, perr := prober.ProbeHost(context.Background(), t, probe.ProbeOptions{
			WorkspaceKey:    wsKey,
			WorkspaceID:     wsID,
			Clock:           g.clock,
			HostTimeout:     *timeout,
			WithCerts:       *withCerts,
			VerifyStability: *verifyStability,
			KB:              db,
			ForceStartTLS:   *starttls,
		})
		results = append(results, r)
		if perr != nil {
			incomplete = true
			if errors.Is(perr, probe.ErrUnconfirmedHost) {
				fmt.Fprintf(stderr, "error: host %s is not confirmed by local user (uid %d) for this workspace (0 packets sent). Run: %s\n",
					report.SanitizeTerminal(net.JoinHostPort(t.Address, strconv.Itoa(t.Port))), os.Getuid(), confirmCommand(g, t))
			} else {
				hint := ""
				if errors.Is(perr, probe.ErrBlockedIP) {
					hint = ". If this is your own internal host, run: " + probeCommand(g, t) + " --confirm --allow-private"
				}
				fmt.Fprintf(stderr, "error: probe %s: %s%s\n", report.SanitizeTerminal(net.JoinHostPort(t.Address, strconv.Itoa(t.Port))),
					report.SanitizeTerminal(perr.Error()), hint)
			}
			continue
		}
		if r.TLS != nil && r.TLS.Verdict == "unknown" {
			incomplete = true
			fmt.Fprintf(stderr, "error: %s answered, but not in a way that shows its TLS key exchange; is it a TLS port? (exit 3)\n",
				report.SanitizeTerminal(net.JoinHostPort(t.Address, strconv.Itoa(t.Port))))
		}
		probedCount++
		newAssets = append(newAssets, r.Assets...)
	}

	// Merge probed assets into .lockshift/inventory.json if any were gathered.
	if len(newAssets) > 0 {
		invPath := filepath.Join(root, ".lockshift", "inventory.json")
		inv, lerr := model.LoadInventory(invPath)
		if lerr != nil && !os.IsNotExist(lerr) {
			fmt.Fprintf(stderr, "error: %s cannot be read, so it was left unchanged and the probe result was not saved: %s (run lockshift scan to rebuild it)\n",
				report.SanitizeTerminal(invPath), report.SanitizeTerminal(lerr.Error()))
			return ExitUsage
		}
		scanned := lerr == nil
		if !scanned {
			inv = &model.Inventory{
				SchemaVersion: model.SchemaVersion,
				WorkspaceID:   wsID,
				GeneratedAt:   g.clock().UTC().Format(time.RFC3339),
				ToolVersion:   toolVersion,
				RulesVersion:  rulesVersion,
				KBDate:        db.FreshnessCheck(g.clock()).CheckedDate,
			}
		}
		inv.Assets = mergeAssetsByID(inv.Assets, newAssets)
		inv.Coverage.HostsConfigured = len(targets)
		inv.Coverage.HostsProbed += probedCount
		inv.Coverage.AssetsFound = len(inv.Assets)
		// A probe says nothing about files a scan could not read: only an inventory
		// that holds no file scan, or an empty one, becomes complete through it.
		if !incomplete && inv.Coverage.FilesParsed == 0 && !hasUnreadFiles(inv.Coverage) {
			inv.Coverage.Complete = true
			inv.Coverage.IncompleteReason = nil
		}
		if err := os.MkdirAll(filepath.Join(root, ".lockshift"), 0o755); err != nil {
			fmt.Fprintf(stderr, "error: mkdir .lockshift: %v\n", err)
			return ExitUsage
		}
		if err := model.SaveInventory(invPath, inv); err != nil {
			fmt.Fprintf(stderr, "error: save inventory.json: %v\n", err)
			return ExitUsage
		}
	}

	if g.jsonOut {
		_ = writeJSON(stdout, stderr, results)
	} else {
		for _, r := range results {
			if r.TLS != nil {
				fmt.Fprintf(stdout, "%s:%d [%s] %s (conns=%d)\n",
					report.SanitizeTerminal(r.Host.Address), r.Host.Port, r.Host.Protocol, r.TLS.FormatTLSSummary(), r.ConnsUsed)
			} else if r.SSH != nil {
				fmt.Fprintf(stdout, "%s:%d [ssh] verdict=%s banner=%s (conns=%d)\n",
					report.SanitizeTerminal(r.Host.Address), r.Host.Port, r.SSH.Verdict, report.SanitizeTerminal(r.SSH.Banner), r.ConnsUsed)
			} else if r.STARTTLS != nil && r.STARTTLS.Cleartext {
				fmt.Fprintf(stdout, "%s:%d [%s] NET-CLEARTEXT (%s)\n",
					report.SanitizeTerminal(r.Host.Address), r.Host.Port, r.Host.Protocol, report.SanitizeTerminal(r.STARTTLS.Detail))
			}
		}
	}
	if incomplete {
		return ExitIncomplete
	}
	return ExitOK
}

// probeCommand is the probe command line for exactly this host. A confirmation is
// bound to protocol and SNI, so a shorter command would confirm something else.
func probeCommand(g globalOpts, h model.Host) string {
	cmd := "lockshift probe --host " + shellQuote(net.JoinHostPort(h.Address, strconv.Itoa(h.Port)))
	switch p := strings.ToLower(h.Protocol); {
	case p == "" || p == "tls":
	case probe.IsSTARTTLSProtocol(p):
		cmd += " --starttls " + shellQuote(p)
	default:
		cmd += " --protocol " + shellQuote(p)
	}
	if h.SNI != "" {
		cmd += " --sni " + shellQuote(h.SNI)
	}
	return report.SanitizeTerminal(cmd + workspaceFlag(g))
}

// isInternalIP covers the addresses --allow-private is meant for. Other special
// ranges (link-local, cloud metadata) are never suggested.
func isInternalIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate()
}

func confirmCommand(g globalOpts, h model.Host) string {
	cmd := probeCommand(g, h) + " --confirm"
	if ip, err := netip.ParseAddr(h.Address); err == nil && isInternalIP(ip) {
		cmd += " --allow-private"
	}
	return cmd
}

func confirmationKey(e model.LocalConfirmation) string {
	return fmt.Sprintf("%s|%d|%s|%s", e.Address, e.Port, e.Protocol, e.SNI)
}

func cmdImport(g globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	formatFlag := fs.String("format", "", "import format: cdx|cdx-xml|sarif|aws-kms|k8s|vault|keytool|csv|nmap")
	if code, stop := parseFlags(fs, args, 2, g.lang, stdout, stderr); stop {
		return code
	}
	var format, path string
	if *formatFlag != "" {
		format = strings.ToLower(*formatFlag)
		if fs.NArg() != 1 {
			fmt.Fprintln(stderr, "error: usage: lockshift import --format <format> <path>")
			return ExitUsage
		}
		path = fs.Arg(0)
	} else {
		if fs.NArg() != 2 {
			fmt.Fprintln(stderr, "error: usage: lockshift import <format> <path>")
			return ExitUsage
		}
		format = strings.ToLower(fs.Arg(0))
		path = fs.Arg(1)
	}

	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		fmt.Fprintf(stderr, "error: open %s: %v\n", report.SanitizeTerminal(path), err)
		return ExitUsage
	}
	defer func() { _ = f.Close() }()
	const maxImport = 256 << 20

	var res imports.Result
	switch format {
	case "cdx", "cyclonedx":
		res, err = imports.ImportCycloneDX(io.LimitReader(f, maxImport), false)
	case "cdx-xml", "cyclonedx-xml":
		res, err = imports.ImportCycloneDX(io.LimitReader(f, maxImport), true)
	case "k8s":
		res, err = imports.ImportK8sSecrets(io.LimitReader(f, maxImport))
	case "sarif":
		data, rerr := io.ReadAll(io.LimitReader(f, maxImport))
		if rerr != nil {
			err = rerr
			break
		}
		res, err = imports.ImportSARIF(data)
	case "aws-kms":
		data, rerr := io.ReadAll(io.LimitReader(f, maxImport))
		if rerr != nil {
			err = rerr
			break
		}
		res, err = imports.ImportAWSKMS(data)
	case "vault":
		data, rerr := io.ReadAll(io.LimitReader(f, maxImport))
		if rerr != nil {
			err = rerr
			break
		}
		res, err = imports.ImportVaultTransit(data)
	case "keytool":
		data, rerr := io.ReadAll(io.LimitReader(f, maxImport))
		if rerr != nil {
			err = rerr
			break
		}
		res = imports.ImportKeytool(data)
	case "csv":
		data, rerr := io.ReadAll(io.LimitReader(f, maxImport))
		if rerr != nil {
			err = rerr
			break
		}
		res, err = imports.ImportCSV(data)
	case "nmap":
		nres, nerr := scan.ImportNmapXML(io.LimitReader(f, scan.DefaultNmapMaxBytes+1), scan.NmapOptions{System: g.system})
		if nerr != nil {
			err = nerr
			break
		}
		res = nres.ToImportResult()
	default:
		if format == "spdx" {
			fmt.Fprintln(stderr, "error: SPDX import is not available in this version; export the BOM as CycloneDX and use --format cdx")
			return ExitUsage
		}
		fmt.Fprintf(stderr, "error: unsupported import format %q (expected cdx|cdx-xml|sarif|aws-kms|k8s|vault|keytool|csv|nmap)\n", report.SanitizeTerminal(format))
		return ExitUsage
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: import %s: %s\n", format, report.SanitizeTerminal(err.Error()))
		return ExitUsage
	}

	root, _ := resolveWorkspaceRoot(g)
	nowStr := g.clock().UTC().Format(time.RFC3339)
	sys := g.system
	if sys == "" {
		sys = "default"
	}
	var assets []model.Asset
	for i, fd := range res.Findings {
		kind := model.Kind(fd.Kind)
		if !kind.Valid() {
			kind = model.KindLibrary
		}
		role := model.Role(fd.Role)
		if !role.Valid() {
			role = model.RoleUnknown
		}
		use := model.Use(fd.Use)
		if !use.Valid() {
			use = model.UseUnknown
		}
		canon := fmt.Sprintf("imp:%s:%s#%d", format, fd.Location, i)
		loc := model.Locator{Canonical: canon, File: fd.Location, Line: fd.Line}
		var bitsPtr *int
		if fd.Bits > 0 {
			b := fd.Bits
			bitsPtr = &b
		}
		var curvePtr *string
		if fd.Curve != "" {
			c := fd.Curve
			curvePtr = &c
		}
		var oidPtr *string
		if fd.OID != "" {
			o := fd.OID
			oidPtr = &o
		}
		q := model.QuantumUnknown
		if fd.PQC {
			q = model.QuantumPQC
		} else if fd.Family == "RSA" || fd.Family == "ECDSA" || fd.Family == "ECDH" || fd.Family == "EdDSA" || fd.Family == "XDH" {
			q = model.QuantumBroken
		}
		assets = append(assets, model.Asset{
			ID:        model.ComputeAssetID(string(kind), sys, canon, fd.Family, string(role)),
			System:    sys,
			Kind:      kind,
			Use:       use,
			Role:      role,
			Scope:     model.ScopeProd,
			Algorithm: model.Algorithm{Family: fd.Family, Name: fd.Name, Bits: bitsPtr, Curve: curvePtr, OID: oidPtr, Params: "resolved"},
			Quantum:   q,
			Classical: model.ClassicalOK,
			Posture:   model.PostureNA,
			Diversity: model.DiversityUnknown,
			Locator:   loc,
			Sources: []model.SourceRecord{{
				Source:     model.SourceImport,
				RuleID:     fd.RuleID,
				Locator:    &loc,
				Tool:       fd.Tool,
				Version:    fd.Version,
				Evidence:   fd.Note,
				Confidence: model.ConfidenceMedium,
			}},
			Confidence: model.ConfidenceMedium,
			FirstSeen:  nowStr,
			LastSeen:   nowStr,
			State:      model.StateOpen,
		})
	}

	invPath := filepath.Join(root, ".lockshift", "inventory.json")
	db, _ := kb.Default()
	inv, lerr := model.LoadInventory(invPath)
	if lerr != nil && !os.IsNotExist(lerr) {
		fmt.Fprintf(stderr, "error: %s cannot be read, so it was left unchanged and nothing was imported: %s (run lockshift scan to rebuild it)\n",
			report.SanitizeTerminal(invPath), report.SanitizeTerminal(lerr.Error()))
		return ExitUsage
	}
	if lerr != nil {
		inv = &model.Inventory{
			SchemaVersion: model.SchemaVersion,
			WorkspaceID:   workspaceIDFromRoot(root),
			GeneratedAt:   nowStr,
			ToolVersion:   toolVersion,
			KBDate:        db.FreshnessCheck(g.clock()).CheckedDate,
		}
	}
	inv.Assets = mergeAssetsByID(inv.Assets, assets)
	inv.Coverage.AssetsFound = len(inv.Assets)
	_ = os.MkdirAll(filepath.Join(root, ".lockshift"), 0o755)
	if err := model.SaveInventory(invPath, inv); err != nil {
		fmt.Fprintf(stderr, "error: save inventory: %v\n", err)
		return ExitUsage
	}

	if g.jsonOut {
		return writeJSON(stdout, stderr, map[string]any{
			"format":                 format,
			"imported":               len(assets),
			"secrets_dropped_unread": res.DroppedCount,
			"ignored":                res.IgnoredCount,
			"inventory":              invPath,
		})
	}
	msg := "Imported %d asset(s) from %s (secrets_dropped_unread=%d, ignored=%d)\n"
	if g.lang == "tr" {
		msg = "%d varlık içe aktarıldı (biçim=%s, okunmadan atılan gizli alan=%d, yok sayılan=%d)\n"
	}
	fmt.Fprintf(stdout, msg, len(assets), format, res.DroppedCount, res.IgnoredCount)
	return ExitOK
}

func cmdMap(g globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("map", flag.ContinueOnError)
	notCovered := fs.Bool("not-covered", false, "show coverage gaps only")
	filterExpr := fs.String("filter", "", "filter expression k=v (e.g. classical=broken)")
	groupBy := fs.String("group-by", "", "group by one field: system|kind|state|family|use|quantum|classical")
	format := fs.String("format", "table", "output format: table|json")
	conflicts := fs.Bool("conflicts", false, "show posture conflicts only")
	if code, stop := parseFlags(fs, args, 0, g.lang, stdout, stderr); stop {
		return code
	}
	// A mistyped filter or field must not quietly show everything (or the wrong grouping).
	if *format != "table" && *format != "json" {
		fmt.Fprintf(stderr, "error: unsupported --format %q (expected table|json)\n", report.SanitizeTerminal(*format))
		return ExitUsage
	}
	if *filterExpr != "" {
		k, _, ok := strings.Cut(*filterExpr, "=")
		if k = strings.ToLower(strings.TrimSpace(k)); !ok || !containsString(mapFilterFields, k) {
			fmt.Fprintf(stderr, "error: invalid --filter %q (expected <field>=<value> with field %s)\n",
				report.SanitizeTerminal(*filterExpr), strings.Join(mapFilterFields, "|"))
			return ExitUsage
		}
	}
	if *groupBy != "" && !containsString(mapGroupFields, strings.ToLower(*groupBy)) {
		fmt.Fprintf(stderr, "error: unsupported --group-by %q (expected %s)\n", report.SanitizeTerminal(*groupBy), strings.Join(mapGroupFields, "|"))
		return ExitUsage
	}

	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}
	inv, err := model.LoadInventory(filepath.Join(root, ".lockshift", "inventory.json"))
	if err != nil {
		fmt.Fprintf(stderr, "error: load inventory: %v (run lockshift scan first)\n", err)
		return ExitUsage
	}

	if *notCovered {
		if g.jsonOut || *format == "json" {
			return writeJSON(stdout, stderr, inv.Coverage)
		}
		tr := g.lang == "tr"
		head, notLooked, skipped := "Coverage complete: %v (files_parsed=%d, hosts_probed=%d)\n", "not looked at", "skipped"
		if tr {
			head, notLooked, skipped = "Kapsam tam: %v (ayrıştırılan dosya=%d, yoklanan sunucu=%d)\n", "bakılmadı", "atlandı"
		}
		fmt.Fprintf(stdout, head, inv.Coverage.Complete, inv.Coverage.FilesParsed, inv.Coverage.HostsProbed)
		for _, n := range inv.Coverage.NotLookedAt {
			fmt.Fprintf(stdout, "  %s: %s\n", notLooked, report.SanitizeTerminal(term(n, tr)))
		}
		for _, sk := range inv.Coverage.Skipped {
			fmt.Fprintf(stdout, "  %s [%s]: %s\n", skipped, term(string(sk.Why), tr), report.SanitizeTerminal(sk.Path))
		}
		return ExitOK
	}

	noteUnknownSystems(g, inv, stderr)
	systems := splitCSV(g.system)
	filtered := make([]model.Asset, 0, len(inv.Assets))
	for _, a := range inv.Assets {
		if !inScope(g, a) {
			continue
		}
		if len(systems) > 0 && !containsString(systems, a.System) {
			continue
		}
		if *conflicts && (a.Conflict == nil || *a.Conflict == "") {
			continue
		}
		if *filterExpr != "" && !matchesFilter(a, *filterExpr) {
			continue
		}
		filtered = append(filtered, a)
	}

	if g.jsonOut || *format == "json" {
		return writeJSON(stdout, stderr, filtered)
	}
	noteIncompleteInventory(inv, g.lang, stderr)

	if *groupBy != "" {
		groups := make(map[string]int)
		for _, a := range filtered {
			k := groupKey(a, *groupBy)
			groups[k]++
		}
		keys := make([]string, 0, len(groups))
		for k := range groups {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(stdout, "%-24s %d\n", report.SanitizeTerminal(k), groups[k])
		}
		return ExitOK
	}

	if len(filtered) == 0 {
		msg := "0 findings in current view. Coverage: %d parsed, %d not looked at.\n"
		if g.lang == "tr" {
			msg = "Bu görünümde 0 bulgu. Kapsam: %d dosya ayrıştırıldı, %d alana bakılmadı.\n"
		}
		fmt.Fprintf(stdout, msg,
			inv.Coverage.FilesParsed, len(inv.Coverage.NotLookedAt))
		return ExitOK
	}
	for _, a := range filtered {
		fmt.Fprintf(stdout, "%s  %-14s %-16s q=%-8s c=%-7s p=%-16s %s\n",
			a.ID, a.Kind, report.SanitizeTerminal(a.Algorithm.Family), a.Quantum, a.Classical, a.Posture, report.SanitizeTerminal(a.Locator.Canonical))
	}
	return ExitOK
}

var (
	mapFilterFields = []string{"classical", "quantum", "kind", "use", "state", "scope", "posture", "system", "family"}
	mapGroupFields  = []string{"system", "kind", "state", "family", "use", "quantum", "classical"}
)

func matchesFilter(a model.Asset, expr string) bool {
	parts := strings.SplitN(expr, "=", 2)
	if len(parts) != 2 {
		return true
	}
	k, v := strings.ToLower(strings.TrimSpace(parts[0])), strings.ToLower(strings.TrimSpace(parts[1]))
	switch k {
	case "classical":
		return strings.ToLower(string(a.Classical)) == v
	case "quantum":
		return strings.ToLower(string(a.Quantum)) == v
	case "kind":
		return strings.ToLower(string(a.Kind)) == v
	case "use":
		return strings.ToLower(string(a.Use)) == v
	case "state":
		return strings.ToLower(string(a.State)) == v
	case "scope":
		return strings.ToLower(string(a.Scope)) == v
	case "posture":
		return strings.ToLower(string(a.Posture)) == v
	case "system":
		return strings.ToLower(a.System) == v
	case "family":
		return strings.ToLower(a.Algorithm.Family) == v
	default:
		return true
	}
}

func groupKey(a model.Asset, field string) string {
	switch strings.ToLower(field) {
	case "system":
		return a.System
	case "kind":
		return string(a.Kind)
	case "state":
		return string(a.State)
	case "family":
		return a.Algorithm.Family
	case "use":
		return string(a.Use)
	case "quantum":
		return string(a.Quantum)
	case "classical":
		return string(a.Classical)
	default:
		return a.System
	}
}

func cmdReport(g globalOpts, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	repType := fs.String("type", "cbom", "report type: cbom|sarif")
	cbomVer := fs.String("cbom-version", "1.6", "CycloneDX version: 1.6|1.7")
	cbomExt := fs.Bool("cbom-extensions", true, "include lockshift:* properties in CBOM")
	cbomStrict := fs.Bool("cbom-strict", false, "strict CycloneDX without lockshift:* properties (writes companion coverage JSON)")
	outPath := fs.String("out", "", "output file path (stdout if empty)")
	if code, stop := parseFlags(fs, args, 0, g.lang, stdout, stderr); stop {
		return code
	}

	root, err := resolveWorkspaceRoot(g)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}
	inv, err := model.LoadInventory(filepath.Join(root, ".lockshift", "inventory.json"))
	if err != nil {
		fmt.Fprintf(stderr, "error: load inventory: %v\n", err)
		return ExitUsage
	}

	var data []byte
	var companion []byte
	switch strings.ToLower(*repType) {
	case "cbom":
		res, cerr := report.ExportCBOM(inv, report.CBOMOptions{
			Version:     report.CBOMVersion(*cbomVer),
			Extensions:  *cbomExt && !*cbomStrict,
			Strict:      *cbomStrict,
			ToolVersion: toolVersion,
		})
		if cerr != nil {
			fmt.Fprintf(stderr, "error: export cbom: %v\n", cerr)
			return ExitUsage
		}
		data = res.CBOMJSON
		companion = res.CompanionCoverage
	case "sarif":
		var serr error
		data, serr = report.ExportSARIF(inv, toolVersion)
		if serr != nil {
			fmt.Fprintf(stderr, "error: export sarif: %v\n", serr)
			return ExitUsage
		}
	default:
		fmt.Fprintf(stderr, "error: unsupported --type %q (Stage 1 supports cbom|sarif)\n", *repType)
		return ExitUsage
	}

	if *outPath == "" {
		_, _ = stdout.Write(data)
		return ExitOK
	}
	if err := writeFileAtomicNoFollow(*outPath, data, 0o644); err != nil {
		fmt.Fprintf(stderr, "error: write %s: %v\n", report.SanitizeTerminal(*outPath), err)
		return ExitUsage
	}
	if len(companion) > 0 {
		compPath := *outPath + ".coverage.json"
		if err := writeFileAtomicNoFollow(compPath, companion, 0o644); err != nil {
			fmt.Fprintf(stderr, "error: write %s: %v\n", report.SanitizeTerminal(compPath), err)
			return ExitUsage
		}
		fmt.Fprintf(stderr, "warning: --cbom-strict stripped lockshift:* properties; companion coverage written to %s\n", report.SanitizeTerminal(compPath))
	}
	fmt.Fprintf(stdout, "Wrote %s report to %s (%d bytes)\n", *repType, report.SanitizeTerminal(*outPath), len(data))
	return ExitOK
}

func mergeAssetsByID(existing, incoming []model.Asset) []model.Asset {
	byID := make(map[string]model.Asset, len(existing)+len(incoming))
	for _, a := range existing {
		byID[a.ID] = a
	}
	for _, a := range incoming {
		byID[a.ID] = a
	}
	out := make([]model.Asset, 0, len(byID))
	for _, a := range byID {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "error: json marshal: %v\n", err)
		return ExitUsage
	}
	_, _ = stdout.Write(append(b, '\n'))
	return ExitOK
}

func writeFileAtomicNoFollow(path string, data []byte, perm os.FileMode) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(abs)
	base := filepath.Base(abs)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if lst, err := root.Lstat(base); err == nil && lst.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to overwrite symlink %s", abs)
	}
	tmp := fmt.Sprintf(".%s.tmp.%d", base, os.Getpid())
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
