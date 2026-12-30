package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/report"
)

// commandDoc is the one place that names a command, its arguments and what it does.
type commandDoc struct {
	name string
	args string
	en   string
	tr   string
}

var commandDocs = []commandDoc{
	{"version", "", "Print version, rules, KB freshness, and build info", "Sürüm, kural ve bilgi tabanı güncelliğini yazdırır"},
	{"doctor", "", "Check local capabilities (no network calls)", "Yerel ortamı denetler (ağ çağrısı yapmaz)"},
	{"init", "", "Create or update .lockshift/workspace.yaml", ".lockshift/workspace.yaml dosyasını oluşturur veya günceller"},
	{"scan", "[path]", "Scan repository statically (no network, no execution)", "Depoyu durağan olarak tarar (ağ yok, kod çalıştırma yok)"},
	{"probe", "", "Probe locally confirmed live TLS/STARTTLS/SSH hosts", "Yerelde onaylanmış canlı TLS/STARTTLS/SSH sunucularını yoklar"},
	{"import", "[<format>] <file>", "Import external BOM/SARIF/KMS/K8s/Vault/keytool/CSV/Nmap XML data", "Dış BOM/SARIF/KMS/K8s/Vault/keytool/CSV/Nmap XML verisini içe aktarır"},
	{"pcap", "<file.pcap>", "Analyze offline libpcap TLS/SSH handshakes (no decryption, no live capture)", "Çevrimdışı libpcap TLS/SSH el sıkışmalarını çözümler (şifre çözme yok, canlı yakalama yok)"},
	{"map", "", "Inspect inventory, coverage gaps, filters, and conflicts", "Envanteri, kapsam boşluklarını ve çelişkileri gösterir"},
	{"risk", "", "Evaluate and rank risks with separate Mosca clocks", "Riskleri ayrı Mosca saatleriyle değerlendirir ve sıralar"},
	{"plan", "", "Generate dependency-ordered migration waves (preserves YAML edits)", "Bağımlılık sıralı geçiş dalgalarını üretir (YAML düzenlemelerini korur)"},
	{"rehearse", "[<step-id>]", "Test TLS/config changes locally on loopback with size budgets", "TLS/yapılandırma değişikliğini yerel döngüde boyut bütçeleriyle prova eder"},
	{"fix", "<step-id>", "Draft forward.patch, back.patch, and README.md for a plan step", "Bir plan adımı için forward.patch, back.patch ve README.md taslağı yazar"},
	{"apply", "<step-id>", "Apply a drafted patch safely on a clean git tree", "Taslak yamayı temiz bir git ağacına güvenle uygular"},
	{"back", "<step-id>", "Roll back or recover a patched step (rehearse/recover/resume)", "Yamalanmış adımı geri alır veya kurtarır (rehearse/recover/resume)"},
	{"prove", "<step-id>", "Re-scan and re-probe confirmed endpoints to verify pre/post state", "Önce/sonra durumunu yeniden tarama ve yoklamayla doğrular"},
	{"explain", "<id>", "Explain any rule ID, recipe ID, algorithm, profile, or term", "Kural, tarif, algoritma, profil veya terimi açıklar"},
	{"report", "", "Export management, assessor, status, CBOM, SARIF, CSV, OpenVEX, Prom, or agent rules", "Yönetim, değerlendirme, durum, CBOM, SARIF, CSV, OpenVEX, Prom veya agent kuralları üretir"},
	{"diff", "<old.json> <new.json>", "Compare two inventory or probe snapshots for regressions", "İki envanter veya yoklama anlık görüntüsünü gerilemelere karşı karşılaştırır"},
	{"drift", "--config <f> --probe <p>", "Compare intended TLS config against a live probe result", "Hedeflenen TLS yapılandırmasını canlı yoklama sonucuyla karşılaştırır"},
	{"nginx-stats", "<access.log>", "Aggregate hybrid vs classical TLS share from NGINX logs (PII-free)", "NGINX günlüklerinden hibrit ve klasik TLS oranını toplar (kişisel verisiz)"},
	{"vendor", "[list|draft|add|record|overdue]", "List, draft, add, check overdue, or record vendor PQC answers", "Tedarikçi PQC yanıtlarını listeler, ekler, kaydeder; gecikenleri gösterir"},
	{"evidence", "[verify|log|head|keygen|sign|merge]", "Inspect, sign, keygen, verify, or merge append-only evidence log", "Yalnızca eklenebilen kanıt günlüğünü inceler, imzalar, doğrular, birleştirir"},
	{"ci", "", "Run CI gate checks against baseline", "CI kapı denetimini taban çizgisine göre çalıştırır"},
	{"serve", "", "Start hardened loopback-only local dashboard (127.0.0.1)", "Yalnızca 127.0.0.1 üzerinde yerel paneli başlatır"},
	{"mcp", "", "Run zero-dependency stdio MCP server (no apply --yes exposed)", "Sıfır bağımlılıklı stdio MCP sunucusunu çalıştırır (apply --yes kapalıdır)"},
	{"agent", "", "Print the machine-readable agent contract and JSON shapes", "Makine okunur agent sözleşmesini ve JSON şekillerini yazdırır"},
}

// subcommandArgs names the positional arguments of subcommands for their help.
var subcommandArgs = map[string]string{
	"vendor draft":   "<vendor-id>",
	"vendor add":     "<vendor-id>",
	"vendor record":  "<vendor-id>",
	"evidence merge": "<ours> <theirs>",
}

func commandDocFor(name string) (commandDoc, bool) {
	for _, c := range commandDocs {
		if c.name == name {
			return c, true
		}
	}
	return commandDoc{}, false
}

func printUsage(w io.Writer, lang string) {
	tr := lang == "tr"
	if tr {
		fmt.Fprintln(w, `Kullanım: lockshift [genel bayraklar] [komut] [komut bayrakları]

Komut vermeden çalıştırılan lockshift yönlendirmeli kurulumu başlatır (tarama + en çok 3 soru).

Komutlar:`)
	} else {
		fmt.Fprintln(w, `Usage: lockshift [global flags] [command] [command flags]

Running lockshift with no command starts guided onboarding (scan + max 3 questions).

Commands:`)
	}
	for _, c := range commandDocs {
		desc := c.en
		if tr {
			desc = c.tr
		}
		fmt.Fprintf(w, "  %-9s %s\n", c.name, desc)
	}
	if tr {
		fmt.Fprintln(w, `
Genel bayraklar (komuttan önce veya sonra yazılabilir):
  --lang <en|tr>          çıktı dili (varsayılan: LC_ALL / LC_MESSAGES / LANG)
  --workspace <dizin>     çalışma alanı kökü (varsayılan: git deposu içinde en yakın .lockshift/)
  --system <id[,id]>      sisteme göre süz
  --scope <prod|all|...>  kapsam süzgeci (varsayılan prod)
  --profile <id[,id]>     planlama profili
  --as-of <YYYY-MM-DD>    değerlendirme tarihi
  --json                  stdout'a JSON yaz
  --quiet, --verbose, --no-color, --ignore-xdg
  --non-interactive       (yalnızca komutsuz lockshift) soru sormadan varsayılanları kullan

Bir komutun bayrakları için: lockshift <komut> --help
Agentlar için makine okunur komut ve JSON şekilleri: lockshift --json agent
Çıkış kodları: 0 tamam | 1 bulgu/kapı | 2 kullanım/yapılandırma | 3 eksik tarama/yoklama`)
		return
	}
	fmt.Fprintln(w, `
Global flags (before or after the command):
  --lang <en|tr>          output language (default: LC_ALL / LC_MESSAGES / LANG)
  --workspace <dir>       workspace root (default: nearest .lockshift/ inside this git repository)
  --system <id[,id]>      filter by system
  --scope <prod|all|...>  scope filter (default prod)
  --profile <id[,id]>     planning profile
  --as-of <YYYY-MM-DD>    evaluation date
  --json                  write JSON to stdout
  --quiet, --verbose, --no-color, --ignore-xdg
  --non-interactive       (lockshift without a command) accept defaults, ask nothing

Flags of one command: lockshift <command> --help
Exit codes: 0 ok | 1 findings/gate | 2 usage/config | 3 incomplete scan/probe`)
}

// printCommandHelp writes the help of one command. fs may be nil.
func printCommandHelp(w io.Writer, fs *flag.FlagSet, lang string) {
	tr := lang == "tr"
	usage, flags := "Usage", "Flags"
	if tr {
		usage, flags = "Kullanım", "Bayraklar"
	}
	name := fs.Name()
	line := "lockshift"
	if name != "lockshift" {
		line += " " + name
	}
	doc, ok := commandDocFor(name)
	if ok && doc.args != "" {
		line += " " + doc.args
	} else if a := subcommandArgs[name]; a != "" {
		line += " " + a
	}
	n := 0
	fs.VisitAll(func(*flag.Flag) { n++ })
	if n > 0 {
		line += " [flags]"
	}
	fmt.Fprintf(w, "%s: %s\n", usage, line)
	if ok {
		desc := doc.en
		if tr {
			desc = doc.tr
		}
		fmt.Fprintf(w, "\n%s\n", desc)
	}
	if n > 0 {
		fmt.Fprintf(w, "\n%s:\n", flags)
		fs.VisitAll(func(f *flag.Flag) {
			arg, help := flag.UnquoteUsage(f)
			left := "--" + f.Name
			if arg != "" {
				left += " <" + arg + ">"
			}
			def := ""
			if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0" {
				def = fmt.Sprintf(" (default %s)", f.DefValue)
			}
			fmt.Fprintf(w, "  %-26s %s%s\n", left, help, def)
		})
	}
	if tr {
		fmt.Fprintln(w, "\nGenel bayraklar: lockshift --help")
	} else {
		fmt.Fprintln(w, "\nGlobal flags: lockshift --help")
	}
}

// parseFlags parses args so that flags work before and after positional
// arguments; the positional ones are then in fs.Args(). maxPos limits how many
// are accepted (-1: no limit). When stop is true the caller returns code: help
// was printed to stdout (0) or the usage error was explained on stderr (2).
func parseFlags(fs *flag.FlagSet, args []string, maxPos int, lang string, stdout, stderr io.Writer) (code int, stop bool) {
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	var pos []string
	for rest := args; len(rest) > 0; {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				printCommandHelp(stdout, fs, lang)
				return ExitOK, true
			}
			flagError(fs, err, lang, stderr)
			return ExitUsage, true
		}
		if fs.NArg() == 0 {
			break
		}
		// Everything after an explicit "--" is positional.
		if i := len(rest) - fs.NArg() - 1; i >= 0 && rest[i] == "--" {
			pos = append(pos, fs.Args()...)
			break
		}
		pos = append(pos, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if maxPos >= 0 && len(pos) > maxPos {
		extra := report.SanitizeTerminal(pos[maxPos])
		if lang == "tr" {
			fmt.Fprintf(stderr, "error: beklenmeyen argüman %q. Yardım: lockshift %s --help\n", extra, fs.Name())
		} else {
			fmt.Fprintf(stderr, "error: unexpected argument %q. See: lockshift %s --help\n", extra, fs.Name())
		}
		return ExitUsage, true
	}
	// Leave the collected positional arguments in fs.Args().
	_ = fs.Parse(append([]string{"--"}, pos...))
	return ExitOK, false
}

func flagError(fs *flag.FlagSet, err error, lang string, stderr io.Writer) {
	msg := err.Error()
	name := strings.TrimSpace("lockshift " + strings.TrimPrefix(fs.Name(), "lockshift"))
	if bad, ok := strings.CutPrefix(msg, "flag provided but not defined: -"); ok {
		bad = strings.TrimLeft(bad, "-")
		var known []string
		fs.VisitAll(func(f *flag.Flag) { known = append(known, f.Name) })
		hint := ""
		if near := closestName(bad, known); near != "" {
			if lang == "tr" {
				hint = fmt.Sprintf(" (--%s mi demek istediniz?)", near)
			} else {
				hint = fmt.Sprintf(" (did you mean --%s?)", near)
			}
		}
		if lang == "tr" {
			msg = fmt.Sprintf("bilinmeyen bayrak --%s%s", bad, hint)
		} else {
			msg = fmt.Sprintf("unknown flag --%s%s", bad, hint)
		}
	}
	see := "See"
	if lang == "tr" {
		see = "Yardım"
	}
	fmt.Fprintf(stderr, "error: %s. %s: %s --help\n", report.SanitizeTerminal(msg), see, name)
}

// closestName returns the known name within two edits of s, or "".
func closestName(s string, known []string) string {
	best, bestD := "", 3
	sort.Strings(known)
	for _, k := range known {
		if d := editDistance(strings.ToLower(s), k); d < bestD && d < len(k) {
			best, bestD = k, d
		}
	}
	return best
}

func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur := make([]int, len(rb)+1)
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(rb)]
}

// langFromEnv follows the usual locale precedence; anything but Turkish is English.
func langFromEnv() string {
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		v := strings.ToLower(strings.TrimSpace(os.Getenv(k)))
		if v == "" {
			continue
		}
		if v == "tr" || strings.HasPrefix(v, "tr_") || strings.HasPrefix(v, "tr-") || strings.HasPrefix(v, "tr.") {
			return "tr"
		}
		return "en"
	}
	return "en"
}

// discoverWorkspace returns the nearest directory from dir upwards that holds a
// Lockshift workspace, without ever leaving the git repository dir belongs to.
// Without such a workspace it returns dir itself.
func discoverWorkspace(dir string) string {
	found := ""
	for d := dir; ; {
		if found == "" {
			for _, f := range []string{"workspace.yaml", "inventory.json"} {
				if _, err := os.Lstat(filepath.Join(d, ".lockshift", f)); err == nil {
					found = d
					break
				}
			}
		}
		if found == dir {
			return dir
		}
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			if found != "" {
				return found
			}
			return dir
		}
		parent := filepath.Dir(d)
		if parent == d {
			return dir
		}
		d = parent
	}
}

// outsideScan reports whether an asset came from `lockshift import` or a live probe,
// so a scan of the repository's files says nothing about it. Import files that
// the scan itself reads inside the repository carry a repo id.
func outsideScan(a model.Asset) bool {
	c := a.Locator.Canonical
	return strings.HasPrefix(c, "net:") || (strings.HasPrefix(c, "imp:") && a.RepoID == "")
}

// keepImportedAndProbed copies assets that a file scan cannot see (from
// `lockshift import` and `lockshift probe`) out of the previous inventory into the
// new one. Without it every new scan silently forgot them.
func keepImportedAndProbed(invPath string, inv *model.Inventory) int {
	prev, err := model.LoadInventory(invPath)
	if err != nil {
		return 0
	}
	have := make(map[string]bool, len(inv.Assets))
	for _, a := range inv.Assets {
		have[a.ID] = true
	}
	var kept []model.Asset
	for _, a := range prev.Assets {
		if outsideScan(a) && !have[a.ID] {
			kept = append(kept, a)
		}
	}
	if len(kept) > 0 {
		inv.Assets = mergeAssetsByID(inv.Assets, kept)
		inv.Coverage.AssetsFound = len(inv.Assets)
		inv.Coverage.NotLookedAt = append(inv.Coverage.NotLookedAt,
			fmt.Sprintf("%d asset(s) from an earlier import or probe: kept, not checked again by this scan", len(kept)))
	}
	return len(kept)
}

// inScope applies --scope to one asset.
func inScope(g globalOpts, a model.Asset) bool {
	return g.scope == "all" || a.Scope == model.Scope(g.scope)
}

// incompleteSkip lists the reasons that make a scan incomplete (spec/06 §13).
func incompleteSkip(why model.SkipReason) bool {
	switch why {
	case model.SkipParseError, model.SkipTimeout, model.SkipInternalError, model.SkipUnreadable:
		return true
	}
	return false
}

func hasUnreadFiles(c model.CoverageRecord) bool {
	for _, s := range c.Skipped {
		if incompleteSkip(s.Why) {
			return true
		}
	}
	return false
}

// printIncomplete says why a scan is incomplete, which files it could not read
// and what to do about it.
func printIncomplete(w io.Writer, c model.CoverageRecord, tr bool) {
	reason := "incomplete coverage"
	if c.IncompleteReason != nil {
		reason = *c.IncompleteReason
	}
	reason = term(reason, tr)
	if tr {
		fmt.Fprintf(w, "eksik tarama: %s (çıkış kodu 3)\n", report.SanitizeTerminal(reason))
	} else {
		fmt.Fprintf(w, "incomplete: %s (exit 3)\n", report.SanitizeTerminal(reason))
	}
	n := 0
	for _, s := range c.Skipped {
		if !incompleteSkip(s.Why) {
			continue
		}
		if n++; n <= 5 {
			detail := ""
			if s.Detail != "" {
				detail = " — " + s.Detail
			}
			fmt.Fprintf(w, "  %s: %s%s\n", term(string(s.Why), tr), report.SanitizeTerminal(s.Path), report.SanitizeTerminal(detail))
		}
	}
	switch {
	case n > 5 && tr:
		fmt.Fprintf(w, "  ... ve %d dosya daha: lockshift map --not-covered\n", n-5)
	case n > 5:
		fmt.Fprintf(w, "  ... and %d more: lockshift map --not-covered\n", n-5)
	case n == 0 && c.FilesParsed == 0 && tr:
		fmt.Fprintln(w, "  Bu dizinde Lockshift'un okuyabildiği dosya yok. Depo kökünde misiniz? Nelerin atlandığı: lockshift map --not-covered")
	case n == 0 && c.FilesParsed == 0:
		fmt.Fprintln(w, "  No file here that Lockshift can read. Are you in the repository root? What was skipped: lockshift map --not-covered")
	}
}

// warnStaleKB prints the 45-day knowledge base notice on stderr.
func warnStaleKB(g globalOpts, stderr io.Writer) {
	db, err := kb.Default()
	if err != nil {
		return
	}
	fresh := db.FreshnessCheck(g.clock())
	if !fresh.Stale {
		return
	}
	if g.lang == "tr" {
		fmt.Fprintf(stderr, "UYARI: bilgi tabanı %s tarihinde denetlendi (%d gün önce, sınır %d gün); tarihleri ve sürüm kapılarını yeniden doğrulayın veya lockshift'u güncelleyin\n",
			fresh.CheckedDate, fresh.AgeDays, fresh.MaxAgeDays)
		return
	}
	fmt.Fprintf(stderr, "WARNING: %s\n", fresh.Warning)
}

// shellQuote returns s in a form that can be pasted into a POSIX shell.
func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-+=:@%,", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// noteIncompleteInventory warns when results rest on a scan that did not see everything.
func noteIncompleteInventory(inv *model.Inventory, lang string, stderr io.Writer) {
	if inv.Coverage.Complete {
		return
	}
	if lang == "tr" {
		fmt.Fprintln(stderr, "note: kayıtlı tarama eksik, bu yüzden bu sonuçlar da eksik olabilir. Neler görülmedi: lockshift map --not-covered")
		return
	}
	fmt.Fprintln(stderr, "note: the saved scan is incomplete, so these results may be too. What was not seen: lockshift map --not-covered")
}

// checkWritableDir reports whether dir, or the nearest existing parent it would
// be created in, can be written. It creates nothing.
func checkWritableDir(dir string) error {
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(d); err != nil {
			if os.IsNotExist(err) && filepath.Dir(d) != d {
				continue
			}
			return err
		}
		if err := syscall.Access(d, 0x2); err != nil {
			return fmt.Errorf("%s is not writable (%w), so host confirmations cannot be saved", d, err)
		}
		return nil
	}
}

func homeHint(lang string) string {
	if lang == "tr" {
		return "HOME veya XDG_CONFIG_HOME değişkenini, depo dışında yazabildiğiniz bir dizine ayarlayın."
	}
	return "Set HOME or XDG_CONFIG_HOME to a directory outside the repository that you can write to."
}

var trTerms = map[string]string{
	"HSMs":                           "HSM cihazları",
	"databases' contents":            "veritabanlarının içeriği",
	"running processes":              "çalışan süreçler",
	"in-effect":                      "yürürlükte",
	"upcoming":                       "yaklaşıyor",
	"official":                       "resmî kaynak",
	"secondary":                      "ikincil kaynak",
	"unsupported":                    "desteklenmiyor",
	"too-large":                      "çok büyük",
	"binary":                         "ikili dosya",
	"minified":                       "sıkıştırılmış kod",
	"archive":                        "arşiv",
	"unreadable":                     "okunamadı",
	"excluded":                       "hariç tutuldu",
	"ignored-by-git":                 "git yok sayıyor",
	"parse-error":                    "ayrıştırma hatası",
	"timeout":                        "zaman aşımı",
	"internal-error":                 "iç hata",
	"incomplete coverage":            "kapsam eksik",
	"empty scope: zero files parsed": "boş kapsam: hiç dosya ayrıştırılmadı",
	"file count limit exceeded":      "dosya sayısı sınırı aşıldı",
	"parse-error, timeout, internal-error, or unreadable file encountered": "ayrıştırılamayan, okunamayan veya zaman aşımına uğrayan dosya var",
}

// term returns the Turkish wording of a fixed engine term, or s unchanged.
func term(s string, tr bool) string {
	if tr {
		if t, ok := trTerms[s]; ok {
			return t
		}
	}
	return s
}

// workspaceFlag is what a printed command needs so that it works on the same
// workspace when it is pasted: "" unless --workspace pointed somewhere else.
func workspaceFlag(g globalOpts) string {
	if g.workspace == "" {
		return ""
	}
	abs, err := filepath.Abs(g.workspace)
	if err != nil {
		return ""
	}
	if cwd, err := os.Getwd(); err == nil && discoverWorkspace(cwd) == abs {
		return ""
	}
	return " --workspace " + shellQuote(abs)
}

// pasteable completes a printed command (or several joined with &&) with the
// workspace and with a language the environment would not choose by itself.
func pasteable(g globalOpts, command string) string {
	suffix := workspaceFlag(g)
	if g.lang != langFromEnv() {
		suffix += " --lang " + g.lang
	}
	parts := strings.Split(command, " && ")
	for i, p := range parts {
		add := suffix
		if strings.Contains(p, " --lang ") {
			add = workspaceFlag(g)
		}
		parts[i] = p + add
	}
	return strings.Join(parts, " && ")
}

// noteUnknownSystems warns when --system names a system no asset belongs to: an
// empty result would otherwise look like a clean one.
func noteUnknownSystems(g globalOpts, inv *model.Inventory, stderr io.Writer) {
	known := make(map[string]bool)
	for _, a := range inv.Assets {
		known[a.System] = true
	}
	ids := make([]string, 0, len(known))
	for id := range known {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, s := range splitCSV(g.system) {
		if known[s] {
			continue
		}
		if g.lang == "tr" {
			fmt.Fprintf(stderr, "warning: %q sisteminde hiç varlık yok (envanterdeki sistemler: %s)\n", report.SanitizeTerminal(s), report.SanitizeTerminal(strings.Join(ids, ", ")))
		} else {
			fmt.Fprintf(stderr, "warning: no asset belongs to system %q (systems in the inventory: %s)\n", report.SanitizeTerminal(s), report.SanitizeTerminal(strings.Join(ids, ", ")))
		}
	}
}
