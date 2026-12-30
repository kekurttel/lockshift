package scan

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
	"github.com/kekurttel/lockshift/internal/scan/config"
	"github.com/kekurttel/lockshift/internal/scan/deps"
	"github.com/kekurttel/lockshift/internal/scan/iac"
	"github.com/kekurttel/lockshift/internal/scan/imports"
	"github.com/kekurttel/lockshift/internal/scan/keys"
	"github.com/kekurttel/lockshift/internal/scan/lang"
	"github.com/kekurttel/lockshift/internal/scan/sql"
)

// Options configures a static repository scan (spec/13 §2).
type Options struct {
	Root        string
	WorkspaceID string
	RepoID      string
	System      string
	ToolVersion string
	Excludes    []string
	Scope       string // "prod" | "all"
	OStores     bool
	Timeout     time.Duration
	Limits      Limits
	Workers     int
	Clock       model.Clock
	KB          kb.Database
}

// Scanner implements deterministic, zero-execution, zero-leak static scanning.
type Scanner struct{}

// New returns a new Scanner instance.
func New() *Scanner { return &Scanner{} }

// Scan executes the complete static pipeline on opts.Root and returns a deterministic *model.Inventory.
func (s *Scanner) Scan(ctx context.Context, opts Options) (*model.Inventory, error) {
	if opts.Root == "" {
		return nil, fmt.Errorf("scan root is required")
	}
	if opts.RepoID == "" {
		opts.RepoID = "default"
	}
	if opts.System == "" {
		opts.System = "default"
	}
	if opts.WorkspaceID == "" {
		opts.WorkspaceID = "local"
	}
	if opts.ToolVersion == "" {
		opts.ToolVersion = "0.1.0-dev"
	}
	if opts.Clock == nil {
		opts.Clock = func() time.Time { return time.Now().UTC() }
	}
	if opts.Limits.MaxSourceBytes <= 0 {
		opts.Limits = DefaultLimits()
	}
	if opts.Workers <= 0 {
		opts.Workers = 4
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Minute
	}
	if opts.KB == nil {
		db, err := kb.Default()
		if err != nil {
			return nil, fmt.Errorf("load embedded kb: %w", err)
		}
		opts.KB = db
	}

	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	now := opts.Clock().UTC()
	nowRFC := now.Format(time.RFC3339)
	fresh := opts.KB.FreshnessCheck(now)

	// Load .lockshiftignore and .gitignore safely without executing anything.
	lockshiftIgn := loadIgnoreFile(opts.Root, ".lockshiftignore")
	gitIgn := loadIgnoreFile(opts.Root, ".gitignore")
	var cliExcl *IgnoreMatcher
	if len(opts.Excludes) > 0 {
		cliExcl = NewIgnoreMatcher(opts.Excludes)
	}

	// Read .git tracked files purely in Go (NEVER spawn git, AT-01).
	gitMeta := ReadGitMeta(opts.Root)

	walkRes, root, err := walkRoot(opts.Root, opts.Limits.MaxFiles, lockshiftIgn, gitIgn, cliExcl, gitMeta.Tracked)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	// Pass 1 (serial, fast): gather go.mod metadata and the OpenSSL version of each Dockerfile's image.
	proj := newProjectFacts()
	for _, entry := range walkRes.Entries {
		depType, isDocker := deps.DetectType(entry.RelPath), config.DetectConfigType(entry.RelPath) == "docker"
		if depType != "gomod" && !isDocker {
			continue
		}
		b, err := readRootFile(root, entry.RelPath, opts.Limits.MaxSourceBytes)
		if err != nil {
			continue
		}
		b = decodeText(b)
		if isDocker {
			proj.addDockerfile(entry.RelPath, b)
		} else {
			proj.addGoMod(entry.RelPath, b)
		}
	}

	// Pass 2 (bounded worker pool): scan every discovered file with panic recovery and per-file timeout.
	type fileResult struct {
		area        string
		parsed      bool
		skipWhy     model.SkipReason
		skipDetail  string
		notLookedAt []string
		assets      []model.Asset
	}
	results := make([]fileResult, len(walkRes.Entries))

	jobs := make(chan int, len(walkRes.Entries))
	for i := range walkRes.Entries {
		jobs <- i
	}
	close(jobs)

	workers := opts.Workers
	if workers > len(walkRes.Entries) && len(walkRes.Entries) > 0 {
		workers = len(walkRes.Entries)
	}
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				entry := walkRes.Entries[idx]
				results[idx] = scanOneFile(ctx, root, entry, opts, gitMeta, proj, now, nowRFC)
			}
		}()
	}
	wg.Wait()

	// Aggregate results deterministically in sorted walk order!
	areaMap := make(map[string]*model.AreaCoverage)
	getArea := func(name string) *model.AreaCoverage {
		a, ok := areaMap[name]
		if !ok {
			a = &model.AreaCoverage{Area: name, Skipped: make(map[model.SkipReason]int)}
			areaMap[name] = a
		}
		return a
	}

	var allAssets []model.Asset
	var skipped []model.SkippedFile
	notLookedSet := map[string]bool{
		"running processes":   true,
		"databases' contents": true,
		"HSMs":                true,
	}
	if walkRes.Archives > 0 {
		notLookedSet[fmt.Sprintf("archives: %d", walkRes.Archives)] = true
	}

	hasIncompleteError := false
	for _, sk := range walkRes.Skipped {
		reason := model.SkipReason(sk.SkipWhy)
		skipped = append(skipped, model.SkippedFile{
			Path:   sk.RelPath,
			Why:    reason,
			Detail: sk.SkipDetail,
		})
		aName := areaForPath(sk.RelPath)
		ac := getArea(aName)
		ac.Files++
		ac.Skipped[reason]++
		if sk.Incomplete {
			hasIncompleteError = true
		}
	}

	filesParsed := 0
	for i, fr := range results {
		entry := walkRes.Entries[i]
		ac := getArea(fr.area)
		ac.Files++
		if fr.parsed {
			ac.Parsed++
			filesParsed++
		}
		if fr.skipWhy != "" {
			ac.Skipped[fr.skipWhy]++
			skipped = append(skipped, model.SkippedFile{
				Path:   entry.RelPath,
				Why:    fr.skipWhy,
				Detail: fr.skipDetail,
			})
			switch fr.skipWhy {
			case model.SkipParseError, model.SkipTimeout, model.SkipInternalError, model.SkipUnreadable:
				hasIncompleteError = true
			}
		}
		for _, n := range fr.notLookedAt {
			notLookedSet[n] = true
		}
		allAssets = append(allAssets, fr.assets...)
	}

	// Sort areas, skipped, and not_looked_at deterministically.
	areas := make([]model.AreaCoverage, 0, len(areaMap))
	for _, a := range areaMap {
		areas = append(areas, *a)
	}
	sort.Slice(areas, func(i, j int) bool { return areas[i].Area < areas[j].Area })
	sort.Slice(skipped, func(i, j int) bool {
		if skipped[i].Path != skipped[j].Path {
			return skipped[i].Path < skipped[j].Path
		}
		return skipped[i].Why < skipped[j].Why
	})
	notLooked := make([]string, 0, len(notLookedSet))
	for k := range notLookedSet {
		notLooked = append(notLooked, k)
	}
	sort.Strings(notLooked)

	// Assign ordinal per (file, enclosing_symbol, kind, family, role) deterministically, then resolve ID collisions.
	ordMap := make(map[string]int)
	for i := range allAssets {
		a := &allAssets[i]
		if a.Locator.File != "" && sourceKindNeedsOrd(a.Kind) {
			k := fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s", a.Locator.File, a.Locator.Symbol, a.Kind, a.Algorithm.Family, a.Role)
			ord := ordMap[k]
			ordMap[k] = ord + 1
			a.Locator.Ordinal = ord
			a.Locator.Canonical = model.CodeLocator(opts.RepoID, a.Locator.File, a.Locator.Symbol, ord)
		}
	}
	separateTwins(allAssets)
	resolved := model.ResolveCollisions(allAssets)

	// Count unresolved dimensions.
	var unres model.UnresolvedCounts
	for _, a := range resolved {
		if a.Use == model.UseUnknown {
			unres.Use++
		}
		if strings.HasPrefix(a.Algorithm.Params, "unresolved(") {
			if a.Algorithm.Family == "RSA" || a.Algorithm.Family == "DH" {
				unres.Bits++
			} else if a.Algorithm.Family == "ECDH" || a.Algorithm.Family == "ECDSA" {
				unres.Curve++
			} else {
				unres.Algorithm++
			}
		}
	}

	complete := filesParsed > 0 && !hasIncompleteError && !walkRes.HitFileLimit
	var incompleteReason *string
	if !complete {
		r := "incomplete coverage"
		if filesParsed == 0 {
			r = "empty scope: zero files parsed"
		} else if walkRes.HitFileLimit {
			r = "file count limit exceeded"
		} else if hasIncompleteError {
			r = "parse-error, timeout, internal-error, or unreadable file encountered"
		}
		incompleteReason = &r
	}

	inv := &model.Inventory{
		SchemaVersion: model.SchemaVersion,
		WorkspaceID:   opts.WorkspaceID,
		GeneratedAt:   nowRFC,
		ToolVersion:   opts.ToolVersion,
		RulesVersion:  "2026.12.1",
		KBDate:        fresh.CheckedDate,
		KBStale:       fresh.Stale,
		Assets:        resolved,
		Coverage: model.CoverageRecord{
			Scan:             fmt.Sprintf("scan-%d", now.Unix()),
			Commit:           gitMeta.Commit,
			Dirty:            gitMeta.Dirty,
			FilesSeen:        walkRes.TotalSeen,
			FilesParsed:      filesParsed,
			AssetsFound:      len(resolved),
			IncompleteReason: incompleteReason,
			Areas:            areas,
			Skipped:          skipped,
			Unresolved:       unres,
			NotLookedAt:      notLooked,
			Complete:         complete,
		},
	}
	return inv, nil
}

// separateTwins gives assets with the same identity (two directives in one block, two versions of
// one package) different locators, "~2", "~3", ..., in file order. Without it they would share one
// asset id. The number counts equals only, so other edits to the file do not change it.
func separateTwins(assets []model.Asset) {
	seen := make(map[string]int, len(assets))
	for i := range assets {
		a := &assets[i]
		k := strings.Join([]string{string(a.Kind), a.Locator.Canonical, a.Algorithm.Family, string(a.Role)}, "\x00")
		seen[k]++
		if n := seen[k]; n > 1 {
			a.Locator.Canonical += fmt.Sprintf("~%d", n)
		}
	}
}

// Helper: identify whether a file-level asset needs code ordinal numbering.
func sourceKindNeedsOrd(k model.Kind) bool {
	return k != model.KindLibrary && k != model.KindPrivateKey && k != model.KindCertificate && k != model.KindProtocolConfig
}

func scanOneFile(ctx context.Context, root *os.Root, entry WalkEntry, opts Options, gitMeta GitMeta, proj *projectFacts, now time.Time, nowRFC string) (fr struct {
	area        string
	parsed      bool
	skipWhy     model.SkipReason
	skipDetail  string
	notLookedAt []string
	assets      []model.Asset
}) {
	fr.area = areaForPath(entry.RelPath)

	// Panic recovery per file — never dump stack arguments (AT-10)!
	defer func() {
		if r := recover(); r != nil {
			fr.parsed = false
			fr.skipWhy = model.SkipInternalError
			fr.skipDetail = "parser panic recovered"
			fr.assets = nil
		}
	}()

	if err := ctx.Err(); err != nil {
		fr.skipWhy = model.SkipTimeout
		fr.skipDetail = "scan timeout"
		return fr
	}

	// Enforce per-file size limit by file category (06 §13).
	depType := deps.DetectType(entry.RelPath)
	isKey := isKeyFile(entry.RelPath)
	maxBytes := opts.Limits.MaxSourceBytes
	if depType != "" {
		maxBytes = opts.Limits.MaxLockBytes
	} else if isImportExt(entry.RelPath) {
		maxBytes = opts.Limits.MaxImportBytes
		if entry.Size > opts.Limits.MaxSourceBytes && !looksLikeImport(root, entry.RelPath) {
			maxBytes = opts.Limits.MaxSourceBytes
		}
	}
	if !isKey && entry.Size > maxBytes {
		fr.skipWhy = model.SkipTooLarge
		fr.skipDetail = fmt.Sprintf("%d bytes exceeds %d limit", entry.Size, maxBytes)
		return fr
	}

	// 1. Key / certificate / keystore files (strictly bounded 1 MiB read, zero-leak structural parser!).
	if isKey {
		f, err := root.Open(entry.RelPath)
		if err != nil {
			fr.skipWhy = model.SkipUnreadable
			fr.skipDetail = "cannot open key candidate"
			return fr
		}
		kfs, kerr := keys.ParseFileChecked(f, entry.RelPath, entry.Mode, gitMeta.Tracked[entry.RelPath])
		f.Close()
		fr.area = "keys"
		if kerr != nil {
			fr.parsed = false
			fr.skipWhy = model.SkipParseError
			fr.skipDetail = kerr.Error()
			return fr
		}
		fr.parsed = true
		gitTracked := gitMeta.Tracked[entry.RelPath]
		worldReadable := (entry.Mode & 0o004) != 0
		for _, kf := range kfs {
			fr.assets = append(fr.assets, convertKeyFinding(kf, entry, opts, gitTracked, worldReadable, nowRFC)...)
		}
		return fr
	}

	// Read bounded file contents via os.Root.
	data, err := readRootFile(root, entry.RelPath, maxBytes)
	if err != nil {
		fr.skipWhy = model.SkipUnreadable
		fr.skipDetail = "read failed"
		return fr
	}
	defer clearIfSensitive(entry.RelPath, data)

	// Detect inline embedded private keys inside text files (e.g. .env, config, source fixtures).
	if keys.ContainsPrivatePEMMarker(data) || strings.HasSuffix(strings.ToLower(entry.RelPath), ".env") {
		kfs := keys.ParseBytes(data, entry.RelPath)
		gitTracked := gitMeta.Tracked[entry.RelPath]
		worldReadable := (entry.Mode & 0o004) != 0
		for _, kf := range kfs {
			fr.assets = append(fr.assets, convertKeyFinding(kf, entry, opts, gitTracked, worldReadable, nowRFC)...)
		}
	}

	if IsBinary(data) {
		fr.parsed = false
		fr.skipWhy = model.SkipBinary
		return fr
	}

	data = decodeText(data)

	scope := model.Scope(ClassifyScope(entry.RelPath, data))
	directives := ParseDirectives(data)
	defer func() { // lockshift:ignore works in every file type, not only in source code
		for i := range fr.assets {
			applyIgnore(&fr.assets[i], directives, now)
		}
	}()
	if scope == model.ScopeMinified {
		fr.skipWhy = model.SkipMinified
		return fr
	}

	// 2. Dependencies (go.mod, lockfiles, manifests)
	if depType != "" {
		fr.area = "deps"
		dfs, meta, derr := deps.Scan(depType, data)
		if derr != nil {
			fr.skipWhy = model.SkipParseError
			fr.skipDetail = "not a valid " + path.Base(entry.RelPath)
			return fr
		}
		fr.parsed = true
		for _, df := range dfs {
			fr.assets = append(fr.assets, convertDepFinding(df, entry, scope, opts, nowRFC))
		}
		if depType == "gomod" && (meta.GodebugDisable || (meta.GoVersion != "" && isGoVerBelow124(meta.GoVersion))) {
			why := "go " + meta.GoVersion + " < 1.24 disables hybrid X25519MLKEM768 by default"
			if meta.GodebugDisable {
				why = meta.GodebugDetail + " disables hybrid X25519MLKEM768"
			}
			loc := model.Locator{
				Canonical: model.ConfigLocator(opts.RepoID, entry.RelPath, "gomod", "GO-TLS-GODEBUG"),
				File:      entry.RelPath,
				Line:      meta.Line,
			}
			fr.assets = append(fr.assets, model.Asset{
				System:     opts.System,
				RepoID:     opts.RepoID,
				Kind:       model.KindProtocolConfig,
				Use:        model.UseTransportKEX,
				Role:       model.RoleConfigure,
				Scope:      scope,
				Algorithm:  model.Algorithm{Family: "TLS", Name: "go.mod go " + meta.GoVersion, Params: "resolved"},
				Quantum:    model.QuantumBroken,
				Classical:  model.ClassicalOK,
				Posture:    model.PostureOffVersion,
				Diversity:  model.DiversityClassical,
				Locator:    loc,
				Sources:    []model.SourceRecord{{Source: model.SourceDeps, RuleID: "GO-TLS-GODEBUG", Locator: &loc, Evidence: why, Confidence: model.ConfidenceHigh}},
				Confidence: model.ConfidenceHigh,
				FirstSeen:  nowRFC,
				LastSeen:   nowRFC,
				State:      model.StateOpen,
			})
		}
		return fr
	}

	// 2b. Reports of other tools (CycloneDX, SARIF, KMS, Vault, Kubernetes) go to the secret-dropping importers.
	if isImportExt(entry.RelPath) {
		if impRes, ok, ierr := tryAutoImport(data); ok {
			fr.area = "import"
			if ierr != nil {
				fr.skipWhy = model.SkipParseError
				fr.skipDetail = "report could not be read to its end"
				return fr
			}
			fr.parsed = true
			for _, imf := range impRes.Findings {
				fr.assets = append(fr.assets, convertImportFinding(imf, entry, scope, opts, nowRFC))
			}
			return fr
		}
	}

	// 3. Server/service configs
	cfgType := config.DetectConfigType(entry.RelPath)
	if cfgType == "" || cfgType == "nginx" || cfgType == "apache" { // nginx and Apache share names like sites-enabled/shop
		if t := config.DetectConfigContent(entry.RelPath, data); t != "" {
			cfgType = t
		}
	}
	if cfgType != "" {
		fr.area = "config/" + cfgType
		fr.parsed = true
		base, proven := proj.openSSLFor(entry.RelPath)
		for _, cf := range config.Scan(cfgType, data, base) {
			if cf.FromBase && !proven {
				cf.Confidence = "medium"
				cf.Note += " (assuming that the nearest Dockerfile builds this server)"
			}
			fr.assets = append(fr.assets, convertConfigFinding(cf, entry, scope, opts, nowRFC))
		}
		if cfgType == "docker" { // key generation in RUN lines
			for _, icf := range iac.Scan("shell", data) {
				fr.assets = append(fr.assets, convertIaCFinding(icf, entry, scope, opts, nowRFC))
			}
		}
		return fr
	}

	// 4. SQL DDL / migrations
	if strings.EqualFold(path.Ext(entry.RelPath), ".sql") {
		fr.area = "sql"
		fr.parsed = true
		for _, sf := range sql.Scan(data) {
			fr.assets = append(fr.assets, convertSQLFinding(sf, entry, scope, opts, nowRFC))
		}
		return fr
	}

	// 5. IaC / K8s / CI / shell
	if iacType := iac.DetectType(entry.RelPath); iacType != "" {
		fr.area = "iac/" + iacType
		fr.parsed = true
		icfs, readable := iac.ScanChecked(iacType, data)
		for _, icf := range icfs {
			fr.assets = append(fr.assets, convertIaCFinding(icf, entry, scope, opts, nowRFC))
		}
		if !readable && (bytes.Contains(data, []byte("{{")) || bytes.Contains(data, []byte("{%")) || bytes.Contains(data, []byte("<%"))) {
			fr.notLookedAt = append(fr.notLookedAt, "template not fully readable before rendering: "+entry.RelPath)
		} else if !readable {
			fr.parsed = false
			fr.skipWhy = model.SkipParseError
			fr.skipDetail = "not valid YAML"
		}
		if iacType == "k8s" { // Traefik TLSOption and Envoy/Istio settings live in any YAML file
			for _, t := range []string{"traefik", "envoy"} {
				for _, cf := range config.Scan(t, data, "") {
					fr.assets = append(fr.assets, convertConfigFinding(cf, entry, scope, opts, nowRFC))
				}
			}
		}
		return fr
	}

	// 6. Source code languages (Go AST + 9 hand-written lexers)
	langName := detectLang(entry.RelPath)
	if langName == "" {
		fr.skipWhy = model.SkipUnsupported
		return fr
	}
	fr.area = "code/" + langName

	// Skip docs scope for code rules.
	if scope == model.ScopeDocs {
		fr.parsed = true
		return fr
	}

	var lfs []lang.Finding
	if langName == "go" {
		fs, perr, skippedPref := lang.ScanGo(data, entry.RelPath, proj.goModFor(entry.RelPath))
		if perr != nil {
			fr.skipWhy = model.SkipParseError
			fr.skipDetail = "go syntax error"
			return fr
		}
		_ = skippedPref
		lfs = fs
	} else {
		lfs = lang.ScanLexed(langName, data, entry.RelPath)
		if len(lfs) == 0 {
			if ind, ok := lang.HasObfuscationIndicator(data, langName); ok {
				fr.notLookedAt = append(fr.notLookedAt, fmt.Sprintf("obfuscated %s (%s): %s", langName, ind, entry.RelPath))
			}
		}
	}
	fr.parsed = true

	ruleCounts := make(map[string]int)
	for _, lf := range lfs {
		ruleCounts[lf.RuleID]++
		if ruleCounts[lf.RuleID] > opts.Limits.MaxFindingsPer {
			continue
		}
		a := convertLangFinding(lf, entry, scope, opts, directives, nowRFC)
		fr.assets = append(fr.assets, a)
	}
	for rule, n := range ruleCounts {
		if n > opts.Limits.MaxFindingsPer {
			fr.notLookedAt = append(fr.notLookedAt, fmt.Sprintf("%s: %d findings of %s, only the first %d are listed", entry.RelPath, n, rule, opts.Limits.MaxFindingsPer))
		}
	}
	return fr
}

// Helper conversions mapping internal findings to canonical model.Asset with REDACTED evidence!

func convertLangFinding(lf lang.Finding, entry WalkEntry, scope model.Scope, opts Options, sf SuppressionFile, nowRFC string) model.Asset {
	kind := model.Kind(lf.Kind)
	if !kind.Valid() {
		kind = model.KindSignature
	}
	role := model.Role(lf.Role)
	if !role.Valid() {
		role = model.RoleUnknown
	}
	classical := computeClassical(lf.Family, lf.Bits, lf.Curve, lf.Weak, lf.Broken)
	quantum := computeQuantum(lf.Family, lf.PQC, lf.Draft, lf.Weak, lf.Broken)
	diversity := computeDiversity(lf.Family, lf.PQC)

	useStr := lf.Use
	useReason := lf.UseReason
	// Check U1 lockshift:use= annotation first.
	if annUse, ok := sf.MatchUse(lf.Line); ok {
		useStr = annUse
		useReason = "U1: lockshift:use comment"
	} else if useStr == "" {
		res := lang.InferUse(lang.UseContext{
			RuleID:   lf.RuleID,
			Role:     lf.Role,
			AlgName:  lf.Name,
			FilePath: entry.RelPath,
		})
		useStr = res.Use
		useReason = res.Reason
	}
	use := model.Use(useStr)
	if !use.Valid() {
		use = model.UseUnknown
	}

	params := "resolved"
	if lf.ParamsUnresolved != "" {
		params = "unresolved(" + lf.ParamsUnresolved + ")"
	}
	alg := model.Algorithm{
		Family: lf.Family,
		Name:   lf.Name,
		Params: params,
	}
	if lf.Bits > 0 {
		b := lf.Bits
		alg.Bits = &b
	}
	if lf.Curve != "" {
		c := lf.Curve
		alg.Curve = &c
	}

	posture := model.Posture(lf.Posture)
	if !posture.Valid() {
		posture = model.PostureNA
	}

	conf := model.Confidence(lf.Confidence)
	if !conf.Valid() {
		conf = model.ConfidenceMedium
	}

	sym := lf.Symbol
	if sym == "" {
		sym = "<file>"
	}
	loc := model.Locator{
		Canonical: model.CodeLocator(opts.RepoID, entry.RelPath, sym, 0),
		File:      entry.RelPath,
		Line:      lf.Line,
		Col:       lf.Col,
		Symbol:    sym,
	}
	ev := keys.Redact(lf.Evidence)
	flags := append([]string(nil), lf.Flags...)
	if lf.Family == "X25519MLKEM768" && posture == model.PostureOn {
		flags = append(flags, "hybrid-classical-component: warned (X25519)")
	}
	if lf.Draft {
		flags = append(flags, "draft")
	}

	return model.Asset{
		System:     opts.System,
		RepoID:     opts.RepoID,
		Kind:       kind,
		Use:        use,
		UseReason:  useReason,
		Role:       role,
		Scope:      scope,
		Algorithm:  alg,
		Quantum:    quantum,
		Classical:  classical,
		Posture:    posture,
		Diversity:  diversity,
		Flags:      flags,
		Locator:    loc,
		Sources:    []model.SourceRecord{{Source: model.SourceCode, RuleID: lf.RuleID, Locator: &loc, Evidence: ev, Confidence: conf}},
		Confidence: conf,
		FirstSeen:  nowRFC,
		LastSeen:   nowRFC,
		State:      model.StateOpen,
	}
}

// applyIgnore marks an asset that a lockshift:ignore comment covers. An expired comment does not hide
// it any more, but stays visible as expired.
func applyIgnore(a *model.Asset, sf SuppressionFile, now time.Time) {
	if len(a.Sources) == 0 || a.Sources[0].Source == model.SourceKey || a.Sources[0].Source == model.SourceCert {
		return
	}
	d, matched, expired := sf.MatchIgnore(a.Sources[0].RuleID, a.Locator.Line, string(a.Classical), now)
	if !matched {
		return
	}
	a.Suppression = &model.Suppression{Kind: "inline", RuleID: d.RuleID, Reason: d.Reason, AddedAt: now.UTC().Format("2006-01-02"), Expired: expired}
	if d.Kind == DirectiveIgnoreFile {
		a.Suppression.Kind = "file"
	}
	if d.Until != "" {
		until := d.Until
		a.Suppression.Until = &until
	}
	if !expired {
		a.State = model.StateSuppressed
	}
}

func convertKeyFinding(kf keys.Finding, entry WalkEntry, opts Options, gitTracked, worldReadable bool, nowRFC string) []model.Asset {
	var out []model.Asset
	kind := model.Kind(kf.Kind)
	if !kind.Valid() {
		kind = model.KindPrivateKey
	}
	classical := computeClassical(kf.Family, kf.Bits, kf.Curve, kf.Weak, kf.Broken)
	quantum := computeQuantum(kf.Family, kf.PQC, kf.Draft, kf.Weak, kf.Broken)
	diversity := computeDiversity(kf.Family, kf.PQC)

	params := "resolved"
	if kf.ParamsUnresolved != "" {
		params = "unresolved(" + kf.ParamsUnresolved + ")"
	}
	alg := model.Algorithm{
		Family: kf.Family,
		Name:   kf.Name,
		Params: params,
	}
	if kf.Bits > 0 {
		b := kf.Bits
		alg.Bits = &b
	}
	if kf.Curve != "" {
		c := kf.Curve
		alg.Curve = &c
	}
	if kf.OID != "" {
		o := kf.OID
		alg.OID = &o
	}

	canonical := model.KeyLocator(opts.RepoID, entry.RelPath)
	src := model.SourceKey
	role := model.RoleLoad
	use := model.UseUnknown
	var opDeadline *model.OperationalDeadline
	if kf.Kind == "certificate" || kf.RuleID == "CERT-KEY" || kf.RuleID == "CERT-P256-CA" || kf.RuleID == "CERT-SIG-SHA1-WEAK" || kf.RuleID == "CERT-PQC" {
		src = model.SourceCert
		role = model.RoleIssue
		if kf.HasSPKISHA256 {
			prefix := hex.EncodeToString(kf.SPKISHA256[:6])
			canonical = model.CertLocator(opts.RepoID, entry.RelPath, prefix)
		}
		if kf.RuleID == "CERT-P256-CA" {
			// Only a self-signed CA outside the bundled root list is surely private. An
			// intermediate says who issued it; when that is not a known root, we cannot tell.
			scopePKI := "unknown"
			if _, ok := opts.KB.IsPublicRootSPKI(kf.SPKISHA256); ok {
				scopePKI = "public-pki"
			} else if kf.IsSelfSigned {
				scopePKI = "private-pki"
			} else if _, ok := opts.KB.IsPublicRootSubject(kf.IssuerCN); ok {
				scopePKI = "public-pki"
			}
			opDeadline = &model.OperationalDeadline{Kind: "p256-ca-distrust", Scope: scopePKI}
			if dl, ok := opts.KB.ChainBlockDeadline(opDeadline.Kind); ok {
				opDeadline.Date, opDeadline.Vendor, opDeadline.Status = dl.Date, dl.Vendor, dl.Status
				if len(dl.Sources) > 0 {
					opDeadline.SourceURL = dl.Sources[0].URL
				}
			}
		}
		use = model.UseTransportAuth
		if len(kf.EKU) > 0 {
			res := lang.InferUse(lang.UseContext{EKUs: kf.EKU})
			use = model.Use(res.Use)
		}
	}

	// Evidence strictly path + metadata only — NEVER bytes, base64, hex, or private file hash!
	ev := fmt.Sprintf("format=%s encrypted=%v git_tracked=%v", kf.Format, kf.Encrypted, gitTracked)
	if kf.HasPrivateFields {
		ev += " has_private_fields=true"
	}
	if kf.Note != "" {
		ev += " " + keys.Redact(kf.Note)
	}

	loc := model.Locator{Canonical: canonical, File: entry.RelPath, Line: kf.Line}
	var exts map[string]any
	if kf.EmbeddedSecret {
		exts = map[string]any{"lockshift:has_embedded_secret": true}
	}
	if kf.IsCA {
		exts = map[string]any{"lockshift:is_ca": true} // a CA is trusted for far longer than a leaf
	}

	a := model.Asset{
		System:              opts.System,
		RepoID:              opts.RepoID,
		Kind:                kind,
		Use:                 use,
		Role:                role,
		Scope:               model.Scope(ClassifyScope(entry.RelPath, nil)),
		Algorithm:           alg,
		Quantum:             quantum,
		Classical:           classical,
		Posture:             model.PostureNA,
		Diversity:           diversity,
		Locator:             loc,
		Sources:             []model.SourceRecord{{Source: src, RuleID: kf.RuleID, Locator: &loc, Evidence: ev, Confidence: model.ConfidenceHigh}},
		Confidence:          model.ConfidenceHigh,
		OperationalDeadline: opDeadline,
		Extensions:          exts,
		FirstSeen:           nowRFC,
		LastSeen:            nowRFC,
		State:               model.StateOpen,
	}
	out = append(out, a)

	// KEY-EXPOSED (broken today) if a private key is git-tracked or world-readable (06 §8.2).
	if kf.Kind == "private-key" && (gitTracked || worldReadable) {
		reason := ""
		if gitTracked {
			reason = "git-tracked private key"
		}
		if worldReadable {
			if reason != "" {
				reason += " and "
			}
			reason += "world-readable private key"
		}
		expLoc := model.Locator{Canonical: canonical + "#exposed", File: entry.RelPath, Line: kf.Line}
		out = append(out, model.Asset{
			System:     opts.System,
			RepoID:     opts.RepoID,
			Kind:       model.KindPrivateKey,
			Use:        model.UseUnknown,
			Role:       model.RoleLoad,
			Scope:      a.Scope,
			Algorithm:  alg,
			Quantum:    quantum,
			Classical:  model.ClassicalBroken,
			Posture:    model.PostureNA,
			Diversity:  diversity,
			Flags:      []string{"KEY-EXPOSED"},
			Locator:    expLoc,
			Sources:    []model.SourceRecord{{Source: model.SourceKey, RuleID: "KEY-EXPOSED", Locator: &expLoc, Evidence: reason, Confidence: model.ConfidenceHigh}},
			Confidence: model.ConfidenceHigh,
			Extensions: map[string]any{"lockshift:has_embedded_secret": true},
			FirstSeen:  nowRFC,
			LastSeen:   nowRFC,
			State:      model.StateOpen,
		})
	}
	return out
}

func convertConfigFinding(cf config.Finding, entry WalkEntry, scope model.Scope, opts Options, nowRFC string) model.Asset {
	posture := model.Posture(cf.Posture)
	if !posture.Valid() {
		posture = model.PostureNA
	}
	classical := computeClassical(cf.Family, 0, "", cf.Weak, cf.Broken)
	quantum := computeQuantum(cf.Family, cf.PQC, false, cf.Weak, cf.Broken)
	if posture == model.PostureOn {
		quantum = model.QuantumPQC
	} else if cf.RuleID != "DOCKER-BASE" && quantum == model.QuantumUnknown && (posture == model.PostureOffVersion || posture == model.PostureOffExplicit || posture == model.PostureOffProtocol) {
		quantum = model.QuantumBroken // no hybrid group can be used, so what remains is classical
	}
	scopeKey := cf.Scope
	if scopeKey == "" {
		scopeKey = "default"
	}
	loc := model.Locator{
		Canonical: model.ConfigLocator(opts.RepoID, entry.RelPath, scopeKey, cf.Directive),
		File:      entry.RelPath,
		Line:      cf.Line,
	}
	src := model.SourceConfig
	if cf.RuleID == "DOCKER-BASE" || cf.RuleID == "DOCKER-PKG-OSSL" {
		src = model.SourceDocker
	}
	return model.Asset{
		System:     opts.System,
		RepoID:     opts.RepoID,
		Kind:       model.Kind(cf.Kind),
		Use:        model.UseTransportKEX,
		Role:       model.RoleConfigure,
		Scope:      scope,
		Algorithm:  model.Algorithm{Family: cf.Family, Name: cf.Name, Params: "resolved"},
		Quantum:    quantum,
		Classical:  classical,
		Posture:    posture,
		Diversity:  computeDiversity(cf.Family, cf.PQC),
		Flags:      cf.Flags,
		Locator:    loc,
		Sources:    []model.SourceRecord{{Source: src, RuleID: cf.RuleID, Locator: &loc, Evidence: keys.Redact(withNote(cf.Evidence, cf.Note)), Confidence: model.Confidence(cf.Confidence)}},
		Confidence: model.Confidence(cf.Confidence),
		FirstSeen:  nowRFC,
		LastSeen:   nowRFC,
		State:      model.StateOpen,
	}
}

// withNote adds the reason for a verdict to the evidence shown with it.
func withNote(evidence, note string) string {
	if evidence == "" || note == "" {
		return evidence + note
	}
	return evidence + " (" + note + ")"
}

func convertDepFinding(df deps.Finding, entry WalkEntry, scope model.Scope, opts Options, nowRFC string) model.Asset {
	classical := model.ClassicalOK
	quantum := model.QuantumUnknown
	if df.Weak {
		classical = model.ClassicalWeak
	}
	if df.PQC && !df.Draft {
		quantum = model.QuantumPQC
	}
	loc := model.Locator{
		Canonical:      model.DepLocator(opts.RepoID, entry.RelPath, df.Ecosystem, df.Package),
		File:           entry.RelPath,
		Line:           df.Line,
		Package:        df.Package,
		PackageVersion: df.Version,
	}
	return model.Asset{
		System:     opts.System,
		RepoID:     opts.RepoID,
		Kind:       model.KindLibrary,
		Use:        model.UseNone,
		Role:       model.RoleNone,
		Scope:      scope,
		Algorithm:  model.Algorithm{Family: "unknown", Name: strings.TrimSuffix(df.Package+"@"+df.Version, "@"), Params: "resolved"},
		Quantum:    quantum,
		Classical:  classical,
		Posture:    model.PostureNA,
		Diversity:  model.DiversityNA,
		Locator:    loc,
		Sources:    []model.SourceRecord{{Source: model.SourceDeps, RuleID: df.RuleID, Locator: &loc, Evidence: withNote(strings.TrimSpace(df.Package+" "+df.Version), df.Note), Confidence: model.Confidence(df.Confidence)}},
		Confidence: model.Confidence(df.Confidence),
		FirstSeen:  nowRFC,
		LastSeen:   nowRFC,
		State:      model.StateOpen,
	}
}

func convertSQLFinding(sf sql.Finding, entry WalkEntry, scope model.Scope, opts Options, nowRFC string) model.Asset {
	loc := model.Locator{
		Canonical: model.CodeLocator(opts.RepoID, entry.RelPath, sf.Table+"."+sf.Column, 0),
		File:      entry.RelPath,
		Line:      sf.Line,
		Symbol:    sf.Table + "." + sf.Column,
	}
	kind := model.KindPublicKeyEncryption
	switch sf.RuleID {
	case "SQL-SIG":
		kind = model.KindSignature
	case "SQL-CERT":
		kind = model.KindCertificate
	case "SQL-TOKEN":
		kind = model.KindToken
	}
	fam := "unknown"
	if sf.RuleID == "SQL-WRAPPED" && (sf.Length == 256 || sf.Length == 384 || sf.Length == 512) {
		fam = "RSA"
	}
	return model.Asset{
		System:     opts.System,
		RepoID:     opts.RepoID,
		Kind:       kind,
		Use:        model.UseUnknown,
		Role:       model.RoleUnknown,
		Scope:      scope,
		Algorithm:  model.Algorithm{Family: fam, Name: sf.ColType, Params: "unresolved(unknown)"},
		Quantum:    model.QuantumUnknown,
		Classical:  model.ClassicalNA,
		Posture:    model.PostureNA,
		Diversity:  model.DiversityUnknown,
		Locator:    loc,
		Sources:    []model.SourceRecord{{Source: model.SourceSQL, RuleID: sf.RuleID, Locator: &loc, Evidence: keys.Redact(sf.Evidence), Confidence: model.Confidence(sf.Confidence)}},
		Confidence: model.Confidence(sf.Confidence),
		FirstSeen:  nowRFC,
		LastSeen:   nowRFC,
		State:      model.StateOpen,
	}
}

func convertIaCFinding(icf iac.Finding, entry WalkEntry, scope model.Scope, opts Options, nowRFC string) model.Asset {
	posture := model.Posture(icf.Posture)
	if !posture.Valid() {
		posture = model.PostureNA
	}
	use := model.Use(icf.Use)
	if !use.Valid() {
		use = model.UseUnknown
	}
	alg := model.Algorithm{Family: icf.Family, Name: icf.Name, Params: "resolved"}
	if icf.Unresolved != "" {
		alg.Params = "unresolved(" + icf.Unresolved + ")"
	}
	if icf.Bits > 0 {
		b := icf.Bits
		alg.Bits = &b
	}
	if icf.Curve != "" {
		c := icf.Curve
		alg.Curve = &c
	}
	loc := model.Locator{
		Canonical: model.CodeLocator(opts.RepoID, entry.RelPath, icf.RuleID, 0),
		File:      entry.RelPath,
		Line:      icf.Line,
		Symbol:    icf.RuleID,
	}
	return model.Asset{
		System:     opts.System,
		RepoID:     opts.RepoID,
		Kind:       model.Kind(icf.Kind),
		Use:        use,
		Role:       model.RoleConfigure,
		Scope:      scope,
		Algorithm:  alg,
		Quantum:    iacQuantum(icf, posture),
		Classical:  computeClassical(icf.Family, icf.Bits, icf.Curve, icf.Weak, icf.Broken),
		Posture:    posture,
		Diversity:  computeDiversity(icf.Family, icf.PQC),
		Flags:      icf.Flags,
		Locator:    loc,
		Sources:    []model.SourceRecord{{Source: model.SourceIaC, RuleID: icf.RuleID, Locator: &loc, Evidence: keys.Redact(withNote(icf.Evidence, icf.Note)), Confidence: model.Confidence(icf.Confidence)}},
		Confidence: model.Confidence(icf.Confidence),
		FirstSeen:  nowRFC,
		LastSeen:   nowRFC,
		State:      model.StateOpen,
	}
}

// iacQuantum: a load balancer or ingress that is off for hybrid is classical, whatever its family says.
func iacQuantum(icf iac.Finding, posture model.Posture) model.QuantumStatus {
	q := computeQuantum(icf.Family, icf.PQC, false, icf.Weak, icf.Broken)
	if q == model.QuantumUnknown && (posture == model.PostureOffExplicit || posture == model.PostureOffProtocol) {
		return model.QuantumBroken
	}
	return q
}

func computeClassical(family string, bits int, curve string, weak, broken bool) model.ClassicalStatus {
	if broken {
		return model.ClassicalBroken
	}
	if family == "RSA" && bits > 0 && bits < 2048 {
		return model.ClassicalBroken
	}
	if (family == "DH" || family == "DSA") && bits > 0 && bits < 2048 {
		return model.ClassicalBroken
	}
	if keys.IsBrokenCurve(curve) {
		return model.ClassicalBroken
	}
	if weak || family == "DSA" || family == "3DES" {
		return model.ClassicalWeak
	}
	// Standalone 256-bit curves are classical: warned (never on active hybrids!).
	if family != "X25519MLKEM768" && family != "SecP256r1MLKEM768" && family != "SecP384r1MLKEM1024" {
		if keys.IsWarnedCurve(curve) {
			return model.ClassicalWarned
		}
	}
	return model.ClassicalOK
}

func computeQuantum(family string, pqc, draft, weak, broken bool) model.QuantumStatus {
	if draft {
		return model.QuantumUnknown
	}
	if pqc {
		return model.QuantumPQC
	}
	switch family {
	case "RSA", "DH", "DSA", "ECDH", "ECDSA", "EdDSA", "Ed25519", "XDH", "X25519", "X448", "P-256", "P-384", "P-521", "EC":
		return model.QuantumBroken
	case "3DES":
		return model.QuantumWeakened
	case "MD5", "SHA-1", "DES", "RC4":
		return model.QuantumBroken
	case "AES", "ChaCha20-Poly1305", "SHA-256", "SHA-384", "SHA-512":
		return model.QuantumOK
	default:
		if broken {
			return model.QuantumBroken
		}
		if weak {
			return model.QuantumWeakened
		}
		return model.QuantumUnknown
	}
}

func computeDiversity(family string, pqc bool) model.Diversity {
	if family == "X25519MLKEM768" || family == "SecP256r1MLKEM768" || family == "SecP384r1MLKEM1024" || family == "sntrup761x25519" {
		return model.DiversityHybrid
	}
	if family == "ML-KEM" || family == "ML-DSA" {
		return model.DiversityLatticeOnly
	}
	if family == "SLH-DSA" || family == "LMS" || family == "XMSS" {
		return model.DiversityHashBased
	}
	if !pqc && (family == "RSA" || family == "DH" || family == "DSA" || family == "ECDH" || family == "ECDSA" || family == "EdDSA" || family == "Ed25519" || family == "XDH" || family == "X25519" || family == "X448" || family == "P-256" || family == "P-384" || family == "P-521") {
		return model.DiversityClassical
	}
	return model.DiversityUnknown
}

func detectLang(relPath string) string {
	switch strings.ToLower(path.Ext(relPath)) {
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".js", ".mjs", ".cjs", ".jsx":
		return "js"
	case ".ts", ".mts", ".cts", ".tsx":
		return "ts"
	case ".java":
		return "java"
	case ".kt", ".kts":
		return "kotlin"
	case ".cs":
		return "csharp"
	case ".c", ".h":
		return "c"
	case ".cc", ".cpp", ".cxx", ".hpp", ".hh":
		return "cpp"
	case ".rs":
		return "rust"
	case ".php":
		return "php"
	case ".rb":
		return "ruby"
	default:
		return ""
	}
}

func isKeyFile(relPath string) bool {
	low := strings.ToLower(path.Base(relPath))
	ext := path.Ext(low)
	switch ext {
	case ".pem", ".key", ".der", ".p12", ".pfx", ".jks", ".jceks", ".crt", ".cer", ".csr", ".crl", ".jwk", ".jwks", ".ppk", ".gpg", ".pgp", ".pub":
		return true
	}
	return strings.HasPrefix(low, "id_rsa") || strings.HasPrefix(low, "id_ecdsa") || strings.HasPrefix(low, "id_ed25519") || strings.HasPrefix(low, "id_dsa") || low == "authorized_keys" || low == "known_hosts"
}

func areaForPath(relPath string) string {
	if isKeyFile(relPath) {
		return "keys"
	}
	if deps.DetectType(relPath) != "" {
		return "deps"
	}
	if ct := config.DetectConfigType(relPath); ct != "" {
		return "config/" + ct
	}
	if strings.EqualFold(path.Ext(relPath), ".sql") {
		return "sql"
	}
	if it := iac.DetectType(relPath); it != "" {
		return "iac/" + it
	}
	if l := detectLang(relPath); l != "" {
		return "code/" + l
	}
	return "other"
}

func loadIgnoreFile(root, name string) *IgnoreMatcher {
	b, err := readSmallFile(filepath.Join(root, name), 1<<20)
	if err != nil {
		return nil
	}
	return ParseIgnoreFile(decodeText(b))
}

func readRootFile(root *os.Root, relPath string, maxBytes int64) ([]byte, error) {
	f, err := root.Open(relPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds size limit")
	}
	return data, nil
}

func clearIfSensitive(relPath string, b []byte) {
	if strings.HasSuffix(strings.ToLower(relPath), ".env") || isKeyFile(relPath) {
		clear(b)
	}
}

func isGoVerBelow124(ver string) bool {
	parts := strings.Split(strings.TrimPrefix(ver, "go"), ".")
	if len(parts) < 2 {
		return false
	}
	var maj, min int
	if _, err := fmt.Sscanf(parts[0], "%d", &maj); err != nil {
		return false
	}
	if _, err := fmt.Sscanf(parts[1], "%d", &min); err != nil {
		return false
	}
	return maj < 1 || (maj == 1 && min < 24)
}

func isImportExt(relPath string) bool {
	switch strings.ToLower(path.Ext(relPath)) {
	case ".json", ".sarif", ".xml", ".cdx":
		return true
	}
	return false
}

// looksLikeImport reads only the start of a file that is too large for the other scanners.
func looksLikeImport(root *os.Root, relPath string) bool {
	f, err := root.Open(relPath)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, importHeadBytes)
	n, _ := io.ReadFull(f, head)
	return importFormat(decodeText(head[:n])) != ""
}

const importHeadBytes = 8192

// importFormat recognises the output of other tools by the first keys of the file.
func importFormat(head []byte) string {
	if len(head) > importHeadBytes {
		head = head[:importHeadBytes]
	}
	s := string(head)
	switch {
	case strings.HasPrefix(strings.TrimSpace(s), "<"):
		if strings.Contains(s, "cyclonedx.org/schema/bom") {
			return "cdx-xml"
		}
	case strings.Contains(s, `"CycloneDX"`):
		return "cdx"
	case strings.Contains(s, `"runs"`) && (strings.Contains(strings.ToLower(s), "sarif") || strings.Contains(s, `"ruleId"`)):
		return "sarif"
	case strings.Contains(s, `"KeyMetadata"`) || (strings.Contains(s, `"KeySpec"`) && strings.Contains(s, `"KeyId"`)) || (strings.Contains(s, `"KeyArn"`) && strings.Contains(s, `"Keys"`)):
		return "aws-kms"
	case strings.Contains(s, `"type"`) && strings.Contains(s, `"data"`) && (strings.Contains(s, `"supports_signing"`) || strings.Contains(s, `"supports_encryption"`) || strings.Contains(s, `"min_decryption_version"`)):
		return "vault"
	case strings.Contains(s, `"kind"`) && strings.Contains(s, `"apiVersion"`) && strings.Contains(s, `"Secret"`):
		return "k8s"
	}
	return ""
}

func tryAutoImport(data []byte) (res imports.Result, ok bool, err error) {
	switch importFormat(data) {
	case "cdx":
		res, err = imports.ImportCycloneDX(bytes.NewReader(data), false)
	case "cdx-xml":
		res, err = imports.ImportCycloneDX(bytes.NewReader(data), true)
	case "sarif":
		res, err = imports.ImportSARIF(data)
	case "aws-kms":
		res, err = imports.ImportAWSKMS(data)
	case "vault":
		res, err = imports.ImportVaultTransit(data)
	case "k8s":
		res, err = imports.ImportK8sSecrets(bytes.NewReader(data))
	default:
		return res, false, nil
	}
	return res, true, err
}

func convertImportFinding(imf imports.Finding, entry WalkEntry, scope model.Scope, opts Options, nowRFC string) model.Asset {
	kind := model.Kind(imf.Kind)
	if !kind.Valid() {
		kind = model.KindLibrary
	}
	use := model.Use(imf.Use)
	if !use.Valid() {
		use = model.UseUnknown
	}
	role := model.Role(imf.Role)
	if !role.Valid() {
		role = model.RoleUnknown
	}
	alg := model.Algorithm{Family: imf.Family, Name: imf.Name, Params: "resolved"}
	if imf.Bits > 0 {
		b := imf.Bits
		alg.Bits = &b
	}
	if imf.Curve != "" {
		c := imf.Curve
		alg.Curve = &c
	}
	if imf.OID != "" {
		o := imf.OID
		alg.OID = &o
	}
	locFile := entry.RelPath
	if imf.Location != "" && !strings.HasPrefix(imf.Location, "/") && !strings.Contains(imf.Location, ":") {
		locFile = imf.Location
	}
	switch imf.RuleID {
	case "IMP-AWS-KMS", "IMP-VAULT", "IMP-K8S", "IMP-KEYTOOL":
		// Key ids, key names and namespace/name are identifiers, not repo file paths.
		locFile = entry.RelPath
	}
	loc := model.Locator{
		Canonical: fmt.Sprintf("imp:%s:%s:%s:%s", imf.Tool, entry.RelPath, imf.Location, imf.Name),
		File:      locFile,
		Line:      imf.Line,
	}
	conf := model.Confidence(imf.Confidence)
	if !conf.Valid() {
		conf = model.ConfidenceMedium
	}
	return model.Asset{
		System:     opts.System,
		RepoID:     opts.RepoID,
		Kind:       kind,
		Use:        use,
		Role:       role,
		Scope:      scope,
		Algorithm:  alg,
		Quantum:    computeQuantum(imf.Family, imf.PQC, false, imf.Weak, imf.Broken),
		Classical:  computeClassical(imf.Family, imf.Bits, imf.Curve, imf.Weak, imf.Broken),
		Posture:    model.PostureNA,
		Diversity:  computeDiversity(imf.Family, imf.PQC),
		Locator:    loc,
		Sources:    []model.SourceRecord{{Source: model.SourceImport, RuleID: imf.RuleID, Tool: imf.Tool, Version: imf.Version, Locator: &loc, Evidence: keys.Redact(imf.Note), Confidence: conf}},
		Confidence: conf,
		FirstSeen:  nowRFC,
		LastSeen:   nowRFC,
		State:      model.StateOpen,
	}
}
