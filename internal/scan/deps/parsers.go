package deps

import (
	"encoding/json"
	"encoding/xml"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// uniqueSorted keeps one finding per package and version. Lock files repeat a package for every
// place it is installed in, and Go maps have no order: without sorting the reported version of a
// package that exists twice changed from run to run.
func uniqueSorted(in []Finding) []Finding {
	sort.SliceStable(in, func(i, j int) bool {
		a, b := in[i], in[j]
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.Line < b.Line
	})
	var out []Finding
	for _, f := range in {
		if n := len(out); n > 0 && out[n-1].Package == f.Package && out[n-1].Version == f.Version {
			continue
		}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

func add(out *[]Finding, eco, pkg, ver, conf string, line int, note string) {
	if f, ok := emitDep(eco, pkg, ver, conf, line, note); ok {
		*out = append(*out, f)
	}
}

// lineIndex finds the line of a JSON key or string.
type lineIndex struct{ lines []string }

func newLineIndex(src []byte) lineIndex { return lineIndex{strings.Split(string(src), "\n")} }

func (x lineIndex) of(quoted string) int {
	for i, l := range x.lines {
		if strings.Contains(l, `"`+quoted+`"`) {
			return i + 1
		}
	}
	return 1
}

func parseGoMod(src []byte) ([]Finding, GoModMeta) {
	var out []Finding
	var meta GoModMeta
	replaced := map[string]string{}
	block := ""
	goLine := 0
	forced := "" // value of an explicit tlsmlkem setting
	for i, raw := range strings.Split(string(src), "\n") {
		line, _, _ := strings.Cut(raw, "//")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == ")" {
			block = ""
			continue
		}
		verb := block
		if block == "" {
			verb = fields[0]
			fields = fields[1:]
			if len(fields) > 0 && fields[0] == "(" {
				block = verb
				continue
			}
		}
		if len(fields) == 0 {
			continue
		}
		switch verb {
		case "go":
			if goLine == 0 {
				meta.GoVersion, goLine = fields[0], i+1
			}
		case "toolchain":
			meta.Toolchain = fields[0]
		case "godebug":
			for _, f := range fields {
				k, v, _ := strings.Cut(f, "=")
				switch {
				case k == "tlsmlkem":
					forced = v
					meta.Line = i + 1
					meta.GodebugDetail = "godebug " + f
				case k == "default": // GODEBUG defaults of an older release
					meta.GoVersion, goLine = strings.TrimPrefix(v, "go"), i+1
				}
			}
		case "require":
			if len(fields) >= 2 {
				add(&out, "go", fields[0], fields[1], "high", i+1, "")
			}
		case "replace":
			from, to, ok := strings.Cut(strings.Join(fields, " "), "=>")
			if ok {
				replaced[strings.Fields(from)[0]] = strings.TrimSpace(to)
			}
		}
	}
	for i := range out {
		if to := replaced[out[i].Package]; to != "" {
			out[i].Version, out[i].Note, out[i].Confidence = "", "replaced by "+to, "medium"
			if p := strings.Fields(to); len(p) == 2 {
				out[i].Version = p[1]
			}
		}
	}
	meta.GodebugDisable = forced == "0"
	if forced == "1" { // hybrid is switched on whatever the go line says
		meta.GoVersion = ""
	}
	if meta.Line == 0 {
		meta.Line = goLine
	}
	return out, meta
}

func parseGoVendor(src []byte) []Finding {
	var out []Finding
	for i, l := range strings.Split(string(src), "\n") {
		if f := strings.Fields(l); len(f) >= 3 && f[0] == "#" {
			add(&out, "go", f[1], f[2], "high", i+1, "")
		}
	}
	return out
}

type npmDep struct {
	Name    string          `json:"name"`
	Version string          `json:"version"`
	Dev     bool            `json:"dev"`
	Nested  json.RawMessage `json:"dependencies"`
}

func devNote(dev bool) string {
	if dev {
		return "development dependency"
	}
	return ""
}

func parseNPMLock(src []byte) ([]Finding, error) {
	var out []Finding
	var doc struct {
		Packages     map[string]npmDep `json:"packages"`     // v2, v3
		Dependencies map[string]npmDep `json:"dependencies"` // v1, repeated in v2
	}
	if err := json.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	idx := newLineIndex(src)
	for key, v := range doc.Packages {
		at := strings.LastIndex(key, "node_modules/")
		if at < 0 {
			continue // the project itself or a workspace
		}
		name := key[at+len("node_modules/"):]
		if v.Name != "" { // alias: "node_modules/foo" installs npm:jose@5
			name = v.Name
		}
		if _, known := KnownPackages["npm"][name]; known {
			add(&out, "npm", name, v.Version, "high", idx.of(key), devNote(v.Dev))
		}
	}
	if len(doc.Packages) > 0 {
		return out, nil
	}
	var walk func(m map[string]npmDep, depth int)
	walk = func(m map[string]npmDep, depth int) {
		for name, v := range m {
			ver := v.Version
			real := name
			if alias, ok := strings.CutPrefix(ver, "npm:"); ok {
				if at := strings.LastIndex(alias, "@"); at > 0 {
					real, ver = alias[:at], alias[at+1:]
				}
			}
			if _, known := KnownPackages["npm"][real]; known {
				add(&out, "npm", real, ver, "high", idx.of(name), devNote(v.Dev))
			}
			var nested map[string]npmDep
			if depth < 64 && len(v.Nested) > 0 && json.Unmarshal(v.Nested, &nested) == nil {
				walk(nested, depth+1)
			}
		}
	}
	walk(doc.Dependencies, 0)
	return out, nil
}

func parseNPMManifest(src []byte) ([]Finding, error) {
	var out []Finding
	var doc struct {
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
	}
	if err := json.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	idx := newLineIndex(src)
	for _, group := range []map[string]string{doc.Dependencies, doc.OptionalDependencies, doc.DevDependencies} {
		for name, ver := range group {
			add(&out, "npm", name, ver, "medium", idx.of(name), "manifest range")
		}
	}
	return out, nil
}

// splitNPMSpec splits "name@range"; a scoped name starts with '@' itself.
func splitNPMSpec(s string) (name, ver string) {
	if len(s) < 2 {
		return s, ""
	}
	if at := strings.Index(s[1:], "@"); at >= 0 {
		return s[:at+1], s[at+2:]
	}
	return s, ""
}

// parseYarnLock reads both grammars: v1 (version "4.15.4") and Berry (version: 4.15.4).
func parseYarnLock(src []byte) []Finding {
	var out []Finding
	name, line := "", 0
	for i, raw := range strings.Split(string(src), "\n") {
		if raw == "" || raw[0] == '#' {
			continue
		}
		if raw[0] != ' ' {
			spec, _, _ := strings.Cut(strings.TrimSuffix(strings.TrimSpace(raw), ":"), ",")
			var rng string
			name, rng = splitNPMSpec(strings.Trim(spec, `"`))
			if alias, ok := strings.CutPrefix(rng, "npm:"); ok && strings.Contains(alias[min(1, len(alias)):], "@") {
				name, _ = splitNPMSpec(alias)
			}
			line = i + 1
			continue
		}
		f := strings.Fields(raw)
		if len(f) == 2 && strings.TrimSuffix(f[0], ":") == "version" && name != "" {
			add(&out, "npm", name, strings.Trim(f[1], `"`), "high", line, "")
			name = ""
		}
	}
	return out
}

// parsePNPMLock reads the keys of "packages:": /jose/4.15.4 (v5), /jose@4.15.4(peer) (v6),
// jose@4.15.4 (v9).
func parsePNPMLock(src []byte) []Finding {
	var out []Finding
	in := false
	for i, raw := range strings.Split(string(src), "\n") {
		if raw != "" && raw[0] != ' ' && raw[0] != '#' {
			in = strings.HasPrefix(raw, "packages:")
			continue
		}
		if !in || !strings.HasPrefix(raw, "  ") || strings.HasPrefix(raw, "   ") {
			continue
		}
		key, _, ok := strings.Cut(strings.TrimSpace(raw), ":")
		if !ok {
			continue
		}
		key = strings.Trim(key, `'"`)
		key, _, _ = strings.Cut(key, "(")
		slash := strings.HasPrefix(key, "/")
		key = strings.TrimPrefix(key, "/")
		name, ver := splitNPMSpec(key)
		if at := strings.LastIndex(key, "/"); ver == "" && slash && at > 0 {
			name, ver = key[:at], key[at+1:]
			ver, _, _ = strings.Cut(ver, "_")
		}
		add(&out, "npm", name, ver, "high", i+1, "")
	}
	return out
}

var bunEntryRe = regexp.MustCompile(`^\s*"[^"]+":\s*\["([^"]+)"`)

func parseBunLock(src []byte) []Finding {
	var out []Finding
	for i, raw := range strings.Split(string(src), "\n") {
		if m := bunEntryRe.FindStringSubmatch(raw); m != nil {
			name, ver := splitNPMSpec(m[1])
			add(&out, "npm", name, ver, "high", i+1, "")
		}
	}
	return out
}

var pyReqRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*(?:\[[^\]]*\])?\s*\(?(===?|~=|>=|<=|!=|>|<)?\s*([A-Za-z0-9_.*+!-]*)`)

func addPyReq(out *[]Finding, spec string, line int, note string) {
	m := pyReqRe.FindStringSubmatch(strings.TrimSpace(spec))
	if m == nil {
		return
	}
	conf, ver := "medium", m[3]
	if m[2] == "" {
		ver = ""
	} else if m[2] == "==" && ver != "" && note == "" {
		conf = "high"
	}
	add(out, "pypi", m[1], ver, conf, line, note)
}

func parsePyReq(src []byte) []Finding {
	var out []Finding
	for i, raw := range strings.Split(string(src), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == '-' {
			continue
		}
		addPyReq(&out, line, i+1, "")
	}
	return out
}

// tomlItem is one key of a TOML file; arrays over several lines are joined.
type tomlItem struct {
	table, key, value string
	line              int
}

func tomlItems(src []byte) []tomlItem {
	var out []tomlItem
	table := ""
	lines := strings.Split(string(src), "\n")
	for i := 0; i < len(lines); i++ {
		line := stripTomlComment(lines[i])
		if line == "" {
			continue
		}
		if line[0] == '[' {
			table = strings.Trim(line, "[] \t")
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		it := tomlItem{table, strings.Trim(strings.TrimSpace(k), `"'`), strings.TrimSpace(v), i + 1}
		for strings.HasPrefix(it.value, "[") && strings.Count(it.value, "[") > strings.Count(it.value, "]") && i+1 < len(lines) {
			i++
			it.value += "\n" + stripTomlComment(lines[i]) // keeps one entry per line, for line numbers
		}
		out = append(out, it)
	}
	return out
}

func stripTomlComment(s string) string {
	var q byte
	for i := 0; i < len(s); i++ {
		switch {
		case q != 0:
			if s[i] == q {
				q = 0
			}
		case s[i] == '"' || s[i] == '\'':
			q = s[i]
		case s[i] == '#':
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

var tomlStringRe = regexp.MustCompile(`"([^"]*)"|'([^']*)'`)

// parsePyProject reads PEP 621 lists and Poetry/PDM/uv tables. Only dependency keys count: the
// package's own keywords = ["rsa"] is not a dependency.
func parsePyProject(src []byte) []Finding {
	var out []Finding
	for _, it := range tomlItems(src) {
		if strings.HasPrefix(it.table, "tool.poetry") && strings.HasSuffix(it.table, "dependencies") || it.table == "tool.pdm.dependencies" {
			ver := it.value
			if strings.HasPrefix(ver, "{") {
				ver = inlineTomlString(ver, "version")
			}
			add(&out, "pypi", it.key, strings.Trim(ver, `"'^~= `), "medium", it.line, "manifest range")
			continue
		}
		if (it.table == "project" && it.key == "dependencies") || it.table == "project.optional-dependencies" || it.table == "dependency-groups" ||
			(it.table == "build-system" && it.key == "requires") || strings.HasSuffix(it.key, "dev-dependencies") {
			for off, l := range strings.Split(it.value, "\n") {
				for _, m := range tomlStringRe.FindAllStringSubmatch(l, -1) {
					addPyReq(&out, m[1]+m[2], it.line+off, "manifest range")
				}
			}
		}
	}
	return out
}

func inlineTomlString(table, key string) string {
	m := regexp.MustCompile(`(?:^|[{,\s])` + regexp.QuoteMeta(key) + `\s*=\s*"([^"]*)"`).FindStringSubmatch(table)
	if m == nil {
		return ""
	}
	return m[1]
}

// parseTomlLock reads [[package]] / [[packages]] entries of poetry.lock, uv.lock, pylock.toml
// and Cargo.lock.
func parseTomlLock(eco string, src []byte) []Finding {
	var out []Finding
	name, line := "", 0
	for _, it := range tomlItems(src) {
		if it.table != "package" && it.table != "packages" {
			name = ""
			continue
		}
		switch it.key {
		case "name":
			name, line = strings.Trim(it.value, `"`), it.line
		case "version":
			if name != "" {
				add(&out, eco, name, strings.Trim(it.value, `"`), "high", line+1, "")
				name = ""
			}
		}
	}
	return out
}

func parsePipfileLock(src []byte) ([]Finding, error) {
	var out []Finding
	var doc map[string]map[string]json.RawMessage
	if err := json.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	idx := newLineIndex(src)
	for _, group := range []string{"default", "develop"} {
		for name, raw := range doc[group] {
			var v struct {
				Version string `json:"version"`
			}
			_ = json.Unmarshal(raw, &v)
			add(&out, "pypi", name, strings.TrimPrefix(v.Version, "=="), "high", idx.of(name), devNote(group == "develop"))
		}
	}
	return out, nil
}

func parseCargoToml(src []byte) []Finding {
	var out []Finding
	type dep struct {
		name, ver string
		line      int
		noDefault bool
	}
	tables := map[string]*dep{} // [dependencies.rustls]
	var order []string
	isDeps := func(t string) bool {
		return t == "dependencies" || t == "dev-dependencies" || t == "build-dependencies" || strings.HasSuffix(t, ".dependencies")
	}
	emit := func(d dep) {
		note := "manifest"
		if d.noDefault && d.name == "rustls" {
			note = "default-features=false may drop prefer-post-quantum"
		}
		add(&out, "cargo", d.name, d.ver, "medium", d.line, note)
	}
	for _, it := range tomlItems(src) {
		if isDeps(it.table) {
			d := dep{name: it.key, ver: strings.Trim(it.value, `"`), line: it.line}
			if strings.HasPrefix(it.value, "{") {
				d.ver = inlineTomlString(it.value, "version")
				if p := inlineTomlString(it.value, "package"); p != "" {
					d.name = p
				}
				d.noDefault = strings.Contains(strings.ReplaceAll(it.value, " ", ""), "default-features=false")
			}
			d.name = strings.TrimSuffix(d.name, ".workspace")
			if d.ver == "true" {
				d.ver = ""
			}
			emit(d)
			continue
		}
		at := strings.LastIndex(it.table, ".")
		if at < 0 || !isDeps(it.table[:at]) {
			continue
		}
		d := tables[it.table]
		if d == nil {
			d = &dep{name: strings.Trim(it.table[at+1:], `"`), line: it.line - 1}
			tables[it.table] = d
			order = append(order, it.table)
		}
		switch it.key {
		case "version":
			d.ver = strings.Trim(it.value, `"`)
		case "package":
			d.name = strings.Trim(it.value, `"`)
		case "default-features":
			d.noDefault = it.value == "false"
		}
	}
	for _, t := range order {
		emit(*tables[t])
	}
	return out
}

// xmlDecoder reads UTF-8 and Latin-1 project files; custom entities are off (AT-13).
func xmlDecoder(src []byte) *xml.Decoder {
	dec := xml.NewDecoder(strings.NewReader(string(src)))
	dec.Entity = map[string]string{}
	dec.CharsetReader = func(charset string, r io.Reader) (io.Reader, error) {
		b, err := io.ReadAll(r)
		if err != nil {
			return nil, err
		}
		if utf8.Valid(b) {
			return strings.NewReader(string(b)), nil
		}
		runes := make([]rune, len(b)) // good enough for the ASCII names and versions read here
		for i, c := range b {
			runes[i] = rune(c)
		}
		return strings.NewReader(string(runes)), nil
	}
	return dec
}

var mavenPropRe = regexp.MustCompile(`\$\{([^}]+)\}`)

// parseMaven reads every <dependency>, also in dependencyManagement and profiles. Properties of
// the same file are filled in; what a parent or BOM outside the file sets stays unknown.
func parseMaven(src []byte) ([]Finding, error) {
	var out []Finding
	type dep struct {
		group, artifact, version string
		line                     int
	}
	var deps []dep
	props := map[string]string{}
	dec := xmlDecoder(src)
	var stack []string
	var cur *dep
	text := ""
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) > 200 {
				return nil, io.ErrUnexpectedEOF
			}
			stack = append(stack, t.Name.Local)
			text = ""
			if t.Name.Local == "dependency" {
				cur = &dep{}
			}
		case xml.CharData:
			text += string(t)
		case xml.EndElement:
			parent := ""
			if len(stack) >= 2 {
				parent = stack[len(stack)-2]
			}
			val := strings.TrimSpace(text)
			switch {
			case parent == "properties":
				props[t.Name.Local] = val
			case parent == "dependency" && cur != nil:
				switch t.Name.Local {
				case "groupId":
					cur.group = val
				case "artifactId":
					cur.artifact = val
					cur.line, _ = dec.InputPos()
				case "version":
					cur.version = val
				}
			case t.Name.Local == "version" && parent == "project":
				props["project.version"] = val
			case t.Name.Local == "dependency" && cur != nil:
				deps = append(deps, *cur)
				cur = nil
			}
			stack = stack[:len(stack)-1]
			text = ""
		}
	}
	fill := func(s string) string {
		return mavenPropRe.ReplaceAllStringFunc(s, func(ref string) string {
			if v, ok := props[ref[2:len(ref)-1]]; ok && !strings.Contains(v, "${") {
				return v
			}
			return ref
		})
	}
	managed := map[string]string{}
	for _, d := range deps {
		if d.version != "" {
			managed[fill(d.group)+":"+fill(d.artifact)] = fill(d.version)
		}
	}
	for _, d := range deps {
		coord := fill(d.group) + ":" + fill(d.artifact)
		ver, note := managed[coord], ""
		if ver == "" {
			note = "version comes from a parent or BOM outside this file"
		} else if strings.Contains(ver, "${") {
			note = "unresolved Maven property"
		}
		add(&out, "maven", coord, ver, "medium", d.line, note)
	}
	return out, nil
}

var (
	gradleCoordRe  = regexp.MustCompile(`['"]([A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+)(?::([^'":@]+))?(?:[:@][^'"]*)?['"]`)
	gradleLockRe   = regexp.MustCompile(`^([A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+):([^=]+)=`)
	gradleVerRefRe = regexp.MustCompile(`version\.ref\s*=\s*"([^"]+)"`)
)

// parseGradle reads gradle.lockfile, literal coordinates in build scripts and version catalogs.
func parseGradle(src []byte) []Finding {
	var out []Finding
	versions := map[string]string{}
	table := ""
	for i, raw := range strings.Split(string(src), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "//") || line[0] == '#' || line[0] == '*' {
			continue
		}
		if line[0] == '[' {
			table = strings.Trim(line, "[]")
			continue
		}
		if m := gradleLockRe.FindStringSubmatch(line); m != nil {
			add(&out, "maven", m[1], m[2], "high", i+1, "")
			continue
		}
		if table == "versions" {
			k, v, _ := strings.Cut(line, "=")
			versions[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
			continue
		}
		for _, m := range gradleCoordRe.FindAllStringSubmatch(line, -1) {
			ver := m[2]
			if r := gradleVerRefRe.FindStringSubmatch(line); r != nil {
				ver = versions[r[1]]
			} else if ver == "" && table != "" {
				ver = inlineTomlString(line, "version")
			}
			note := "literal coordinate in a build file"
			if strings.Contains(ver, "$") {
				note = "unresolved Gradle property"
			}
			add(&out, "maven", m[1], ver, "medium", i+1, note)
		}
	}
	return out
}

// parseNugetXML reads PackageReference (*.csproj), PackageVersion (Directory.Packages.props) and
// package (packages.config), with the version as an attribute or a child element.
func parseNugetXML(src []byte) ([]Finding, error) {
	var out []Finding
	dec := xmlDecoder(src)
	name, ver, line, inVersion := "", "", 0, false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "PackageReference", "PackageVersion", "package":
				name, ver = "", ""
				line, _ = dec.InputPos()
				for _, a := range t.Attr {
					switch strings.ToLower(a.Name.Local) {
					case "include", "update", "id":
						name = a.Value
					case "version", "versionoverride":
						ver = a.Value
					}
				}
			case "Version":
				inVersion = name != ""
			}
		case xml.CharData:
			if inVersion {
				ver = strings.TrimSpace(string(t))
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "Version":
				inVersion = false
			case "PackageReference", "PackageVersion", "package":
				note := ""
				if ver == "" {
					note = "version is set in Directory.Packages.props"
				}
				add(&out, "nuget", name, ver, "medium", line, note)
				name = ""
			}
		}
	}
}

func parseNugetLock(src []byte) ([]Finding, error) {
	var out []Finding
	var doc struct {
		Dependencies map[string]map[string]struct {
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	idx := newLineIndex(src)
	for _, pkgs := range doc.Dependencies {
		for name, info := range pkgs {
			if _, known := KnownPackages["nuget"][strings.ToLower(name)]; known {
				add(&out, "nuget", name, info.Resolved, "high", idx.of(name), "")
			}
		}
	}
	return out, nil
}

func parseComposerLock(src []byte) ([]Finding, error) {
	var out []Finding
	type pkg struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	var doc struct {
		Packages    []pkg `json:"packages"`
		PackagesDev []pkg `json:"packages-dev"`
	}
	if err := json.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	idx := newLineIndex(src)
	for _, p := range doc.Packages {
		add(&out, "composer", p.Name, p.Version, "high", idx.of(p.Name), "")
	}
	for _, p := range doc.PackagesDev {
		add(&out, "composer", p.Name, p.Version, "high", idx.of(p.Name), devNote(true))
	}
	return out, nil
}

func parseComposerManifest(src []byte) ([]Finding, error) {
	var out []Finding
	var doc struct {
		Require    map[string]string `json:"require"`
		RequireDev map[string]string `json:"require-dev"`
	}
	if err := json.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	idx := newLineIndex(src)
	for name, ver := range doc.Require {
		add(&out, "composer", name, ver, "medium", idx.of(name), "manifest range")
	}
	for name, ver := range doc.RequireDev {
		add(&out, "composer", name, ver, "medium", idx.of(name), devNote(true))
	}
	return out, nil
}

var (
	gemLockRe = regexp.MustCompile(`^ {4}([a-zA-Z0-9_.-]+) \(([^)]+)\)`)
	gemRe     = regexp.MustCompile(`^(?:gem|\w+\.add(?:_runtime|_development)?_dependency)[\s(]+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?`)
)

func parseGemfileLock(src []byte) []Finding {
	var out []Finding
	for i, raw := range strings.Split(string(src), "\n") {
		if m := gemLockRe.FindStringSubmatch(raw); m != nil {
			add(&out, "bundler", m[1], m[2], "high", i+1, "")
		}
	}
	return out
}

func parseGemfile(src []byte) []Finding {
	var out []Finding
	for i, raw := range strings.Split(string(src), "\n") {
		if m := gemRe.FindStringSubmatch(strings.TrimSpace(raw)); m != nil {
			add(&out, "bundler", m[1], m[2], "medium", i+1, "manifest range")
		}
	}
	return out
}

var cppRefRe = regexp.MustCompile(`"([a-z0-9_+-]+)(?:/([0-9][^"#@]*))?[^"]*"`)

// parseCpp reads conan.lock references ("openssl/3.0.13#rev") and vcpkg.json names.
func parseCpp(src []byte) []Finding {
	var out []Finding
	for i, raw := range strings.Split(string(src), "\n") {
		for _, m := range cppRefRe.FindAllStringSubmatch(raw, -1) {
			conf := "medium"
			if m[2] != "" {
				conf = "high"
			}
			add(&out, "cpp", m[1], m[2], conf, i+1, "")
		}
	}
	return out
}
