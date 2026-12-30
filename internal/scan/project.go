package scan

import (
	"bytes"
	"encoding/binary"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/kekurttel/lockshift/internal/scan/config"
	"github.com/kekurttel/lockshift/internal/scan/deps"
	"github.com/kekurttel/lockshift/internal/scan/lang"
)

// projectFacts holds what one file says about others: the go.mod of a Go file and the image a
// server config runs in. Both are looked up by directory, because one repository can hold many
// modules and many images.
type projectFacts struct {
	goMods map[string]lang.GoModInfo // by directory
	images map[string][]imageFact    // by directory
}

type imageFact struct {
	openSSL string
	copied  []string // repository paths the Dockerfile copies into the image
}

func newProjectFacts() *projectFacts {
	return &projectFacts{goMods: map[string]lang.GoModInfo{}, images: map[string][]imageFact{}}
}

func (p *projectFacts) addGoMod(relPath string, src []byte) {
	_, meta, _ := deps.Scan("gomod", src)
	p.goMods[path.Dir(relPath)] = lang.GoModInfo{GoVersion: meta.GoVersion, GodebugDisable: meta.GodebugDisable, GodebugDetail: meta.GodebugDetail}
}

func (p *projectFacts) addDockerfile(relPath string, src []byte) {
	version, copied := config.FinalImageOpenSSL(src)
	dir := path.Dir(relPath)
	p.images[dir] = append(p.images[dir], imageFact{version, copied})
}

func (p *projectFacts) goModFor(relPath string) lang.GoModInfo {
	for dir := path.Dir(relPath); ; dir = path.Dir(dir) {
		if m, ok := p.goMods[dir]; ok {
			return m
		}
		if dir == "." || dir == "/" {
			return lang.GoModInfo{}
		}
	}
}

// openSSLFor returns the OpenSSL version a config file will meet. proven means that a Dockerfile
// copies this file into its image. Without that the nearest Dockerfile in this or a parent
// directory is a guess, and when several there disagree there is no answer.
func (p *projectFacts) openSSLFor(relPath string) (version string, proven bool) {
	found, conflict := false, false
	for dir, images := range p.images {
		for _, im := range images {
			for _, c := range im.copied {
				// The build context is the Dockerfile's directory or the repository root.
				if c == "." || (!within(relPath, path.Join(dir, c)) && !within(relPath, c)) {
					continue
				}
				conflict = conflict || (found && version != im.openSSL)
				version, found = im.openSSL, true
			}
		}
	}
	if conflict {
		return "", false
	}
	if found {
		return version, true
	}
	for dir := path.Dir(relPath); ; dir = path.Dir(dir) {
		if images := p.images[dir]; len(images) > 0 {
			for _, im := range images[1:] {
				if im.openSSL != images[0].openSSL {
					return "", false
				}
			}
			return images[0].openSSL, false
		}
		if dir == "." || dir == "/" {
			return "", false
		}
	}
}

func within(file, dirOrFile string) bool {
	if ok, _ := path.Match(dirOrFile, file); ok {
		return true
	}
	return strings.HasPrefix(file, strings.TrimSuffix(dirOrFile, "/")+"/")
}

// decodeText turns UTF-16 with a byte order mark into UTF-8 and drops a UTF-8 mark (06 §13).
// SQL Server and Windows tools write both, and no parser here would find anything in them.
func decodeText(b []byte) []byte {
	if bytes.HasPrefix(b, []byte{0xef, 0xbb, 0xbf}) {
		return b[3:]
	}
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(b, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(b, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		return b
	}
	units := make([]uint16, 0, len(b)/2)
	for i := 2; i+1 < len(b); i += 2 {
		units = append(units, order.Uint16(b[i:]))
	}
	return []byte(string(utf16.Decode(units)))
}

// NewServerCheck reads the Dockerfiles below root and returns a check for a patched server
// config. The check gives the reason why the server would not start with these bytes, or "".
// sure is false when the image is only the nearest Dockerfile, a guess.
func NewServerCheck(root string) func(relPath string, data []byte) (why string, sure bool) {
	proj := newProjectFacts()
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".lockshift", "node_modules", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil || !d.Type().IsRegular() {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if config.DetectConfigType(rel) != "docker" {
			return nil
		}
		if info, ierr := d.Info(); ierr != nil || info.Size() > 1<<20 {
			return nil
		}
		if b, rerr := os.ReadFile(p); rerr == nil {
			proj.addDockerfile(rel, decodeText(b))
		}
		return nil
	})
	return func(relPath string, data []byte) (string, bool) {
		cfgType := config.DetectConfigType(relPath)
		if cfgType == "" || cfgType == "nginx" || cfgType == "apache" {
			if t := config.DetectConfigContent(relPath, data); t != "" {
				cfgType = t
			}
		}
		if cfgType == "" {
			return "", false
		}
		base, proven := proj.openSSLFor(relPath)
		for _, f := range config.Scan(cfgType, data, base) {
			if slices.Contains(f.Flags, "X-GROUPS-FATAL") {
				if f.Note != "" {
					return f.Note, proven
				}
				return "the OpenSSL of this server does not know the new group", proven
			}
		}
		return "", false
	}
}
