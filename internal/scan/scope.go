package scan

import (
	"bytes"
	"path"
	"strings"

	"github.com/kekurttel/lockshift/internal/scan/deps"
)

// ClassifyScope determines the scope label for a file per 06 §1.1 and §12.
// Valid scopes: prod | test | example | vendor | generated | minified | docs.
func ClassifyScope(relPath string, content []byte) string {
	norm := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	parts := strings.Split(norm, "/")
	base := path.Base(norm)
	ext := path.Ext(base)

	// 1. Vendor directories
	for _, p := range parts[:len(parts)-1] {
		switch p {
		case "vendor", "node_modules", "third_party", "3rdparty", ".venv", "venv", "pods", "bower_components":
			return "vendor"
		}
	}

	// 2. Docs
	if ext == ".md" || ext == ".rst" || ext == ".adoc" || ext == ".txt" || base == "changelog" || base == "license" || base == "readme" {
		// Do not classify requirements.txt or modules.txt as docs!
		if !strings.HasPrefix(base, "requirements") && base != "modules.txt" && deps.DetectType(relPath) == "" {
			return "docs"
		}
	}
	for _, p := range parts[:len(parts)-1] {
		if p == "docs" || p == "documentation" {
			return "docs"
		}
	}

	// 3. Example / sample / demo directories
	for _, p := range parts[:len(parts)-1] {
		if p == "examples" || p == "example" || p == "samples" || p == "sample" || p == "demos" || p == "demo" {
			return "example"
		}
	}

	// 4. Test files and directories
	if isTestPath(parts, base, ext) {
		return "test"
	}

	// 5. Generated code headers (check first 1 KiB)
	head := content
	if len(head) > 1024 {
		head = head[:1024]
	}
	if bytes.Contains(head, []byte("DO NOT EDIT")) && bytes.Contains(head, []byte("Code generated")) {
		return "generated"
	}
	if bytes.Contains(head, []byte("@generated")) || bytes.Contains(head, []byte("AUTO-GENERATED")) {
		return "generated"
	}
	if strings.HasSuffix(base, ".pb.go") || strings.HasSuffix(base, "_pb2.py") || strings.HasSuffix(base, ".g.dart") || strings.HasSuffix(base, ".designer.cs") {
		return "generated"
	}

	// 6. Minified detection — strictly restricted to JS/CSS (AT-12)!
	if IsMinified(relPath, content) {
		return "minified"
	}

	return "prod"
}

// IsMinified detects minified JS/CSS files per 06 §12 and AT-12.
// Never classifies Go, Python, Java, C, Rust, PHP, or Ruby as minified.
func IsMinified(relPath string, content []byte) bool {
	lower := strings.ToLower(relPath)
	if !strings.HasSuffix(lower, ".js") && !strings.HasSuffix(lower, ".mjs") && !strings.HasSuffix(lower, ".cjs") && !strings.HasSuffix(lower, ".css") {
		return false
	}
	if strings.HasSuffix(lower, ".min.js") || strings.HasSuffix(lower, ".min.css") {
		return true
	}
	if len(content) < 512 {
		return false
	}
	sample := content
	if len(sample) > 65536 {
		sample = sample[:65536]
	}
	lines := bytes.Split(sample, []byte("\n"))
	for _, l := range lines {
		if len(l) > 5000 {
			return true
		}
	}
	if len(lines) > 0 && len(sample)/len(lines) > 500 {
		return true
	}
	return false
}

func isTestPath(parts []string, base, ext string) bool {
	for _, p := range parts[:len(parts)-1] {
		switch p {
		case "test", "tests", "testdata", "__tests__", "spec", "specs", "fixtures", "fixture":
			return true
		}
	}
	switch {
	case strings.HasSuffix(base, "_test.go"):
		return true
	case strings.HasPrefix(base, "test_") && ext == ".py":
		return true
	case strings.HasSuffix(base, "_test.py"):
		return true
	case strings.HasSuffix(base, ".test.js"), strings.HasSuffix(base, ".spec.js"),
		strings.HasSuffix(base, ".test.ts"), strings.HasSuffix(base, ".spec.ts"),
		strings.HasSuffix(base, ".test.tsx"), strings.HasSuffix(base, ".spec.tsx"):
		return true
	case strings.HasSuffix(base, "test.java"), strings.HasSuffix(base, "tests.java"),
		strings.HasSuffix(base, "test.kt"), strings.HasSuffix(base, "tests.kt"):
		return true
	case strings.HasSuffix(base, "tests.cs"), strings.HasSuffix(base, "test.cs"):
		return true
	case strings.HasSuffix(base, "_test.rs"):
		return true
	case strings.HasSuffix(base, "test.php"):
		return true
	case strings.HasSuffix(base, "_spec.rb"), strings.HasSuffix(base, "_test.rb"):
		return true
	case strings.HasSuffix(base, ".d.ts"), strings.HasSuffix(base, ".pyi"):
		return true
	}
	return false
}

// IsBinary reports whether data looks like a binary (non-text) file using the first 512 bytes.
func IsBinary(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	limit := len(data)
	if limit > 512 {
		limit = 512
	}
	// Check UTF-16 BOMs first — not binary.
	if len(data) >= 2 && ((data[0] == 0xff && data[1] == 0xfe) || (data[0] == 0xfe && data[1] == 0xff)) {
		return false
	}
	return bytes.IndexByte(data[:limit], 0) >= 0
}
