package config

import (
	"path"
	"regexp"
	"strconv"
	"strings"
)

// dockerStage is one FROM block of a Dockerfile.
type dockerStage struct {
	name  string // AS name, lower case
	from  string // image or earlier stage, build args filled in
	line  textLine
	used  bool // final stage, or copied from / built on by a used one
	needs []string
}

var dockerVarRe = regexp.MustCompile(`\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))`)

func expandDockerVars(s string, args map[string]string) string {
	return dockerVarRe.ReplaceAllStringFunc(s, func(ref string) string {
		m := dockerVarRe.FindStringSubmatch(ref)
		if v := args[m[1]+m[3]]; v != "" {
			return v
		}
		if m[2] != "" {
			return m[2]
		}
		return ref // no default: stays unresolved
	})
}

func dockerStages(src string) (stages []*dockerStage, lines []textLine) {
	args := map[string]string{} // only ARG lines before the first FROM reach FROM lines
	lines = logicalLines(src, false, true)
	for _, l := range lines {
		fields := strings.Fields(l.text)
		switch strings.ToUpper(fields[0]) {
		case "ARG":
			if len(stages) == 0 {
				for _, f := range fields[1:] {
					k, v, _ := strings.Cut(f, "=")
					args[k] = unquote(v)
				}
			}
		case "FROM":
			st := &dockerStage{line: l}
			for i, f := range fields[1:] {
				if strings.HasPrefix(f, "--") {
					continue
				}
				if st.from == "" {
					st.from = expandDockerVars(f, args)
				} else if strings.EqualFold(f, "AS") && i+2 < len(fields) {
					st.name = strings.ToLower(fields[i+2])
				}
			}
			st.needs = append(st.needs, strings.ToLower(st.from))
			stages = append(stages, st)
		case "COPY", "ADD":
			for _, f := range fields[1:] {
				if from, ok := strings.CutPrefix(f, "--from="); ok && len(stages) > 0 {
					cur := stages[len(stages)-1]
					cur.needs = append(cur.needs, strings.ToLower(from))
				}
			}
		}
	}
	// Only the final stage and what it is made from ship (06 §6.3); test stages do not.
	if len(stages) > 0 {
		stages[len(stages)-1].used = true
	}
	for i := len(stages) - 1; i >= 0; i-- {
		if !stages[i].used {
			continue
		}
		for _, need := range stages[i].needs {
			for j := 0; j < i; j++ {
				if need != "" && (stages[j].name == need || need == strconv.Itoa(j)) {
					stages[j].used = true
				}
			}
		}
	}
	return stages, lines
}

// stageImage follows "FROM build" to the image that stage was built on.
func stageImage(stages []*dockerStage, i int) string {
	for hops := 0; hops < 32; hops++ {
		found := -1
		for j := 0; j < i; j++ {
			if stages[j].name != "" && stages[j].name == strings.ToLower(stages[i].from) {
				found = j
			}
		}
		if found < 0 {
			break
		}
		i = found
	}
	return stages[i].from
}

// FinalImageOpenSSL returns the OpenSSL version of the image a Dockerfile produces ("" = unknown)
// and the local paths it copies into it.
func FinalImageOpenSSL(src []byte) (version string, copied []string) {
	stages, lines := dockerStages(string(src))
	if len(stages) == 0 {
		return "", nil
	}
	last := stages[len(stages)-1]
	for _, l := range lines {
		fields := strings.Fields(l.text)
		up := strings.ToUpper(fields[0])
		if l.num > last.line.num && (up == "COPY" || up == "ADD") && len(fields) > 2 && !strings.Contains(l.text, "--from=") {
			for _, f := range fields[1 : len(fields)-1] {
				if !strings.HasPrefix(f, "--") {
					copied = append(copied, path.Clean(strings.Trim(f, `[]",`)))
				}
			}
		}
	}
	return MapImageToOpenSSL(stageImage(stages, len(stages)-1)), copied
}

func scanDockerfile(src string) []Finding {
	var out []Finding
	stages, lines := dockerStages(src)
	for i, st := range stages {
		img := stageImage(stages, i)
		if !st.used || img != st.from || strings.EqualFold(img, "scratch") {
			continue // not shipped, built on a stage that is listed itself, or empty
		}
		scope := st.name
		if scope == "" {
			scope = "stage"
		}
		ossl := MapImageToOpenSSL(img)
		f := Finding{RuleID: "DOCKER-BASE", Kind: "library", Family: "TLS", Name: img, Directive: "FROM", Scope: scope,
			Posture: "depends", Confidence: "medium", Line: st.line.num, Evidence: trimLine(st.line.text), OpenSSLVer: ossl}
		switch {
		case ossl == "":
			f.Note = "OpenSSL version of this tag is not known"
		case bringsOwnTLS(img):
			f.Note = "the runtime in this image does not use the system OpenSSL " + ossl + "; its own version decides"
		case isOpenSSLBelow35(ossl):
			f.Posture, f.Confidence = "off-version", "high"
		default:
			f.Posture, f.Confidence = "on", "high"
		}
		out = append(out, f)
	}
	for _, l := range lines {
		if TurnsOffMLKEM(l.text) {
			out = append(out, Finding{
				RuleID: "GO-TLS-GODEBUG", Kind: "protocol-config", Family: "X25519MLKEM768",
				Name: "GODEBUG disables hybrid ML-KEM", Directive: "ENV",
				Posture: "off-explicit", Confidence: "high", Line: l.num, Evidence: trimLine(l.text),
			})
		} else if strings.Contains(l.text, "openssl-") && strings.Contains(l.text, ".tar.gz") {
			out = append(out, Finding{
				RuleID: "DOCKER-PKG-OSSL", Kind: "library", Family: "unknown",
				Name: "source-built OpenSSL", Directive: "RUN", Posture: "depends",
				Confidence: "medium", Line: l.num, Evidence: trimLine(l.text),
			})
		}
	}
	return out
}

// TurnsOffMLKEM reports a GODEBUG setting that removes X25519MLKEM768 from Go's TLS default.
// tlssecpmlkem=0 is not one: it only removes the two NIST-curve hybrids.
func TurnsOffMLKEM(s string) bool { return strings.Contains(s, "tlsmlkem=0") }

func imageParts(img string) (name, tag string) {
	img, _, _ = strings.Cut(strings.ToLower(img), "@")
	img = img[strings.LastIndex(img, "/")+1:]
	name, tag, _ = strings.Cut(img, ":")
	return name, tag
}

// bringsOwnTLS lists images whose runtime links its own TLS stack (06 §6.2).
func bringsOwnTLS(img string) bool {
	name, _ := imageParts(img)
	switch name {
	case "node", "golang", "deno", "bun", "eclipse-temurin", "openjdk", "amazoncorretto", "gradle", "maven":
		return true
	}
	return false
}

var alpineTagRe = regexp.MustCompile(`(?:^|[-_.])alpine-?(3\.\d+)(?:[-_.]|$)`)
var releaseOpenSSL = map[string]string{
	"buster": "1.1", "bullseye": "1.1", "bookworm": "3.0", "trixie": "3.5",
	"focal": "1.1", "jammy": "3.0", "noble": "3.0", "resolute": "3.5",
	"debian10": "1.1", "debian11": "1.1", "debian12": "3.0", "debian13": "3.5",
	"alpine3.17": "3.0", "alpine3.18": "3.1", "alpine3.19": "3.1", "alpine3.20": "3.3", "alpine3.21": "3.3",
	"alpine3.22": "3.5", "alpine3.23": "3.5", "alpine3.24": "3.5",
	"debian:10": "1.1", "debian:11": "1.1", "debian:12": "3.0", "debian:13": "3.5",
	"ubuntu:20.04": "1.1", "ubuntu:22.04": "3.0", "ubuntu:24.04": "3.0", "ubuntu:26.04": "3.5",
	"sles:16": "3.5", "sles:16.0": "3.5",
}

// MapImageToOpenSSL maps the distribution release behind an image tag to its OpenSSL series
// (06 §6.3). Tags that do not name the release (latest, 1.27, a digest) give "".
func MapImageToOpenSSL(img string) string {
	name, tag := imageParts(img)
	if name == "alpine" {
		p := strings.SplitN(tag, ".", 3)
		if len(p) >= 2 {
			return releaseOpenSSL["alpine"+p[0]+"."+p[1]]
		}
		return ""
	}
	if name == "debian" {
		tag, _, _ := strings.Cut(tag, "-")
		major, _, _ := strings.Cut(tag, ".")
		if v := releaseOpenSSL["debian:"+major]; v != "" {
			return v
		}
	}
	if name == "ubuntu" || name == "sles" {
		tag, _, _ := strings.Cut(tag, "-")
		if v := releaseOpenSSL[name+":"+tag]; v != "" {
			return v
		}
	}
	if m := alpineTagRe.FindStringSubmatch(tag); m != nil {
		return releaseOpenSSL["alpine"+m[1]]
	}
	for _, word := range strings.FieldsFunc(name+"-"+tag, func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
		if v := releaseOpenSSL[word]; v != "" {
			return v
		}
	}
	return ""
}
