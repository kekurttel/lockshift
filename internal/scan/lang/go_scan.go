package lang

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"strconv"
	"strings"
)

// GoModInfo carries module-level Go metadata feeding GO-TLS-GODEBUG (06 §5.1).
type GoModInfo struct {
	GoVersion      string // e.g. "1.23", "1.27.5"
	GodebugDisable bool   // true if tlsmlkem=0 or tlssecpmlkem=0
	GodebugDetail  string
}

var goPrefilter = NewPrefilter([]string{
	"crypto/", "x/crypto/", "golang-jwt/jwt", "go-jose", "lestrrat-go/jwx",
	"crewjam/saml", "goxmldsig", "openpgp", "filippo.io/age", "filippo.io/mlkem768",
	"cloudflare/circl", "aws-sdk-go", "cloud.google.com/go/kms", "tls.Config",
	"CurvePreferences", "MaxVersion", "MinVersion", "CipherSuites", "go:debug",
	"tlsmlkem", "tlssecpmlkem", "import \"C\"",
}, false)

// ScanGo parses a Go source file with go/parser + go/ast and runs all GO-* rules (06 §5.1).
// Returns findings, parseError (if syntax invalid), and whether the file was skipped by prefilter.
func ScanGo(src []byte, relPath string, gomod GoModInfo) ([]Finding, error, bool) {
	if !goPrefilter.Match(src, false) {
		return nil, nil, true
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, src, parser.ParseComments)
	if err != nil {
		return nil, err, false
	}

	var out []Finding
	lines := strings.Split(string(src), "\n")

	// Check //go:debug comments for tlsmlkem=0 / tlssecpmlkem=0 (GO-TLS-GODEBUG).
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			txt := strings.TrimSpace(c.Text)
			if strings.HasPrefix(txt, "//go:debug") && (strings.Contains(txt, "tlsmlkem=0") || strings.Contains(txt, "tlssecpmlkem=0")) {
				pos := fset.Position(c.Pos())
				out = append(out, Finding{
					RuleID:     "GO-TLS-GODEBUG",
					Lang:       "go",
					Kind:       "protocol-config",
					Family:     "X25519MLKEM768",
					Name:       "go:debug disables hybrid TLS KEM",
					Role:       "configure",
					Use:        "transport-kex",
					UseReason:  "U2: //go:debug TLS directive",
					Posture:    "off-explicit",
					Confidence: "high",
					Line:       pos.Line,
					Col:        pos.Column,
					Evidence:   txt,
					Note:       "hybrid ML-KEM disabled via //go:debug",
				})
			}
		}
	}

	// Build alias map: local package alias -> canonical import path.
	imports := make(map[string]string, len(file.Imports))
	importList := make([]string, 0, len(file.Imports))
	hasCGO := false
	for _, imp := range file.Imports {
		importPath, _ := strconv.Unquote(imp.Path.Value)
		if importPath == "C" {
			hasCGO = true
			continue
		}
		importList = append(importList, importPath)
		localName := path.Base(importPath)
		// Strip major version suffix (/v2, /v3, /v4, /v5).
		if strings.HasPrefix(localName, "v") && len(localName) == 2 && localName[1] >= '2' && localName[1] <= '9' {
			localName = path.Base(path.Dir(importPath))
		}
		if imp.Name != nil {
			if imp.Name.Name == "_" || imp.Name.Name == "." {
				continue
			}
			localName = imp.Name.Name
		}
		imports[localName] = importPath
	}

	// Collect package-level and local constants (simple literals only, 06 §1.2).
	consts := make(map[string]int)
	strConsts := make(map[string]string)
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i < len(vs.Values) {
					if v, ok := evalIntExpr(vs.Values[i], consts); ok {
						consts[name.Name] = v
					}
					if s, ok := evalStrExpr(vs.Values[i], strConsts); ok {
						strConsts[name.Name] = s
					}
				}
			}
		}
	}

	// Check shadowing: top-level func/type declarations that share an imported package name.
	shadowed := make(map[string]bool)
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil {
				shadowed[d.Name.Name] = true
			}
		case *ast.GenDecl:
			for _, s := range d.Specs {
				if ts, ok := s.(*ast.TypeSpec); ok {
					shadowed[ts.Name.Name] = true
				}
			}
		}
	}

	// Walk each top-level declaration tracking enclosing symbol and local bindings.
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			sym := d.Name.Name
			if d.Recv != nil && len(d.Recv.List) > 0 {
				sym = exprTypeName(d.Recv.List[0].Type) + "." + sym
			}
			if d.Body == nil {
				continue
			}
			localInts := copyIntMap(consts)
			localStrs := copyStrMap(strConsts)
			localShadow := copyBoolMap(shadowed)
			// Parameter names shadow imports locally.
			if d.Type.Params != nil {
				for _, fld := range d.Type.Params.List {
					for _, n := range fld.Names {
						localShadow[n.Name] = true
					}
				}
			}
			funcText := ""
			startPos := fset.Position(d.Body.Lbrace).Line - 1
			endPos := fset.Position(d.Body.Rbrace).Line
			if startPos >= 0 && endPos <= len(lines) && startPos < endPos {
				funcText = strings.Join(lines[startPos:endPos], "\n")
			}

			ast.Inspect(d.Body, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.AssignStmt:
					for i, lhs := range node.Lhs {
						id, ok := lhs.(*ast.Ident)
						if !ok || i >= len(node.Rhs) {
							continue
						}
						if v, ok := evalIntExpr(node.Rhs[i], localInts); ok {
							localInts[id.Name] = v
						}
						if s, ok := evalStrExpr(node.Rhs[i], localStrs); ok {
							localStrs[id.Name] = s
						}
					}
				case *ast.CallExpr:
					if fs := matchGoCall(node, fset, imports, localShadow, localInts, localStrs, sym, importList, funcText, lines); len(fs) > 0 {
						out = append(out, fs...)
					}
				case *ast.CompositeLit:
					if fs := matchGoComposite(node, fset, imports, localShadow, localInts, localStrs, sym, importList, lines, gomod); len(fs) > 0 {
						out = append(out, fs...)
					}
				}
				return true
			})

		case *ast.GenDecl:
			if d.Tok == token.VAR {
				ast.Inspect(d, func(n ast.Node) bool {
					if cl, ok := n.(*ast.CompositeLit); ok {
						if fs := matchGoComposite(cl, fset, imports, shadowed, consts, strConsts, "<pkg>", importList, lines, gomod); len(fs) > 0 {
							out = append(out, fs...)
						}
					}
					return true
				})
			}
		}
	}

	// CGO preamble scanned with C rules (06 §5.1).
	if hasCGO {
		for _, cg := range file.Comments {
			if strings.Contains(cg.Text(), "#include") {
				cFindings := ScanLexed("c", []byte(cg.Text()), relPath)
				for _, cf := range cFindings {
					cf.Note = "via cgo preamble: " + cf.Note
					out = append(out, cf)
				}
			}
		}
	}

	return out, nil, false
}

func matchGoCall(call *ast.CallExpr, fset *token.FileSet, imports map[string]string, shadowed map[string]bool, ints map[string]int, strs map[string]string, sym string, importList []string, funcText string, lines []string) []Finding {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	ident, ok := sel.X.(*ast.Ident)
	if !ok {
		// Handle chained call like ecdh.P256().GenerateKey(...)
		if innerCall, ok := sel.X.(*ast.CallExpr); ok {
			if innerSel, ok := innerCall.Fun.(*ast.SelectorExpr); ok {
				if pkgID, ok := innerSel.X.(*ast.Ident); ok && !shadowed[pkgID.Name] {
					impPath := imports[pkgID.Name]
					if impPath == "crypto/ecdh" && sel.Sel.Name == "GenerateKey" {
						curve := NormaliseCurve(innerSel.Sel.Name)
						fam := "ECDH"
						bits := 0
						if innerSel.Sel.Name == "X25519" {
							fam, curve, bits = "XDH", "X25519", 256
						}
						pos := fset.Position(call.Pos())
						return []Finding{{
							RuleID: "GO-ECDH-GEN", Lang: "go", Kind: "key-exchange",
							Family: fam, Name: "ecdh." + innerSel.Sel.Name + ".GenerateKey",
							Curve: curve, Bits: bits, Role: "generate", Confidence: "high",
							Line: pos.Line, Col: pos.Column, Symbol: sym,
							Evidence: lineAt(lines, pos.Line),
						}}
					}
				}
			}
		}
		return nil
	}
	if shadowed[ident.Name] {
		return nil
	}
	impPath, ok := imports[ident.Name]
	if !ok {
		return nil
	}
	fn := sel.Sel.Name
	pos := fset.Position(call.Pos())
	ev := lineAt(lines, pos.Line)
	mk := func(ruleID, kind, family, role string) Finding {
		return Finding{
			RuleID: ruleID, Lang: "go", Kind: kind, Family: family,
			Name: impPath + "." + fn, Role: role, Confidence: "high",
			Line: pos.Line, Col: pos.Column, Symbol: sym, Evidence: ev,
		}
	}

	switch impPath {
	case "crypto/rsa":
		switch fn {
		case "GenerateKey":
			f := mk("GO-RSA-GEN", "private-key", "RSA", "generate")
			if len(call.Args) >= 2 {
				if b, ok := evalIntExpr(call.Args[1], ints); ok {
					f.Bits = b
					f.Broken = b > 0 && b < 2048
				} else {
					f.ParamsUnresolved = inferUnresolvedReason(call.Args[1])
				}
			}
			return []Finding{f}
		case "GenerateMultiPrimeKey":
			f := mk("GO-RSA-GEN", "private-key", "RSA", "generate")
			if len(call.Args) >= 3 {
				if b, ok := evalIntExpr(call.Args[2], ints); ok {
					f.Bits = b
					f.Broken = b > 0 && b < 2048
				} else {
					f.ParamsUnresolved = inferUnresolvedReason(call.Args[2])
				}
			}
			return []Finding{f}
		case "EncryptOAEP", "EncryptOAEPWithOptions", "EncryptPKCS1v15":
			f := mk("GO-RSA-ENC", "public-key-encryption", "RSA", "encrypt")
			return []Finding{f}
		case "DecryptOAEP", "DecryptPKCS1v15", "DecryptPKCS1v15SessionKey":
			f := mk("GO-RSA-DEC", "public-key-encryption", "RSA", "decrypt")
			return []Finding{f}
		case "SignPKCS1v15", "SignPSS":
			f := mk("GO-RSA-SIG", "signature", "RSA", "sign")
			if len(call.Args) >= 3 && isWeakCryptoHash(call.Args[2]) {
				f.Broken = true
				f.Note = "weak hash (MD5/SHA-1) in RSA signature"
			}
			return []Finding{f}
		case "VerifyPKCS1v15", "VerifyPSS":
			f := mk("GO-RSA-VER", "signature", "RSA", "verify")
			if len(call.Args) >= 2 && isWeakCryptoHash(call.Args[1]) {
				f.Broken = true
			}
			return []Finding{f}
		}

	case "crypto/ecdsa":
		switch fn {
		case "GenerateKey":
			f := mk("GO-ECDSA-GEN", "signature", "ECDSA", "generate")
			if len(call.Args) >= 1 {
				if c := extractGoCurve(call.Args[0]); c != "" {
					f.Curve = c
				} else {
					f.ParamsUnresolved = inferUnresolvedReason(call.Args[0])
				}
			}
			return []Finding{f}
		case "Sign", "SignASN1":
			f := mk("GO-ECDSA-SIG", "signature", "ECDSA", "sign")
			f.ParamsUnresolved = "unknown"
			return []Finding{f}
		case "Verify", "VerifyASN1":
			f := mk("GO-ECDSA-VER", "signature", "ECDSA", "verify")
			f.ParamsUnresolved = "unknown"
			return []Finding{f}
		}

	case "crypto/ed25519":
		switch fn {
		case "GenerateKey", "NewKeyFromSeed":
			f := mk("GO-ED25519-GEN", "signature", "EdDSA", "generate")
			f.Curve = "Ed25519"
			f.Bits = 256
			return []Finding{f}
		case "Sign":
			f := mk("GO-ED25519-SIG", "signature", "EdDSA", "sign")
			f.Curve = "Ed25519"
			f.Bits = 256
			return []Finding{f}
		case "Verify", "VerifyWithOptions":
			f := mk("GO-ED25519-VER", "signature", "EdDSA", "verify")
			f.Curve = "Ed25519"
			f.Bits = 256
			return []Finding{f}
		}

	case "crypto/dsa":
		switch fn {
		case "GenerateParameters":
			f := mk("GO-DSA-GEN", "signature", "DSA", "generate")
			f.Weak = true
			if len(call.Args) >= 3 && strings.Contains(exprString(call.Args[2]), "L1024") {
				f.Bits = 1024
				f.Broken = true
			}
			return []Finding{f}
		case "GenerateKey":
			f := mk("GO-DSA-GEN", "signature", "DSA", "generate")
			f.Weak = true
			return []Finding{f}
		case "Sign":
			f := mk("GO-DSA-SIG", "signature", "DSA", "sign")
			f.Weak = true
			return []Finding{f}
		case "Verify":
			f := mk("GO-DSA-VER", "signature", "DSA", "verify")
			f.Weak = true
			return []Finding{f}
		}

	case "crypto/elliptic":
		if fn == "GenerateKey" {
			f := mk("GO-ECDH-GEN", "key-exchange", "ECDH", "generate")
			if len(call.Args) >= 1 {
				if c := extractGoCurve(call.Args[0]); c != "" {
					f.Curve = c
				} else {
					f.ParamsUnresolved = inferUnresolvedReason(call.Args[0])
				}
			}
			return []Finding{f}
		}

	case "golang.org/x/crypto/curve25519":
		if fn == "X25519" || fn == "ScalarMult" {
			f := mk("GO-ECDH-KEX", "key-exchange", "XDH", "agree")
			f.Curve = "X25519"
			f.Bits = 256
			return []Finding{f}
		}

	case "golang.org/x/crypto/nacl/box":
		switch fn {
		case "Seal", "Open", "SealAnonymous", "OpenAnonymous", "Precompute":
			f := mk("GO-NACL-ENC", "public-key-encryption", "XDH", "encrypt")
			f.Curve = "X25519"
			f.Bits = 256
			return []Finding{f}
		}

	case "crypto/hpke":
		if fn == "DHKEM" && len(call.Args) >= 1 {
			c := extractGoCurve(call.Args[0])
			if strings.Contains(strings.ToUpper(c), "MLKEM") {
				f := mk("GO-MLKEM-PQC", "pqc", "ML-KEM", "agree")
				f.PQC = true
				return []Finding{f}
			}
			f := mk("GO-HPKE-ENC", "public-key-encryption", "ECDH", "encrypt")
			f.Curve = c
			return []Finding{f}
		}
		if strings.Contains(strings.ToUpper(fn), "MLKEM") {
			f := mk("GO-MLKEM-PQC", "pqc", "ML-KEM", "agree")
			f.PQC = true
			return []Finding{f}
		}

	case "crypto/x509":
		switch fn {
		case "CreateCertificate":
			f := mk("GO-X509-CERT", "certificate", "unknown", "issue")
			f.Use = "transport-auth"
			return []Finding{f}
		case "ParsePKCS1PrivateKey", "ParseECPrivateKey", "ParsePKCS8PrivateKey":
			f := mk("GO-KEY-LOAD", "private-key", "unknown", "load")
			if fn == "ParsePKCS1PrivateKey" {
				f.Family = "RSA"
			} else if fn == "ParseECPrivateKey" {
				f.Family = "ECDSA"
				f.ParamsUnresolved = "unknown"
			}
			return []Finding{f}
		}

	case "crypto/tls":
		if fn == "LoadX509KeyPair" || fn == "X509KeyPair" {
			f := mk("GO-KEY-LOAD", "private-key", "unknown", "load")
			return []Finding{f}
		}

	case "golang.org/x/crypto/ssh":
		if strings.HasPrefix(fn, "ParsePrivateKey") {
			f := mk("GO-KEY-LOAD", "private-key", "unknown", "load")
			return []Finding{f}
		}

	case "crypto/mlkem", "filippo.io/mlkem768":
		f := mk("GO-MLKEM-PQC", "pqc", "ML-KEM", "agree")
		f.PQC = true
		return []Finding{f}

	case "crypto/mldsa":
		f := mk("GO-MLDSA-PQC", "pqc", "ML-DSA", "sign")
		f.PQC = true
		return []Finding{f}

	case "filippo.io/age":
		switch fn {
		case "GenerateX25519Identity", "ParseX25519Recipient":
			f := mk("GO-AGE-ENC", "public-key-encryption", "XDH", "encrypt")
			f.Curve = "X25519"
			f.Bits = 256
			return []Finding{f}
		case "GenerateHybridIdentity", "ParseHybridRecipient":
			f := mk("GO-AGE-ENC", "pqc", "X25519MLKEM768", "encrypt")
			f.PQC = true
			return []Finding{f}
		}

	case "crypto/md5", "crypto/sha1":
		if fn == "Sum" || fn == "New" {
			purpose, reason := WeakHashPurpose(ev, funcText, false)
			if purpose == "non-security" {
				return nil
			}
			fam := "MD5"
			if impPath == "crypto/sha1" {
				fam = "SHA-1"
			}
			f := mk("GO-HASH-WEAK", "hash", fam, "none")
			f.Use = "none"
			f.Weak = true
			f.Confidence = "medium"
			if purpose == "unknown" {
				f.Confidence = "low"
			}
			f.Note = reason
			return []Finding{f}
		}

	case "crypto/des", "crypto/rc4":
		fam := "DES"
		if impPath == "crypto/rc4" {
			fam = "RC4"
		} else if fn == "NewTripleDESCipher" {
			fam = "3DES"
		}
		f := mk("GO-3DES-WEAK", "symmetric", fam, "none")
		f.Use = "none"
		f.Broken = fam == "DES" || fam == "RC4"
		f.Weak = fam == "3DES"
		return []Finding{f}
	}

	// JWT libraries (golang-jwt/jwt, go-jose, lestrrat-go/jwx)
	if strings.Contains(impPath, "golang-jwt/jwt") || strings.Contains(impPath, "dgrijalva/jwt-go") {
		if fn == "NewWithClaims" && len(call.Args) >= 1 {
			m := exprString(call.Args[0])
			if fam, name, isAsym, isNone := classifyJWTMethod(m); isNone {
				f := mk("GO-JWT-TOK", "token", "none", "sign")
				f.Broken = true
				f.Use = "token"
				f.Name = "none"
				return []Finding{f}
			} else if isAsym {
				f := mk("GO-JWT-TOK", "token", fam, "sign")
				f.Use = "token"
				f.Name = name
				return []Finding{f}
			}
		}
		if fn == "WithValidMethods" {
			f := mk("GO-JWT-TOK", "token", "unknown", "verify")
			f.Use = "token"
			f.Confidence = "medium"
			return []Finding{f}
		}
	}

	if strings.Contains(impPath, "go-jose") {
		if fn == "NewEncrypter" {
			f := mk("GO-JWE-ENC", "public-key-encryption", "unknown", "encrypt")
			f.Use = "data-encryption"
			f.Confidence = "medium"
			return []Finding{f}
		}
		if fn == "ParseSigned" {
			f := mk("GO-JWT-TOK", "token", "unknown", "verify")
			f.Use = "token"
			f.Confidence = "medium"
			return []Finding{f}
		}
	}

	if strings.Contains(impPath, "crewjam/saml") || strings.Contains(impPath, "goxmldsig") {
		if fn == "SetSignatureMethod" {
			f := mk("GO-SAML-TOK", "token", "RSA", "sign")
			f.Use = "token"
			return []Finding{f}
		}
	}

	if strings.Contains(impPath, "openpgp") {
		switch fn {
		case "Encrypt":
			f := mk("GO-PGP-ENC", "public-key-encryption", "unknown", "encrypt")
			return []Finding{f}
		case "Sign", "ArmoredDetachSign", "DetachSign":
			f := mk("GO-PGP-SIG", "signature", "unknown", "sign")
			return []Finding{f}
		case "NewEntity":
			f := mk("GO-PGP-ENC", "private-key", "RSA", "generate")
			return []Finding{f}
		}
	}

	if strings.Contains(impPath, "cloudflare/circl/kem") {
		f := mk("GO-MLKEM-PQC", "pqc", "ML-KEM", "agree")
		f.PQC = true
		return []Finding{f}
	}
	if strings.Contains(impPath, "cloudflare/circl/sign") {
		f := mk("GO-MLDSA-PQC", "pqc", "ML-DSA", "sign")
		f.PQC = true
		return []Finding{f}
	}

	_ = importList
	return nil
}

func matchGoComposite(cl *ast.CompositeLit, fset *token.FileSet, imports map[string]string, shadowed map[string]bool, ints map[string]int, strs map[string]string, sym string, importList []string, lines []string, gomod GoModInfo) []Finding {
	sel, ok := cl.Type.(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	pkgID, ok := sel.X.(*ast.Ident)
	if !ok || shadowed[pkgID.Name] {
		return nil
	}
	impPath := imports[pkgID.Name]
	pos := fset.Position(cl.Pos())
	ev := lineAt(lines, pos.Line)
	var out []Finding

	// tls.Config{...}
	if impPath == "crypto/tls" && sel.Sel.Name == "Config" {
		for _, elt := range cl.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			keyID, ok := kv.Key.(*ast.Ident)
			if !ok {
				continue
			}
			kp := fset.Position(kv.Pos())
			switch keyID.Name {
			case "CurvePreferences":
				valText := exprString(kv.Value)
				hasPQ := strings.Contains(valText, "X25519MLKEM768") || strings.Contains(valText, "SecP256r1MLKEM768") ||
					strings.Contains(valText, "SecP384r1MLKEM1024") || strings.Contains(valText, "MLKEM1024") ||
					strings.Contains(valText, "4588") || strings.Contains(valText, "4587") || strings.Contains(valText, "4589")
				rule := "GO-TLS-GROUPS-OFF"
				posture := "off-explicit"
				fam := "ECDH"
				curve := ""
				if !hasPQ {
					switch {
					case strings.Contains(valText, "X25519"):
						fam, curve = "X25519", "X25519"
					case strings.Contains(valText, "CurveP256"):
						fam, curve = "P-256", "P-256"
					case strings.Contains(valText, "CurveP384"):
						fam, curve = "P-384", "P-384"
					case strings.Contains(valText, "CurveP521"):
						fam, curve = "P-521", "P-521"
					}
				}
				if hasPQ {
					rule = "GO-TLS-GROUPS-ON"
					posture = "on"
					fam = "X25519MLKEM768"
				}
				out = append(out, Finding{
					RuleID: rule, Lang: "go", Kind: "protocol-config", Family: fam, Curve: curve,
					Name: "tls.Config.CurvePreferences", Role: "configure",
					Use: "transport-kex", UseReason: "U2: TLS config",
					Posture: posture, Confidence: "high", PQC: hasPQ,
					Line: kp.Line, Col: kp.Column, Symbol: sym, Evidence: lineAt(lines, kp.Line),
				})
			case "MaxVersion":
				valText := exprString(kv.Value)
				if strings.Contains(valText, "VersionTLS12") || strings.Contains(valText, "VersionTLS11") || strings.Contains(valText, "VersionTLS10") {
					out = append(out, Finding{
						RuleID: "GO-TLS-MAX12", Lang: "go", Kind: "protocol-config", Family: "TLS",
						Name: "tls.Config.MaxVersion <= TLS 1.2", Role: "configure",
						Use: "transport-kex", UseReason: "U2: TLS config",
						Posture: "off-protocol", Confidence: "high",
						Broken: strings.Contains(valText, "11") || strings.Contains(valText, "10"),
						Line: kp.Line, Col: kp.Column, Symbol: sym, Evidence: lineAt(lines, kp.Line),
					})
				}
			case "MinVersion":
				valText := exprString(kv.Value)
				if strings.Contains(valText, "VersionTLS11") || strings.Contains(valText, "VersionTLS10") || strings.Contains(valText, "VersionSSL30") {
					out = append(out, Finding{
						RuleID: "GO-TLS-OLD-WEAK", Lang: "go", Kind: "protocol-config", Family: "TLS",
						Name: "tls.Config.MinVersion < TLS 1.2", Role: "configure",
						Use: "transport-kex", UseReason: "U2: TLS config",
						Posture: "off-protocol", Confidence: "high", Broken: true,
						Line: kp.Line, Col: kp.Column, Symbol: sym, Evidence: lineAt(lines, kp.Line),
					})
				}
			case "CipherSuites":
				valText := exprString(kv.Value)
				if strings.Contains(valText, "TLS_RSA_WITH_") {
					out = append(out, Finding{
						RuleID: "GO-TLS-RSAKT", Lang: "go", Kind: "protocol-config", Family: "RSA",
						Name: "TLS_RSA_WITH_* (no forward secrecy)", Role: "configure",
						Use: "transport-kex", UseReason: "U2: TLS cipher suites",
						Posture: "off-protocol", Confidence: "high",
						Line: kp.Line, Col: kp.Column, Symbol: sym, Evidence: lineAt(lines, kp.Line),
					})
				}
			}
		}
		if gomod.GodebugDisable || (gomod.GoVersion != "" && isGoBelow124(gomod.GoVersion)) {
			detail := gomod.GodebugDetail
			if detail == "" {
				detail = "go.mod go line " + gomod.GoVersion + " < 1.24 disables hybrid X25519MLKEM768 by default"
			}
			out = append(out, Finding{
				RuleID: "GO-TLS-GODEBUG", Lang: "go", Kind: "protocol-config", Family: "X25519MLKEM768",
				Name: "GO-TLS-GODEBUG", Role: "configure", Use: "transport-kex",
				UseReason: "U2: Go runtime default gate", Posture: "off-version", Confidence: "high",
				Line: pos.Line, Col: pos.Column, Symbol: sym, Evidence: ev, Note: detail,
			})
		}
		return out
	}

	// ssh.Config{KeyExchanges: ...}
	if impPath == "golang.org/x/crypto/ssh" && sel.Sel.Name == "Config" {
		for _, elt := range cl.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			if keyID, ok := kv.Key.(*ast.Ident); ok && keyID.Name == "KeyExchanges" {
				valText := exprString(kv.Value)
				hasPQ := strings.Contains(valText, "mlkem768x25519-sha256")
				posture := "off-explicit"
				if hasPQ {
					posture = "on"
				}
				kp := fset.Position(kv.Pos())
				out = append(out, Finding{
					RuleID: "GO-SSH-KEX", Lang: "go", Kind: "protocol-config", Family: "X25519MLKEM768",
					Name: "ssh.Config.KeyExchanges", Role: "configure", Use: "transport-kex",
					UseReason: "U2: SSH config", Posture: posture, Confidence: "high", PQC: hasPQ,
					Line: kp.Line, Col: kp.Column, Symbol: sym, Evidence: lineAt(lines, kp.Line),
				})
			}
		}
	}

	// AWS KMS CreateKeyInput{KeySpec, KeyUsage}
	if strings.Contains(impPath, "service/kms") && sel.Sel.Name == "CreateKeyInput" {
		keySpec, keyUsage := "", ""
		for _, elt := range cl.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			if k, ok := kv.Key.(*ast.Ident); ok {
				if k.Name == "KeySpec" {
					keySpec = exprString(kv.Value)
				} else if k.Name == "KeyUsage" {
					keyUsage = exprString(kv.Value)
				}
			}
		}
		if keySpec != "" {
			fam := "unknown"
			if strings.Contains(keySpec, "RSA") {
				fam = "RSA"
			} else if strings.Contains(keySpec, "ECC") {
				fam = "ECDSA"
			} else if strings.Contains(keySpec, "ML_DSA") {
				fam = "ML-DSA"
			} else if strings.Contains(keySpec, "ML_KEM") {
				fam = "ML-KEM"
			}
			f := Finding{
				RuleID: "GO-KMS-GEN", Lang: "go", Kind: "private-key", Family: fam,
				Name: keySpec, Role: "generate", Confidence: "high",
				Line: pos.Line, Col: pos.Column, Symbol: sym, Evidence: ev,
			}
			if strings.Contains(keyUsage, "ENCRYPT_DECRYPT") {
				f.Use = "data-encryption"
			} else {
				f.Use = "unknown"
			}
			out = append(out, f)
		}
	}

	// jose.Recipient{Algorithm: ...}
	if strings.Contains(impPath, "go-jose") && sel.Sel.Name == "Recipient" {
		for _, elt := range cl.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Algorithm" {
				alg := exprString(kv.Value)
				if strings.Contains(alg, "RSA_OAEP") || strings.Contains(alg, "RSA1_5") || strings.Contains(alg, "ECDH_ES") {
					fam := "RSA"
					if strings.Contains(alg, "ECDH") {
						fam = "ECDH"
					}
					out = append(out, Finding{
						RuleID: "GO-JWE-ENC", Lang: "go", Kind: "public-key-encryption", Family: fam,
						Name: alg, Role: "encrypt", Use: "data-encryption", UseReason: "U3: JWE alg",
						Confidence: "high", Line: pos.Line, Col: pos.Column, Symbol: sym, Evidence: ev,
					})
				}
			}
		}
	}

	_ = ints
	_ = strs
	_ = importList
	return out
}

func isGoBelow124(ver string) bool {
	parts := strings.Split(strings.TrimPrefix(ver, "go"), ".")
	if len(parts) < 2 {
		return false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return maj < 1 || (maj == 1 && min < 24)
}

func classifyJWTMethod(expr string) (fam, name string, isAsym, isNone bool) {
	switch {
	case strings.Contains(expr, "SigningMethodNone"):
		return "none", "none", false, true
	case strings.Contains(expr, "SigningMethodRS"), strings.Contains(expr, "SigningMethodPS"):
		return "RSA", expr, true, false
	case strings.Contains(expr, "SigningMethodES"):
		return "ECDSA", expr, true, false
	case strings.Contains(expr, "SigningMethodEdDSA"):
		return "EdDSA", expr, true, false
	}
	return "", "", false, false
}

func extractGoCurve(e ast.Expr) string {
	s := exprString(e)
	for _, c := range []string{"P256", "P384", "P521", "P224", "X25519", "X448", "MLKEM768", "MLKEM1024"} {
		if strings.Contains(s, c) {
			if norm := NormaliseCurve(c); norm != "" {
				return norm
			}
			return c
		}
	}
	return ""
}

func isWeakCryptoHash(e ast.Expr) bool {
	s := exprString(e)
	return strings.Contains(s, "crypto.MD5") || strings.Contains(s, "crypto.SHA1") || strings.Contains(s, "MD5") || strings.Contains(s, "SHA1")
}

func inferUnresolvedReason(e ast.Expr) string {
	s := exprString(e)
	if strings.Contains(s, "Getenv") || strings.Contains(s, "LookupEnv") {
		return "env"
	}
	if _, ok := e.(*ast.CallExpr); ok {
		return "call"
	}
	return "parameter"
}

func evalIntExpr(e ast.Expr, env map[string]int) (int, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind == token.INT {
			n, err := strconv.Atoi(strings.ReplaceAll(v.Value, "_", ""))
			return n, err == nil
		}
	case *ast.Ident:
		n, ok := env[v.Name]
		return n, ok
	case *ast.ParenExpr:
		return evalIntExpr(v.X, env)
	}
	return 0, false
}

func evalStrExpr(e ast.Expr, env map[string]string) (string, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind == token.STRING {
			s, err := strconv.Unquote(v.Value)
			return s, err == nil
		}
	case *ast.Ident:
		s, ok := env[v.Name]
		return s, ok
	}
	return "", false
}

func exprString(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.BasicLit:
		return v.Value
	case *ast.SelectorExpr:
		return exprString(v.X) + "." + v.Sel.Name
	case *ast.CallExpr:
		args := make([]string, 0, len(v.Args))
		for _, a := range v.Args {
			args = append(args, exprString(a))
		}
		return exprString(v.Fun) + "(" + strings.Join(args, ",") + ")"
	case *ast.CompositeLit:
		elts := make([]string, 0, len(v.Elts))
		for _, el := range v.Elts {
			elts = append(elts, exprString(el))
		}
		return "{" + strings.Join(elts, ",") + "}"
	case *ast.KeyValueExpr:
		return exprString(v.Key) + ":" + exprString(v.Value)
	case *ast.UnaryExpr:
		return v.Op.String() + exprString(v.X)
	}
	return ""
}

func exprTypeName(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.StarExpr:
		return exprTypeName(v.X)
	case *ast.Ident:
		return v.Name
	}
	return ""
}

func lineAt(lines []string, lineNum int) string {
	if lineNum < 1 || lineNum > len(lines) {
		return ""
	}
	s := strings.TrimSpace(lines[lineNum-1])
	if len(s) > 160 {
		return s[:160]
	}
	return s
}

func copyIntMap(m map[string]int) map[string]int {
	c := make(map[string]int, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

func copyStrMap(m map[string]string) map[string]string {
	c := make(map[string]string, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

func copyBoolMap(m map[string]bool) map[string]bool {
	c := make(map[string]bool, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}
