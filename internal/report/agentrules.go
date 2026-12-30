package report

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kekurttel/lockshift/internal/model"
)

// RenderAgentRules generates a crisp, self-contained Markdown guardrail block
// suitable for AGENTS.md or CLAUDE.md, customized with the workspace's active
// profile(s), detected technology stacks, and hard PQC migration safety rules.
// Supports English ("en", default) and Turkish ("tr").
func RenderAgentRules(in ReportInput) ([]byte, error) {
	if in.Inventory == nil {
		return nil, fmt.Errorf("nil inventory")
	}

	lang := normalizeLang(in.Lang)
	isTR := lang == "tr"
	s := ComputeSummary(in)
	stacks := detectStacks(in.Inventory)

	name := escMD(sanitizeExportText(s.WorkspaceName))
	profiles := escMD(sanitizeExportText(s.ProfilesDisplay))
	planDate := escMD(sanitizeExportText(s.ProfileDate))
	kbDate := escMD(sanitizeExportText(s.KBDate))
	if kbDate == "" {
		kbDate = "unknown"
	}

	var b strings.Builder

	if isTR {
		fmt.Fprintf(&b, "# Kriptografi Koruma Kuralları (Lockshift)\n\n")
		fmt.Fprintf(&b, "Bu bloğu `AGENTS.md` veya `CLAUDE.md` dosyanıza ekleyin. Kriptografi, TLS, SSH, sertifika veya anahtar yönetimi içeren her değişiklikte geçerlidir.\n\n")

		fmt.Fprintf(&b, "## Çalışma Alanı Bağlamı\n\n")
		fmt.Fprintf(&b, "- **Çalışma alanı:** %s\n", name)
		fmt.Fprintf(&b, "- **Aktif profil(ler):** `%s` (planlama hedefi: `%s`)\n", profiles, planDate)
		fmt.Fprintf(&b, "- **Bilgi tabanı kontrol tarihi:** `%s` (yaş: %d gün)\n", kbDate, s.KBAgeDays)
		if len(stacks) > 0 {
			fmt.Fprintf(&b, "- **Algılanan yığınlar:** %s\n", strings.Join(stacks, ", "))
		} else {
			fmt.Fprintf(&b, "- **Algılanan yığınlar:** henüz algılanmadı (`lockshift scan` çalıştırın)\n")
		}
		if s.CoverageComplete {
			fmt.Fprintf(&b, "- **Tarama kapsamı:** `TAM` (%%%d — %d/%d dosya)\n", s.CoveragePercent, s.FilesParsed, s.FilesSeen)
		} else {
			fmt.Fprintf(&b, "- **Tarama kapsamı:** `EKSİK` (%%%d — %d/%d dosya; taranmamış alanlar temiz sayılmaz)\n", s.CoveragePercent, s.FilesParsed, s.FilesSeen)
		}

		writeAgentRulesAlerts(&b, s, true)

		fmt.Fprintf(&b, "\n## Değişmez Kurallar\n\n")
		fmt.Fprintf(&b, "1. **Hibrit anahtar değişimi varsayılandır:** TLS 1.3 için `X25519MLKEM768` kullanın; hibrit grupları sessizce yalnızca klasik moda düşürmeyin.\n")
		fmt.Fprintf(&b, "2. **OpenSSL 3.5+ sözdizimi:** Grup listelerinde tercih sırası ayırıcısı olarak `:` değil **`/`** kullanın (ör. `Groups = X25519MLKEM768 / X25519:prime256v1`).\n")
		fmt.Fprintf(&b, "3. **`ML-KEM-512` önermeyin veya yapılandırmayın:** Varsayılan olarak `ML-KEM-768` (`X25519MLKEM768`) veya CNSA 2.0 profillerinde `ML-KEM-1024` tercih edin.\n")
		fmt.Fprintf(&b, "4. **Özel anahtarları asla açığa çıkarmayın:** Özel anahtar içeriğini (`.key`, `.pem`, `.p12`, `.pfx`, `.jks`, PKCS#8, OpenSSH/PGP özel blokları) okumayın, yazdırmayın, loglamayın veya commit etmeyin; yalnızca meta veri/parmak izi ile anın.\n")
		fmt.Fprintf(&b, "5. **Birleştirme öncesi `lockshift ci` çalıştırın:** Kriptografi veya protokol ayarlarını değiştiren her PR/commit öncesi `lockshift ci` geçmeli; `.lockshift/` kanıt kayıtlarını ve `back.patch` dosyalarını silmeyin.\n")
		fmt.Fprintf(&b, "6. **Dürüst dil kullanın — korku pompalaması ve sertifikasyon iddiası yasak:** \"kuantuma dayanıklı\", \"%%100 güvenli\", \"kırılamaz\" veya \"sertifikalı\" ifadelerini kullanmayın. RSA-2048 ve ECC-256'yı bugün kamuya açık olarak kırılmış gibi sunmayın; Aralık 2026 256-bit eğri uyarılarını ihtiyat tavsiyesi olarak ele alın. Planlama tarihlerini Q-day tahmini gibi göstermeyin.\n")
		fmt.Fprintf(&b, "7. **Onaysız ağ taraması yapmayın:** Kullanıcı açıkça onaylamadıkça uzak sunuculara probe göndermeyin.\n")

		if hints := stackHints(stacks, true); len(hints) > 0 {
			fmt.Fprintf(&b, "\n## Algılanan Yığın Notları\n\n")
			for _, h := range hints {
				fmt.Fprintf(&b, "- %s\n", h)
			}
		}

		fmt.Fprintf(&b, "\n## Değişiklik Sonrası Kontrol Listesi\n\n")
		fmt.Fprintf(&b, "- [ ] `lockshift scan` çalıştırıldı ve kapsam boşlukları incelendi.\n")
		fmt.Fprintf(&b, "- [ ] Yama üretildiyse `lockshift rehearse` ve `lockshift back --rehearse` doğrulandı.\n")
		fmt.Fprintf(&b, "- [ ] Birleştirme öncesi `lockshift ci` çalıştırıldı.\n")
		fmt.Fprintf(&b, "- [ ] Uygulama sonrası `lockshift prove` ile sonuç kanıtlandı.\n")
		fmt.Fprintf(&b, "\n> **Sorumluluk reddi:** %s\n", DisclaimerTR)
		return []byte(b.String()), nil
	}

	fmt.Fprintf(&b, "# Cryptographic Guardrails (Lockshift)\n\n")
	fmt.Fprintf(&b, "Drop this block into `AGENTS.md` or `CLAUDE.md`. Apply it to every change touching cryptography, TLS, SSH, certificates, or key handling.\n\n")

	fmt.Fprintf(&b, "## Workspace Context\n\n")
	fmt.Fprintf(&b, "- **Workspace:** %s\n", name)
	fmt.Fprintf(&b, "- **Active profile(s):** `%s` (planning target: `%s`)\n", profiles, planDate)
	fmt.Fprintf(&b, "- **Knowledge base checked:** `%s` (age: %s)\n", kbDate, count(s.KBAgeDays, "day", "days"))
	if len(stacks) > 0 {
		fmt.Fprintf(&b, "- **Detected stacks:** %s\n", strings.Join(stacks, ", "))
	} else {
		fmt.Fprintf(&b, "- **Detected stacks:** none detected yet (run `lockshift scan`)\n")
	}
	if s.CoverageComplete {
		fmt.Fprintf(&b, "- **Scan coverage:** `COMPLETE` (%d%% — %d/%d files)\n", s.CoveragePercent, s.FilesParsed, s.FilesSeen)
	} else {
		fmt.Fprintf(&b, "- **Scan coverage:** `INCOMPLETE` (%d%% — %d/%d files; uninspected scope is not cleared)\n", s.CoveragePercent, s.FilesParsed, s.FilesSeen)
	}

	writeAgentRulesAlerts(&b, s, false)

	fmt.Fprintf(&b, "\n## Hard Rules\n\n")
	fmt.Fprintf(&b, "1. **Hybrid key establishment by default:** Use `X25519MLKEM768` for TLS 1.3; do not silently downgrade hybrid group lists to classical-only.\n")
	fmt.Fprintf(&b, "2. **OpenSSL 3.5+ syntax:** Use **`/`** (not `:`) to separate fallback groups (e.g., `Groups = X25519MLKEM768 / X25519:prime256v1`).\n")
	fmt.Fprintf(&b, "3. **Never recommend or configure `ML-KEM-512`:** Use `ML-KEM-768` (`X25519MLKEM768`), or `ML-KEM-1024` for CNSA 2.0 profiles.\n")
	fmt.Fprintf(&b, "4. **Never expose private keys:** Do not read, log, print, commit, or paste private key material (`.key`, `.pem`, `.p12`, `.pfx`, `.jks`, PKCS#8, OpenSSH/PGP private blocks). Reference keys by metadata or fingerprint only.\n")
	fmt.Fprintf(&b, "5. **Run `lockshift ci` before merging:** Every change touching cryptography, TLS, SSH, certificates, or key handling must pass `lockshift ci`; preserve `.lockshift/` evidence and `back.patch` files.\n")
	fmt.Fprintf(&b, "6. **Honest language — no fear-mongering, no certification claims:** Never claim \"quantum-proof\", \"100%% safe\", \"unbreakable\", or \"certified\". Do not describe RSA-2048 or ECC-256 as publicly broken today; treat Dec 2026 256-bit curve advisories as precautionary guidance unless a profile sets an operational P-256 CA deadline. Never present planning dates as predicted Q-days.\n")
	fmt.Fprintf(&b, "7. **No unconfirmed host probing:** Do not probe live endpoints without explicit user confirmation.\n")

	if hints := stackHints(stacks, false); len(hints) > 0 {
		fmt.Fprintf(&b, "\n## Detected Stack Notes\n\n")
		for _, h := range hints {
			fmt.Fprintf(&b, "- %s\n", h)
		}
	}

	fmt.Fprintf(&b, "\n## Verification Checklist\n\n")
	fmt.Fprintf(&b, "- [ ] Run `lockshift scan` and review any coverage gaps.\n")
	fmt.Fprintf(&b, "- [ ] For generated patches, run `lockshift rehearse` and `lockshift back --rehearse`.\n")
	fmt.Fprintf(&b, "- [ ] Run `lockshift ci` before merging.\n")
	fmt.Fprintf(&b, "- [ ] After applying, confirm with `lockshift prove`.\n")
	fmt.Fprintf(&b, "\n> **Disclaimer:** %s\n", DisclaimerEN)
	return []byte(b.String()), nil
}

func writeAgentRulesAlerts(b *strings.Builder, s Summary, isTR bool) {
	var alerts []string
	if s.KBStale {
		alerts = append(alerts, kbStaleBanner(map[bool]string{true: "tr", false: "en"}[isTR], s.KBDate, s.KBAgeDays))
	}
	if s.MLKEM512Count > 0 {
		if isTR {
			alerts = append(alerts, fmt.Sprintf("Envanterde %d `ML-KEM-512` bulgusu var; `ML-KEM-768` (`X25519MLKEM768`) veya `ML-KEM-1024`'e yükseltmeyi planlayın.", s.MLKEM512Count))
		} else {
			alerts = append(alerts, fmt.Sprintf("%s flagged as `ML-KEM-512`; plan upgrade to `ML-KEM-768` (`X25519MLKEM768`) or `ML-KEM-1024`.", count(s.MLKEM512Count, "finding is", "findings are")))
		}
	}
	if s.ConflictsCount > 0 {
		if isTR {
			alerts = append(alerts, fmt.Sprintf("%d duruş çelişkisi (`conflict`) var; yama öncesi yapılandırma ile canlı gözlemi karşılaştırın.", s.ConflictsCount))
		} else {
			alerts = append(alerts, fmt.Sprintf("%s present; reconcile config vs live observation before patching.", count(s.ConflictsCount, "posture conflict is", "posture conflicts are")))
		}
	}
	if s.ExceptionsExpired > 0 {
		if isTR {
			alerts = append(alerts, fmt.Sprintf("Süresi dolmuş %d resmî istisna var; yenileyin veya giderin.", s.ExceptionsExpired))
		} else {
			alerts = append(alerts, fmt.Sprintf("%s expired; renew formally or remediate.", count(s.ExceptionsExpired, "formal exception has", "formal exceptions have")))
		}
	}
	if len(alerts) == 0 {
		return
	}
	if isTR {
		fmt.Fprintf(b, "\n## Aktif Çalışma Alanı Uyarıları\n\n")
	} else {
		fmt.Fprintf(b, "\n## Active Workspace Alerts\n\n")
	}
	for _, a := range alerts {
		fmt.Fprintf(b, "- %s\n", a)
	}
}

func detectStacks(inv *model.Inventory) []string {
	seen := make(map[string]bool)
	for _, a := range exportAssets(inv) {
		f := strings.ToLower(a.Locator.File)
		base := filepath.Base(f)
		ext := filepath.Ext(f)
		pkg := strings.ToLower(a.Locator.Package)
		proto := strings.ToLower(a.Locator.Protocol)

		switch ext {
		case ".go":
			seen["Go"] = true
		case ".py":
			seen["Python"] = true
		case ".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx":
			seen["Node.js / JavaScript"] = true
		case ".rs":
			seen["Rust"] = true
		case ".java", ".kt", ".kts":
			seen["Java / JVM"] = true
		case ".cs", ".fs":
			seen[".NET"] = true
		case ".php":
			seen["PHP"] = true
		case ".rb":
			seen["Ruby"] = true
		case ".c", ".cc", ".cpp", ".h", ".hpp":
			seen["C / C++"] = true
		}

		switch {
		case strings.Contains(base, "nginx"):
			seen["nginx / OpenSSL"] = true
		case strings.Contains(base, "sshd_config") || strings.Contains(base, "ssh_config"):
			seen["OpenSSH"] = true
		case strings.Contains(base, "haproxy"):
			seen["HAProxy"] = true
		case strings.Contains(base, "envoy"):
			seen["Envoy"] = true
		case strings.Contains(base, "httpd") || strings.Contains(base, "apache"):
			seen["Apache"] = true
		case strings.Contains(base, "postgresql"):
			seen["PostgreSQL"] = true
		case strings.HasPrefix(base, "dockerfile") || strings.Contains(base, "compose"):
			seen["Docker"] = true
		case strings.Contains(base, "openssl"):
			seen["OpenSSL"] = true
		}

		switch proto {
		case "ssh":
			seen["OpenSSH"] = true
		case "tls":
			seen["TLS"] = true
		case "ikev2":
			seen["IKEv2"] = true
		}

		if strings.Contains(pkg, "openssl") || strings.Contains(pkg, "libssl") {
			seen["OpenSSL"] = true
		}
		if strings.Contains(pkg, "cryptography") {
			seen["Python"] = true
		}
		if strings.Contains(pkg, "rustls") || strings.Contains(pkg, "aws-lc") {
			seen["Rust"] = true
		}

		if a.Kind == model.KindCertificate || a.Kind == model.KindPrivateKey {
			seen["X.509 / Key Files"] = true
		}

		for _, src := range a.Sources {
			rid := strings.ToUpper(src.RuleID)
			switch {
			case strings.HasPrefix(rid, "GO-"):
				seen["Go"] = true
			case strings.HasPrefix(rid, "PY-"):
				seen["Python"] = true
			case strings.HasPrefix(rid, "JS-"):
				seen["Node.js / JavaScript"] = true
			case strings.HasPrefix(rid, "RS-"):
				seen["Rust"] = true
			case strings.HasPrefix(rid, "JV-"):
				seen["Java / JVM"] = true
			case strings.HasPrefix(rid, "CS-"):
				seen[".NET"] = true
			case strings.HasPrefix(rid, "PHP-"):
				seen["PHP"] = true
			case strings.HasPrefix(rid, "RB-"):
				seen["Ruby"] = true
			case strings.HasPrefix(rid, "C-"):
				seen["C / C++"] = true
			case strings.HasPrefix(rid, "DOCKER-"):
				seen["Docker"] = true
			case strings.HasPrefix(rid, "K8S-"):
				seen["Kubernetes"] = true
			case strings.HasPrefix(rid, "IAC-"):
				seen["IaC / Terraform"] = true
			case strings.HasPrefix(rid, "CFG-NGINX"):
				seen["nginx / OpenSSL"] = true
			case strings.HasPrefix(rid, "CFG-SSH"):
				seen["OpenSSH"] = true
			case strings.HasPrefix(rid, "CFG-OPENSSL"):
				seen["OpenSSL"] = true
			case strings.HasPrefix(rid, "CFG-"):
				if strings.Contains(rid, "NGINX") {
					seen["nginx / OpenSSL"] = true
				} else if strings.Contains(rid, "SSH") {
					seen["OpenSSH"] = true
				} else if strings.Contains(rid, "OPENSSL") {
					seen["OpenSSL"] = true
				} else if strings.Contains(rid, "POSTGRES") {
					seen["PostgreSQL"] = true
				}
			}
		}
	}

	out := make([]string, 0, len(seen))
	for st := range seen {
		out = append(out, st)
	}
	sort.Strings(out)
	return out
}

func stackHints(stacks []string, isTR bool) []string {
	has := make(map[string]bool, len(stacks))
	for _, st := range stacks {
		has[st] = true
	}
	var hints []string
	if has["OpenSSL"] || has["nginx / OpenSSL"] {
		if isTR {
			hints = append(hints, "**OpenSSL / nginx:** OpenSSL 3.5+ ile `ssl_conf_command Groups X25519MLKEM768 / X25519:prime256v1;` biçiminde `/` ayırıcısı kullanın ve eski istemci/middlebox MTU davranışını prova edin.")
		} else {
			hints = append(hints, "**OpenSSL / nginx:** On OpenSSL 3.5+, use `/` (not `:`) for fallback groups (e.g., `ssl_conf_command Groups X25519MLKEM768 / X25519:prime256v1;`) and rehearse against middlebox ClientHello size limits.")
		}
	}
	if has["Go"] {
		if isTR {
			hints = append(hints, "**Go:** `crypto/tls` içinde `X25519MLKEM768` hibrit anahtar değişimini destekleyen güncel Go sürümünü kullanın; `CurvePreferences` listesini klasik eğrilerle sabitlemeyin.")
		} else {
			hints = append(hints, "**Go:** Keep Go current for `crypto/tls` `X25519MLKEM768` hybrid support; avoid pinning `CurvePreferences` to classical-only curves.")
		}
	}
	if has["OpenSSH"] {
		if isTR {
			hints = append(hints, "**OpenSSH:** İstemci ve sunucu sürüm uyumluluğunu doğruladıktan sonra `mlkem768x25519-sha256` (veya `sntrup761x25519-sha512`) hibrit KEX tercih edin.")
		} else {
			hints = append(hints, "**OpenSSH:** Prefer hybrid KEX (`mlkem768x25519-sha256` or `sntrup761x25519-sha512`) after confirming peer version compatibility.")
		}
	}
	if has["Python"] {
		if isTR {
			hints = append(hints, "**Python:** TLS davranışı bağlı OpenSSL sürümüne bağlıdır; `cryptography` ve sistem OpenSSL sürümünü birlikte kontrol edin.")
		} else {
			hints = append(hints, "**Python:** TLS hybrid support depends on the linked OpenSSL runtime; check both `cryptography` and the underlying OpenSSL build.")
		}
	}
	if has["Rust"] {
		if isTR {
			hints = append(hints, "**Rust:** `rustls` ile `aws-lc-rs` sağlayıcısını kullanarak `X25519MLKEM768` hibrit desteğini doğrulayın.")
		} else {
			hints = append(hints, "**Rust:** Verify `X25519MLKEM768` hybrid support through `rustls` with the `aws-lc-rs` crypto provider.")
		}
	}
	if has["X.509 / Key Files"] {
		if isTR {
			hints = append(hints, "**X.509 / Anahtar dosyaları:** Özel PKI ve kamuya açık tarayıcı CA son tarihlerini karıştırmayın; tarayıcı P-256 CA son tarihleri özel PKI zincirlerini kapsamaz.")
		} else {
			hints = append(hints, "**X.509 / Key Files:** Keep private PKI separate from public WebPKI deadlines; browser P-256 CA deadlines do not cover private PKI.")
		}
	}
	return hints
}
