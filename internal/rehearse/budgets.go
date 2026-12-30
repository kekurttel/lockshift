package rehearse

import (
	"fmt"
	"math"
	"strings"
)

// Reference lab-measured byte sizes (OpenSSL 4.1.1 / Go 1.27.5, spec/09-rehearsal.md §2).
var ReferenceSigBytes = map[string]int{
	"RS256":             256,
	"RS256(2048)":       256,
	"RS256(3072)":       384,
	"ES256":             64,
	"ES384":             96,
	"EdDSA":             64,
	"ML-DSA-44":         2420,
	"ML-DSA-65":         3309,
	"ML-DSA-87":         4627,
	"SLH-DSA-SHA2-128s": 7856,
}

var ReferenceCiphertextBytes = map[string]int{
	"ML-KEM-768":  1088,
	"ML-KEM-1024": 1568,
}

// ComputeIW10ExtraRTT calculates the theoretical extra TCP slow-start round trips
// for a server flight exceeding IW10 (10 * MSS).
// Always paired with basis "computed, not measured" per spec/09 §1.4.
func ComputeIW10ExtraRTT(serverFlightBytes, mssBytes int) int {
	if mssBytes <= 0 {
		mssBytes = DefaultMSSBytes
	}
	iw10 := IW10Segments * mssBytes
	if serverFlightBytes <= iw10 || iw10 <= 0 {
		return 0
	}
	ratio := float64(serverFlightBytes)/float64(iw10) + 1.0
	extra := int(math.Ceil(math.Log2(ratio))) - 1
	if extra < 0 {
		return 0
	}
	return extra
}

// Base64URLLen returns the unpadded base64url encoded length of n raw bytes.
func Base64URLLen(n int) int {
	if n <= 0 {
		return 0
	}
	return (n*4 + 2) / 3
}

// CookieByteSize computes the exact Set-Cookie header byte size using spec/09 §2 formula:
// len(name) + 1 + b64u(len(header)) + 1 + b64u(len(payload)) + 1 + b64u(sig_bytes) + len(attrs).
func CookieByteSize(name string, headerBytes, payloadBytes, sigBytes int, attrs string) int {
	return len(name) + 1 +
		Base64URLLen(headerBytes) + 1 +
		Base64URLLen(payloadBytes) + 1 +
		Base64URLLen(sigBytes) +
		len(attrs)
}

// CheckSizeBudgets evaluates cookie, HTTP header/proxy buffers, SQL column widths,
// UDP/QUIC/DTLS/DNS MTU limits, and hardware/QR/smartcard open questions.
func CheckSizeBudgets(req BudgetRequest) []SizeBudget {
	var out []SizeBudget

	// Default sample JWT matching lab/results/jwt-sizes-go-1.27.5.txt:
	//   ML-DSA-44: b64u(2420)=3227, jwt=3519, cookie=3579
	//   ML-DSA-65: b64u(3309)=4412, jwt=4704, cookie=4764
	//   ML-DSA-87: b64u(4627)=6170, jwt=6462, cookie=6522
	cookieName := req.CookieName
	if cookieName == "" {
		cookieName = "token" // len=5, +1('=') = 6
	}
	cookieAttrs := req.CookieAttrs
	if cookieAttrs == "" {
		cookieAttrs = "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600" // len=54 (6+54=60)
	}
	hdrBytes := req.JWTHeaderBytes
	if hdrBytes <= 0 {
		hdrBytes = 32 // b64u(32) = 43
	}
	payBytes := req.JWTPayloadBytes
	if payBytes <= 0 {
		payBytes = 185 // b64u(185) = 247; 43 + 1 + 247 + 1 = 292
	}

	limitOrDefault := func(override, def int) (int, string) {
		if override > 0 {
			return override, "config"
		}
		return def, "default, not found in repo"
	}

	// 1. Cookie & HTTP proxy header budgets for requested JWT algorithms.
	if len(req.JWTAlgorithms) > 0 {
		maxCookie := 0
		maxAlg := ""
		cookieLimit, cookieSrc := limitOrDefault(req.Overrides.CookieLimitBytes, 4096)

		for _, alg := range req.JWTAlgorithms {
			sigBytes, ok := ReferenceSigBytes[alg]
			if !ok {
				out = append(out, SizeBudget{
					Surface:     "cookie",
					Algorithm:   alg,
					LimitBytes:  cookieLimit,
					LimitSource: cookieSrc,
					Status:      BudgetQuestion,
					Note:        fmt.Sprintf("unknown signature byte size for %s; supply measured bytes", alg),
				})
				continue
			}
			total := CookieByteSize(cookieName, hdrBytes, payBytes, sigBytes, cookieAttrs)
			if total > maxCookie {
				maxCookie = total
				maxAlg = alg
			}
			status := BudgetOK
			note := fmt.Sprintf("%s sample Set-Cookie = %d B (limit %d B)", alg, total, cookieLimit)
			if total > cookieLimit {
				status = BudgetFail
				note = fmt.Sprintf("%s sample Set-Cookie (%d B; sig %d B, b64url %d B) exceeds %d B browser cookie limit", alg, total, sigBytes, Base64URLLen(sigBytes), cookieLimit)
			} else if total >= (cookieLimit*85)/100 {
				status = BudgetWarn
				note = fmt.Sprintf("%s sample Set-Cookie (%d B) is within 15%% of %d B browser cookie limit; verify with real claims and attributes", alg, total, cookieLimit)
			}
			out = append(out, SizeBudget{
				Surface:        "cookie",
				Algorithm:      alg,
				LimitBytes:     cookieLimit,
				LimitSource:    cookieSrc,
				ProjectedBytes: total,
				Status:         status,
				Note:           note,
			})
		}

		// HTTP proxy & server header buffers evaluated against the largest projected Set-Cookie.
		if maxCookie > 0 {
			type bufSpec struct {
				surface  string
				override int
				def      int
				note     string
			}
			bufs := []bufSpec{
				{"nginx.large_client_header_buffers", req.Overrides.NginxClientHeaderBytes, 8192, "single request header buffer (4 × 8 KiB default)"},
				{"nginx.proxy_buffer_size", req.Overrides.NginxProxyBufferBytes, 4096, "response header buffer; oversized Set-Cookie triggers 502 Bad Gateway"},
				{"apache.LimitRequestFieldSize", req.Overrides.ApacheFieldSizeBytes, 8190, "single request header line"},
				{"node.max-http-header-size", req.Overrides.NodeMaxHeaderBytes, 16384, "total request headers"},
				{"haproxy.tune.bufsize", req.Overrides.HAProxyBufSizeBytes, 16384, "entire request/response header buffer"},
				{"envoy.max_response_headers_kb", req.Overrides.EnvoyMaxHeaderBytes, 61440, "total response headers (60 KiB default)"},
				{"aws-alb.single_header", req.Overrides.AWSALBSingleHeaderBytes, 16384, "single header limit (cloud default; confirm provider docs)"},
			}
			for _, bs := range bufs {
				lim, src := limitOrDefault(bs.override, bs.def)
				st := BudgetOK
				if maxCookie > lim {
					st = BudgetFail
				} else if maxCookie >= (lim*85)/100 {
					st = BudgetWarn
				}
				out = append(out, SizeBudget{
					Surface:        bs.surface,
					Algorithm:      maxAlg,
					LimitBytes:     lim,
					LimitSource:    src,
					ProjectedBytes: maxCookie,
					Status:         st,
					Note:           fmt.Sprintf("%s: %d B vs %d B (%s)", maxAlg, maxCookie, lim, bs.note),
				})
			}
		}
	}

	// 2. SQL column width checks.
	for _, col := range req.SQLColumns {
		src := col.LimitSource
		if src == "" {
			src = "config"
		}
		surface := "sql:" + col.Column
		if col.Table != "" {
			surface = "sql:" + col.Table + "." + col.Column
		}

		var targets []struct {
			alg string
			raw int
		}
		if col.Algorithm != "" {
			if n, ok := ReferenceCiphertextBytes[col.Algorithm]; ok {
				targets = append(targets, struct {
					alg string
					raw int
				}{col.Algorithm + " ciphertext", n})
			} else if n, ok := ReferenceSigBytes[col.Algorithm]; ok {
				targets = append(targets, struct {
					alg string
					raw int
				}{col.Algorithm + " signature", n})
			}
		} else {
			// Default SQL width audit checks ML-KEM-768 ciphertext (1,088 B) and ML-DSA-65 sig (3,309 B).
			targets = append(targets,
				struct {
					alg string
					raw int
				}{"ML-KEM-768 ciphertext", ReferenceCiphertextBytes["ML-KEM-768"]},
				struct {
					alg string
					raw int
				}{"ML-DSA-65 signature", ReferenceSigBytes["ML-DSA-65"]},
			)
		}

		for _, t := range targets {
			needed := t.raw
			encoding := "raw binary"
			if col.IsText || strings.Contains(strings.ToUpper(col.Type), "CHAR") || strings.Contains(strings.ToUpper(col.Type), "TEXT") {
				needed = Base64URLLen(t.raw)
				encoding = "base64url text"
			}
			st := BudgetOK
			note := fmt.Sprintf("%s (%s) needs %d B (%s); column %s holds %d B", surface, t.alg, needed, encoding, col.Type, col.WidthBytes)
			if col.WidthBytes > 0 && needed > col.WidthBytes {
				st = BudgetFail
				note = fmt.Sprintf("%s too narrow: %s needs %d B (%s) but %s holds %d B", surface, t.alg, needed, encoding, col.Type, col.WidthBytes)
			}
			out = append(out, SizeBudget{
				Surface:        surface,
				Algorithm:      t.alg,
				LimitBytes:     col.WidthBytes,
				LimitSource:    src,
				ProjectedBytes: needed,
				Status:         st,
				Note:           note,
			})
		}
	}

	// 3. UDP / QUIC / DTLS / DNS MTU budgets.
	if req.IncludeUDPMTU {
		chBytes := req.ClientHelloBytes
		if chBytes <= 0 {
			chBytes = 1395 // lab-measured T1 X25519MLKEM768 ClientHello
		}
		mtus := []struct {
			surface string
			limit   int
			note    string
		}{
			{"dns.udp.legacy", 512, "legacy DNS UDP payload; truncation (TC=1) triggers TCP fallback"},
			{"dns.udp.edns0", 1232, "DNS Flag Day EDNS0 payload; X25519MLKEM768 exceeds single datagram"},
			{"quic.initial_mtu", 1200, "QUIC minimum Initial datagram; ~1,395 B ClientHello spans >1 datagram and triggers amplification/retry check"},
			{"dtls.ethernet_mtu", 1472, "Ethernet IPv4 UDP payload (1500 - 20 - 8)"},
		}
		for _, m := range mtus {
			st := BudgetOK
			if chBytes > m.limit {
				st = BudgetWarn
			}
			out = append(out, SizeBudget{
				Surface:        m.surface,
				Algorithm:      "X25519MLKEM768",
				LimitBytes:     m.limit,
				LimitSource:    "default, not found in repo",
				ProjectedBytes: chBytes,
				Status:         st,
				Note:           m.note,
			})
		}
	}

	// 4. Hardware / QR / smartcard open questions (not measurable locally).
	if req.IncludeHardwareQs {
		out = append(out,
			SizeBudget{
				Surface:     "qr_code",
				LimitBytes:  0,
				LimitSource: "n/a",
				Status:      BudgetQuestion,
				Note:        "QR code capacity depends on error-correction level and scanner; verify with vendor before encoding ML-DSA signatures",
			},
			SizeBudget{
				Surface:     "smartcard_hsm_buffer",
				LimitBytes:  0,
				LimitSource: "n/a",
				Status:      BudgetQuestion,
				Note:        "Smartcard / HSM APDU and signing buffer limits are not measurable locally; verify hardware buffer limit with vendor",
			},
		)
	}

	return out
}
