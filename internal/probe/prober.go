package probe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/kekurttel/lockshift/internal/kb"
	"github.com/kekurttel/lockshift/internal/model"
)

// ProbeOptions controls a single-host probe run.
type ProbeOptions struct {
	WorkspaceKey    string
	WorkspaceID     string
	Clock           model.Clock
	ConnTimeout     time.Duration
	HostTimeout     time.Duration
	MaxConns        int
	WithCerts       bool
	ProbeDualCert   bool
	VerifyStability bool
	Repeats         int
	StrictIPDrift   bool
	Resolver        Resolver
	KB              *kb.DB
	// ForceStartTLS overrides host.Protocol STARTTLS negotiation if non-empty.
	ForceStartTLS string
}

// HostProbeResult aggregates all measurements and derived canonical assets for one host.
type HostProbeResult struct {
	Host            model.Host         `json:"host"`
	Confirmed       bool               `json:"confirmed"`
	AllowPrivate    bool               `json:"allow_private"`
	PinnedIP        string             `json:"pinned_ip,omitempty"`
	ResolvedIPs     []string           `json:"resolved_ips,omitempty"`
	IPDrift         bool               `json:"ip_drift,omitempty"`
	PacketsSent     bool               `json:"packets_sent"`
	ConnsUsed       int                `json:"conns_used"`
	SkipReason      model.SkipReason   `json:"skip_reason,omitempty"`
	SkipDetail      string             `json:"skip_detail,omitempty"`
	STARTTLS        *STARTTLSResult    `json:"starttls,omitempty"`
	TLS             *TLSVerdictSummary `json:"tls,omitempty"`
	CertChain       *CertChainResult   `json:"cert_chain,omitempty"`
	SSH             *SSHProbeResult    `json:"ssh,omitempty"`
	Assets          []model.Asset      `json:"assets,omitempty"`
	Warnings        []string           `json:"warnings,omitempty"`
}

// Prober performs strictly guarded live probes against locally confirmed hosts only (AT-03, AT-05).
type Prober struct {
	Store *model.ConfirmationStore
}

// NewProber creates a Prober backed by the hardened local ConfirmationStore.
func NewProber(store *model.ConfirmationStore) *Prober {
	return &Prober{Store: store}
}

// ProbeHost checks local user-bound confirmation BEFORE resolving DNS or opening any socket.
// Unconfirmed hosts return SkipReason=SkipUnconfirmed with PacketsSent=false and ErrUnconfirmedHost.
func (p *Prober) ProbeHost(ctx context.Context, h model.Host, opts ProbeOptions) (*HostProbeResult, error) {
	nowFn := opts.Clock
	if nowFn == nil {
		nowFn = time.Now
	}
	nowStr := nowFn().UTC().Format(time.RFC3339)

	proto := strings.ToLower(strings.TrimSpace(h.Protocol))
	if proto == "" {
		if opts.ForceStartTLS != "" {
			proto = strings.ToLower(strings.TrimSpace(opts.ForceStartTLS))
		} else if h.Port == 22 {
			proto = "ssh"
		} else {
			proto = "tls"
		}
	}
	if opts.ForceStartTLS != "" {
		proto = strings.ToLower(strings.TrimSpace(opts.ForceStartTLS))
	}

	sni := strings.TrimSpace(h.SNI)
	res := &HostProbeResult{
		Host:        h,
		PacketsSent: false,
	}

	// 1. STRICT CONFIRMATION CHECK FIRST — zero DNS queries, zero packets if unconfirmed!
	if p == nil || p.Store == nil {
		res.SkipReason = model.SkipUnconfirmed
		res.SkipDetail = "local confirmation store unavailable (0 packets sent)"
		return res, fmt.Errorf("%w: %s:%d (%s)", ErrUnconfirmedHost, h.Address, h.Port, proto)
	}
	conf, ok := p.Store.IsConfirmed(opts.WorkspaceKey, h.Address, h.Port, proto, sni)
	if !ok {
		res.SkipReason = model.SkipUnconfirmed
		res.SkipDetail = fmt.Sprintf("host %s:%d (%s) not confirmed by local user (0 packets sent)", h.Address, h.Port, proto)
		return res, fmt.Errorf("%w: %s:%d", ErrUnconfirmedHost, h.Address, h.Port)
	}
	res.Confirmed = true
	res.AllowPrivate = conf.AllowPrivate

	// 2. Host/SNI syntax validation before any DNS or network call.
	if err := ValidateHostOrSNI(h.Address); err != nil {
		res.SkipReason = model.SkipUnreachable
		res.SkipDetail = err.Error()
		return res, err
	}
	if sni != "" {
		if err := ValidateHostOrSNI(sni); err != nil {
			res.SkipReason = model.SkipUnreachable
			res.SkipDetail = err.Error()
			return res, err
		}
	}

	hostTimeout := opts.HostTimeout
	if hostTimeout <= 0 {
		hostTimeout = DefaultHostTimeout
	}
	connTimeout := opts.ConnTimeout
	if connTimeout <= 0 {
		connTimeout = DefaultConnTimeout
	}
	hctx, cancel := context.WithTimeout(ctx, hostTimeout)
	defer cancel()

	// 3. Resolve DNS ONCE, Unmap(), validate ALL returned IPs against SSRF blocklist.
	pinned, allIPs, drift, err := ResolveAndValidate(hctx, opts.Resolver, h.Address, conf.AllowPrivate, conf.ResolvedIPs)
	if err != nil {
		res.SkipReason = model.SkipUnreachable
		res.SkipDetail = err.Error()
		return res, err
	}
	res.PinnedIP = pinned.String()
	for _, a := range allIPs {
		res.ResolvedIPs = append(res.ResolvedIPs, a.String())
	}
	res.IPDrift = drift
	if drift {
		msg := fmt.Sprintf("public IP drift detected for %s: resolved %v outside confirmed %v", h.Address, res.ResolvedIPs, conf.ResolvedIPs)
		res.Warnings = append(res.Warnings, msg)
		if opts.StrictIPDrift {
			res.SkipReason = model.SkipUnconfirmed
			res.SkipDetail = msg
			return res, fmt.Errorf("%w: %s", ErrUnconfirmedHost, msg)
		}
	}

	budget := newConnBudget(opts.MaxConns)
	res.PacketsSent = true

	// Determine effective SNI sent in ClientHello (never an IP literal).
	effectiveSNI := sni
	if effectiveSNI == "" {
		if _, parseErr := netip.ParseAddr(h.Address); parseErr != nil {
			effectiveSNI = h.Address
		}
	}

	// 4. Protocol dispatch.
	if proto == "ssh" {
		sshRes, serr := RunSSHProbe(hctx, pinned, h.Port, connTimeout, budget)
		res.ConnsUsed = budget.used
		if serr != nil {
			res.SkipReason = model.SkipUnreachable
			res.SkipDetail = serr.Error()
			return res, serr
		}
		res.SSH = sshRes
		res.Assets = buildSSHAssets(h, proto, sshRes, nowStr)
		return res, nil
	}

	var wrapConn func(net.Conn) (net.Conn, error)
	var alpn []string
	if IsSTARTTLSProtocol(proto) {
		var lastST STARTTLSResult
		// PostgreSQL 17+ direct TLS uses ALPN "postgresql" if SSLRequest isn't used.
		// Attempt STARTTLS first; if refused, record NET-CLEARTEXT.
		wrapConn = func(c net.Conn) (net.Conn, error) {
			st, stErr := NegotiateSTARTTLS(c, proto, effectiveSNI)
			lastST = st
			res.STARTTLS = &lastST
			if stErr != nil {
				return nil, stErr
			}
			return c, nil
		}
		// Quick pre-flight STARTTLS check using 1 connection if we want to catch NET-CLEARTEXT early
		// without burning 14 connections on a cleartext server.
		if err := budget.take(); err == nil {
			c, derr := DialPinned(hctx, pinned, h.Port, connTimeout)
			if derr != nil {
				res.ConnsUsed = budget.used
				res.SkipReason = model.SkipUnreachable
				res.SkipDetail = derr.Error()
				return res, derr
			}
			st, stErr := NegotiateSTARTTLS(c, proto, effectiveSNI)
			_ = c.Close()
			res.STARTTLS = &st
			if stErr != nil {
				if st.Cleartext {
					res.ConnsUsed = budget.used
					res.Assets = append(res.Assets, buildCleartextAsset(h, proto, st, nowStr))
					return res, nil
				}
				// For PostgreSQL, fall back to direct TLS ALPN "postgresql" probe (PG 17+).
				if proto == "postgresql" || proto == "postgres" {
					alpn = []string{PostgreSQLDirectALPN}
					wrapConn = nil
					res.STARTTLS.DirectALPN = true
				} else {
					res.ConnsUsed = budget.used
					res.SkipReason = model.SkipUnreachable
					res.SkipDetail = stErr.Error()
					return res, stErr
				}
			}
		}
	}

	// Instrument R (T1–T10)
	tlsSum, err := RunInstrumentR(hctx, pinned, h.Port, effectiveSNI, connTimeout, budget, wrapConn)
	if err != nil && tlsSum == nil {
		res.ConnsUsed = budget.used
		res.SkipReason = model.SkipUnreachable
		res.SkipDetail = err.Error()
		return res, err
	}
	res.TLS = tlsSum
	// Nothing answered: that is an unreachable host, not a host with an unknown posture.
	if detail, dead := allProbesFailed(tlsSum); dead {
		res.ConnsUsed = budget.used
		res.SkipReason = model.SkipUnreachable
		res.SkipDetail = detail
		return res, fmt.Errorf("%w: %s", ErrNoTLSAnswer, detail)
	}

	// Optional AT-21 3× stability check when explicitly enabled and budget allows.
	if opts.VerifyStability && budget.remaining() > 0 {
		repeats := opts.Repeats
		if repeats < 3 {
			repeats = 3
		}
		var t11Fn func(context.Context) (string, error)
		if opts.WithCerts {
			t11Fn = func(c context.Context) (string, error) {
				return CaptureChainFingerprint(c, pinned, h.Port, effectiveSNI, connTimeout, alpn, wrapConn)
			}
		}
		stable, unstable, _, _ := RunConsistencyCheck(hctx, pinned, h.Port, effectiveSNI, connTimeout, repeats, budget, wrapConn, t11Fn)
		if !stable {
			tlsSum.Stable = false
			tlsSum.UnstableProbes = unstable
			tlsSum.Verdict = "mixed"
		}
	}

	// Instrument G (T11/T12) when requested or when budget remains.
	if (opts.WithCerts || budget.remaining() >= 1) && budget.remaining() >= 1 {
		var rootChecker PublicRootChecker
		if opts.KB != nil {
			rootChecker = func(hash [32]byte) bool {
				_, ok := opts.KB.IsPublicRootSPKI(hash)
				return ok
			}
		}
		chain, cerr := RunInstrumentG(hctx, pinned, h.Port, effectiveSNI, connTimeout, alpn, budget, wrapConn, rootChecker, opts.ProbeDualCert)
		if cerr == nil {
			res.CertChain = chain
		} else if opts.WithCerts {
			res.Warnings = append(res.Warnings, "certificate chain capture failed: "+cerr.Error())
		}
	}

	res.ConnsUsed = budget.used
	res.Assets = buildTLSAssets(h, proto, effectiveSNI, tlsSum, res.CertChain, res.STARTTLS, opts.KB, nowStr)
	return res, nil
}

// allProbesFailed reports whether not one ClientHello got a TLS reply, with the first reason.
func allProbesFailed(t *TLSVerdictSummary) (string, bool) {
	if t == nil || len(t.Probes) == 0 {
		return "", false
	}
	for _, r := range t.Probes {
		if r.Kind != "error" {
			return "", false
		}
	}
	return t.Probes["T1"].Detail, true
}

func endpointLocator(h model.Host, proto, sni string) model.Locator {
	canon := fmt.Sprintf("net:%s://%s:%d", proto, CanonicalAddr(h.Address), h.Port)
	if sni != "" && CanonicalAddr(sni) != CanonicalAddr(h.Address) {
		canon += "#sni:" + CanonicalAddr(sni)
	}
	return model.Locator{
		Canonical: canon,
		Host:      h.Address,
		Port:      h.Port,
		Protocol:  proto,
	}
}

func buildCleartextAsset(h model.Host, proto string, st STARTTLSResult, nowStr string) model.Asset {
	loc := endpointLocator(h, proto, h.SNI)
	sys := h.System
	if sys == "" {
		sys = "default"
	}
	id := model.ComputeAssetID(string(model.KindProtocolConfig), sys, loc.Canonical, "unknown", string(model.RoleConfigure))
	return model.Asset{
		ID:        id,
		System:    sys,
		Kind:      model.KindProtocolConfig,
		Use:       model.UseTransportKEX,
		UseReason: "U2",
		Role:      model.RoleConfigure,
		Scope:     model.ScopeProd,
		Algorithm: model.Algorithm{
			Family: "unknown",
			Name:   "cleartext-" + proto,
			Params: "resolved",
		},
		Quantum:   model.QuantumUnknown,
		Classical: model.ClassicalBroken,
		Posture:   model.PostureOffProtocol,
		Diversity: model.DiversityUnknown,
		Flags:     []string{"NET-CLEARTEXT"},
		Locator:   loc,
		Sources: []model.SourceRecord{{
			Source:     model.SourceStartTLS,
			RuleID:     "NET-CLEARTEXT",
			Locator:    &loc,
			Evidence:   st.Detail,
			Confidence: model.ConfidenceHigh,
		}},
		Confidence: model.ConfidenceHigh,
		FirstSeen:  nowStr,
		LastSeen:   nowStr,
		State:      model.StateOpen,
	}
}

func buildTLSAssets(h model.Host, proto, sni string, sum *TLSVerdictSummary, chain *CertChainResult, st *STARTTLSResult, db *kb.DB, nowStr string) []model.Asset {
	var assets []model.Asset
	sys := h.System
	if sys == "" {
		sys = "default"
	}
	srcKind := model.SourceTLS
	if IsSTARTTLSProtocol(proto) {
		srcKind = model.SourceStartTLS
	}
	loc := endpointLocator(h, proto, sni)

	if sum != nil {
		posture := model.Posture(sum.Verdict)
		if !posture.Valid() {
			posture = model.PostureUnknown
		}
		fam := "X25519"
		name := "TLS-classical"
		var ianaPtr *int
		q := model.QuantumBroken
		cl := model.ClassicalOK
		div := model.DiversityClassical
		var flags []string

		switch sum.Verdict {
		case "hybrid-preferred", "hybrid-supported", "hybrid-only":
			fam = "X25519MLKEM768"
			name = "X25519MLKEM768"
			iana := int(GroupX25519MLKEM768)
			ianaPtr = &iana
			q = model.QuantumPQC
			cl = model.ClassicalOK
			div = model.DiversityHybrid
			flags = append(flags, "hybrid-classical-component: warned (X25519)")
		case "cnsa-hybrid-only":
			fam = "SecP384r1MLKEM1024"
			name = "SecP384r1MLKEM1024"
			iana := int(GroupSecP384MLKEM1024)
			ianaPtr = &iana
			q = model.QuantumPQC
			cl = model.ClassicalOK
			div = model.DiversityHybrid
		case "cnsa-pure-only":
			fam = "ML-KEM"
			name = "MLKEM1024"
			iana := int(GroupMLKEM1024)
			ianaPtr = &iana
			q = model.QuantumPQC
			cl = model.ClassicalOK
			div = model.DiversityLatticeOnly
		case "classical-only":
			if sum.TLS12Curve == GroupSecP384r1 {
				fam = "ECDH"
				name = "secp384r1"
			} else if sum.TLS12Curve == GroupSecP256r1 {
				fam = "ECDH"
				name = "secp256r1"
				cl = model.ClassicalWarned
			} else {
				fam = "XDH"
				name = "X25519"
				cl = model.ClassicalWarned
			}
		case "size-intolerant":
			fam = "unknown"
			name = "TLS-size-intolerant"
			q = model.QuantumUnknown
			cl = model.ClassicalNA
			div = model.DiversityUnknown
		case "mixed":
			fam = "unknown"
			name = "TLS-mixed"
			q = model.QuantumUnknown
			cl = model.ClassicalNA
			div = model.DiversityUnknown
		}

		if sum.RSAKTAccepted {
			flags = append(flags, "NET-TLS-RSAKT")
		}
		if sum.OldTLS10 || sum.OldTLS11 {
			flags = append(flags, "NET-TLS-OLD-WEAK")
			cl = model.ClassicalBroken
		}
		if sum.DHEAccepted && sum.DHEPrimeBits > 0 && sum.DHEPrimeBits < 2048 {
			flags = append(flags, fmt.Sprintf("NET-TLS-DHE-%d-WEAK", sum.DHEPrimeBits))
			cl = model.ClassicalBroken
		}
		if st != nil && st.TrailingPlaintext {
			flags = append(flags, "STARTTLS-TRAILING-PLAINTEXT")
		}
		sort.Strings(flags)

		kexID := model.ComputeAssetID(string(model.KindProtocolConfig), sys, loc.Canonical, fam, string(model.RoleConfigure))
		assets = append(assets, model.Asset{
			ID:        kexID,
			System:    sys,
			Kind:      model.KindProtocolConfig,
			Use:       model.UseTransportKEX,
			UseReason: "U2",
			Role:      model.RoleConfigure,
			Scope:     model.ScopeProd,
			Algorithm: model.Algorithm{
				Family: fam,
				Name:   name,
				IANAID: ianaPtr,
				Params: "resolved",
			},
			Quantum:   q,
			Classical: cl,
			Posture:   posture,
			Diversity: div,
			Flags:     flags,
			Locator:   loc,
			Sources: []model.SourceRecord{{
				Source:     srcKind,
				RuleID:     "NET-TLS-KEX",
				Locator:    &loc,
				Evidence:   sum.FormatTLSSummary(),
				Confidence: model.ConfidenceHigh,
			}},
			Confidence: model.ConfidenceHigh,
			FirstSeen:  nowStr,
			LastSeen:   nowStr,
			State:      model.StateOpen,
		})

		if sum.RSAKTAccepted {
			rsaktLoc := loc
			rsaktLoc.Canonical += "#rsakt"
			rsaktID := model.ComputeAssetID(string(model.KindKeyExchange), sys, rsaktLoc.Canonical, "RSA", string(model.RoleAgree))
			assets = append(assets, model.Asset{
				ID:        rsaktID,
				System:    sys,
				Kind:      model.KindKeyExchange,
				Use:       model.UseTransportKEX,
				UseReason: "U2",
				Role:      model.RoleAgree,
				Scope:     model.ScopeProd,
				Algorithm: model.Algorithm{
					Family: "RSA",
					Name:   fmt.Sprintf("TLS_RSA_WITH_cipher(0x%04x)", sum.Probes["T8"].Cipher),
					Params: "resolved",
				},
				Quantum:   model.QuantumBroken,
				Classical: model.ClassicalWeak,
				Posture:   model.PostureOffProtocol,
				Diversity: model.DiversityClassical,
				Flags:     []string{"NET-TLS-RSAKT", "no-forward-secrecy"},
				Locator:   rsaktLoc,
				Sources: []model.SourceRecord{{
					Source:     srcKind,
					RuleID:     "NET-TLS-RSAKT",
					Locator:    &rsaktLoc,
					Evidence:   fmt.Sprintf("T8 accepted TLS 1.2 RSA key transport cipher 0x%04x", sum.Probes["T8"].Cipher),
					Confidence: model.ConfidenceHigh,
				}},
				Confidence: model.ConfidenceHigh,
				FirstSeen:  nowStr,
				LastSeen:   nowStr,
				State:      model.StateOpen,
			})
		}
	}

	if chain != nil {
		for _, c := range chain.Certs {
			cLoc := model.Locator{
				Canonical: fmt.Sprintf("net:%s://%s:%d#cert:%s", proto, CanonicalAddr(h.Address), h.Port, c.SPKISHA256[:min(16, len(c.SPKISHA256))]),
				Host:      h.Address,
				Port:      h.Port,
				Protocol:  proto,
			}
			var bitsPtr *int
			if c.KeyBits > 0 {
				b := c.KeyBits
				bitsPtr = &b
			}
			var curvePtr *string
			if c.Curve != "" {
				cv := c.Curve
				curvePtr = &cv
			}
			q := model.QuantumBroken
			cl := model.ClassicalOK
			var flags []string
			var ruleID string = "CERT-KEY"
			var opDL *model.OperationalDeadline

			if c.KeyFamily == "RSA" && c.KeyBits > 0 && c.KeyBits < 2048 {
				cl = model.ClassicalBroken
				ruleID = "CERT-RSA-SMALL-WEAK"
			}
			if c.Curve == "P-256" || c.Curve == "Ed25519" {
				cl = model.ClassicalWarned
			}
			if c.P256CA {
				ruleID = "CERT-P256-CA"
				flags = append(flags, "CERT-P256-CA", "root-scope:"+c.PublicRootScope)
				if db != nil {
					if dl, ok := db.ChainBlockDeadline("p256-ca-distrust"); ok {
						srcURL := ""
						if len(dl.Sources) > 0 {
							srcURL = dl.Sources[0].URL
						}
						opDL = &model.OperationalDeadline{
							Date:      dl.Date,
							Kind:      dl.Kind,
							Scope:     c.PublicRootScope,
							Vendor:    dl.Vendor,
							Status:    dl.Status,
							SourceURL: srcURL,
						}
					}
				}
			}
			if strings.Contains(strings.ToUpper(c.SigAlg), "SHA1") && !c.IsSelfSigned {
				cl = model.ClassicalBroken
				flags = append(flags, "CERT-SIG-SHA1-WEAK")
			}

			cid := model.ComputeAssetID(string(model.KindCertificate), sys, cLoc.Canonical, c.KeyFamily, string(model.RoleIssue))
			assets = append(assets, model.Asset{
				ID:        cid,
				System:    sys,
				Kind:      model.KindCertificate,
				Use:       model.UseTransportAuth,
				UseReason: "U4",
				Role:      model.RoleIssue,
				Scope:     model.ScopeProd,
				Algorithm: model.Algorithm{
					Family: c.KeyFamily,
					Name:   fmt.Sprintf("%s-%d (%s)", c.KeyFamily, c.KeyBits, c.SigAlg),
					Bits:   bitsPtr,
					Curve:  curvePtr,
					Params: "resolved",
				},
				Quantum:             q,
				Classical:           cl,
				Posture:             model.PostureNA,
				Diversity:           model.DiversityClassical,
				Flags:               flags,
				Locator:             cLoc,
				Extensions:          map[string]any{"lockshift:is_ca": c.IsCA}, // a CA is trusted for far longer than a leaf
				OperationalDeadline: opDL,
				Sources: []model.SourceRecord{{
					Source:     model.SourceCert,
					RuleID:     ruleID,
					Locator:    &cLoc,
					Evidence:   fmt.Sprintf("cert pos=%d ca=%v subject=%s sig=%s der=%dB", c.Position, c.IsCA, c.Subject, c.SigAlg, c.DERBytes),
					Confidence: model.ConfidenceHigh,
				}},
				Confidence: model.ConfidenceHigh,
				FirstSeen:  nowStr,
				LastSeen:   nowStr,
				State:      model.StateOpen,
			})
		}
	}

	return assets
}

func buildSSHAssets(h model.Host, proto string, sshRes *SSHProbeResult, nowStr string) []model.Asset {
	var assets []model.Asset
	sys := h.System
	if sys == "" {
		sys = "default"
	}
	loc := endpointLocator(h, proto, "")

	fam := "XDH"
	name := "ssh-classical"
	q := model.QuantumBroken
	cl := model.ClassicalOK
	div := model.DiversityClassical
	posture := model.PostureClassicalOnly

	switch sshRes.Verdict {
	case "hybrid-preferred":
		fam = "X25519MLKEM768"
		name = "mlkem768x25519-sha256"
		q = model.QuantumPQC
		div = model.DiversityHybrid
		posture = model.PostureHybridPreferred
	case "hybrid-supported":
		fam = "sntrup761x25519"
		name = "hybrid-ssh-kex"
		q = model.QuantumPQC
		div = model.DiversityHybrid
		posture = model.PostureHybridSupported
	case "weak":
		cl = model.ClassicalBroken
		posture = model.PostureOffProtocol
	}

	id := model.ComputeAssetID(string(model.KindProtocolConfig), sys, loc.Canonical, fam, string(model.RoleConfigure))
	assets = append(assets, model.Asset{
		ID:        id,
		System:    sys,
		Kind:      model.KindProtocolConfig,
		Use:       model.UseTransportKEX,
		UseReason: "U2",
		Role:      model.RoleConfigure,
		Scope:     model.ScopeProd,
		Algorithm: model.Algorithm{
			Family: fam,
			Name:   name,
			Params: "resolved",
		},
		Quantum:   q,
		Classical: cl,
		Posture:   posture,
		Diversity: div,
		Locator:   loc,
		Sources: []model.SourceRecord{{
			Source:     model.SourceSSH,
			RuleID:     "NET-SSH-KEX",
			Locator:    &loc,
			Evidence:   fmt.Sprintf("banner=%s kex_count=%d verdict=%s", sshRes.Banner, len(sshRes.KexInit.KexAlgorithms), sshRes.Verdict),
			Confidence: model.ConfidenceHigh,
		}},
		Confidence: model.ConfidenceHigh,
		FirstSeen:  nowStr,
		LastSeen:   nowStr,
		State:      model.StateOpen,
	})

	for _, hk := range sshRes.HostKeys {
		fpHash := sha256.Sum256([]byte(hk.Fingerprint))
		hkLoc := model.Locator{
			Canonical: fmt.Sprintf("net:ssh://%s:%d#hostkey:%s", CanonicalAddr(h.Address), h.Port, hex.EncodeToString(fpHash[:6])),
			Host:      h.Address,
			Port:      h.Port,
			Protocol:  "ssh",
		}
		var bitsPtr *int
		if hk.Bits > 0 {
			b := hk.Bits
			bitsPtr = &b
		}
		var curvePtr *string
		if hk.Curve != "" {
			cv := hk.Curve
			curvePtr = &cv
		}
		hkQ := model.QuantumBroken
		hkCl := model.ClassicalOK
		hkDiv := model.DiversityClassical
		if hk.KeyFamily == "ML-DSA-44+Ed25519" {
			hkQ = model.QuantumPQC
			hkDiv = model.DiversityHybrid
		} else if hk.Curve == "P-256" || hk.Curve == "Ed25519" {
			hkCl = model.ClassicalWarned
		}
		var flags []string
		if hk.Draft {
			flags = append(flags, "draft")
		}
		hkID := model.ComputeAssetID(string(model.KindSignature), sys, hkLoc.Canonical, hk.KeyFamily, string(model.RoleSign))
		assets = append(assets, model.Asset{
			ID:        hkID,
			System:    sys,
			Kind:      model.KindSignature,
			Use:       model.UseTransportAuth,
			UseReason: "U2",
			Role:      model.RoleSign,
			Scope:     model.ScopeProd,
			Algorithm: model.Algorithm{
				Family: hk.KeyFamily,
				Name:   hk.Algorithm,
				Bits:   bitsPtr,
				Curve:  curvePtr,
				Params: "resolved",
			},
			Quantum:    hkQ,
			Classical:  hkCl,
			Posture:    model.PostureNA,
			Diversity:  hkDiv,
			Flags:      flags,
			Locator:    hkLoc,
			Sources: []model.SourceRecord{{
				Source:     model.SourceSSH,
				RuleID:     "NET-SSH-HOSTKEY",
				Locator:    &hkLoc,
				Evidence:   fmt.Sprintf("hostkey alg=%s fp=%s", hk.Algorithm, hk.Fingerprint),
				Confidence: model.ConfidenceHigh,
			}},
			Confidence: model.ConfidenceHigh,
			FirstSeen:  nowStr,
			LastSeen:   nowStr,
			State:      model.StateOpen,
		})
	}
	return assets
}
