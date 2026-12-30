package rehearse

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kekurttel/lockshift/internal/probe"
)

const (
	groupDraftKyber768 uint16 = 25497 // X25519Kyber768Draft00 (obsolete draft)
	sigAlgMLDSA44      uint16 = 0x0904
	sigAlgMLDSA65      uint16 = 0x0905
	sigAlgMLDSA87      uint16 = 0x0906
)

var (
	labTLS13Ciphers = []uint16{0x1302, 0x1301, 0x1303, 0xc02c, 0xc02b, 0xc030, 0xc02f}
	labTLS12ECDHE   = []uint16{0xc02c, 0xc02b, 0xc030, 0xc02f, 0xcca9, 0xcca8}
	labTLS12DHE     = []uint16{0x009f, 0x009e, 0x00a3, 0x00a2, 0x006b, 0x0067, 0x0039, 0x0033}
	labTLS12RSAKT   = []uint16{0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f}
	labLegacyAll    = []uint16{0xc02c, 0xc02b, 0xc030, 0xc02f, 0xc014, 0xc013, 0xc00a, 0xc009, 0x0039, 0x0033, 0x0035, 0x002f}
)

var tlsAlertNames = map[uint8]string{
	0:   "close_notify",
	10:  "unexpected_message",
	20:  "bad_record_mac",
	40:  "handshake_failure",
	42:  "bad_certificate",
	47:  "illegal_parameter",
	48:  "unknown_ca",
	50:  "decode_error",
	51:  "decrypt_error",
	70:  "protocol_version",
	71:  "insufficient_security",
	80:  "internal_error",
	109: "missing_extension",
	112: "unrecognized_name",
	120: "no_application_protocol",
}

func alertInfo(code uint8) *TLSAlert {
	name, ok := tlsAlertNames[code]
	if !ok {
		name = fmt.Sprintf("alert_%d", code)
	}
	return &TLSAlert{Code: code, Name: name}
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLSv1.0"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS13:
		return "TLSv1.3"
	default:
		if v == 0 {
			return ""
		}
		return fmt.Sprintf("0x%04x", v)
	}
}

func groupDisplayName(g uint16) string {
	switch g {
	case groupDraftKyber768:
		return "X25519Kyber768Draft00"
	default:
		return probe.GroupName(g)
	}
}

// LoopbackServer runs an ephemeral loopback TLS server reflecting a ServerConfig.
type LoopbackServer struct {
	Config   ServerConfig
	Chain    *EphemeralChain
	Listener net.Listener
	Addr     string
	Port     int

	tlsConfig       *tls.Config
	flatClassicConf *tls.Config
	wg              sync.WaitGroup
	closed          atomic.Bool
}

// StartLoopbackServer starts a TLS server on 127.0.0.1:0 with ephemeral in-memory certs.
func StartLoopbackServer(cfg ServerConfig) (*LoopbackServer, error) {
	if cfg.CertProfile == "" {
		cfg.CertProfile = CertECDSAP384
	}
	if cfg.ChainLength <= 0 {
		cfg.ChainLength = 2
	}
	if cfg.MinVersion == 0 {
		if cfg.AllowTLS11 {
			cfg.MinVersion = tls.VersionTLS11
		} else {
			cfg.MinVersion = tls.VersionTLS12
		}
	}
	if cfg.MaxVersion == 0 {
		cfg.MaxVersion = tls.VersionTLS13
	}
	if cfg.GroupMode == "" {
		cfg.GroupMode = GroupModeHybridPreferred
	}

	chain, err := GenerateEphemeralChain(cfg.CertProfile, cfg.ChainLength)
	if err != nil {
		return nil, err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen loopback: %w", err)
	}

	baseConf := buildServerTLSConfig(cfg, chain, false)
	flatConf := buildServerTLSConfig(cfg, chain, true)

	srv := &LoopbackServer{
		Config:          cfg,
		Chain:           chain,
		Listener:        ln,
		Addr:            ln.Addr().String(),
		Port:            ln.Addr().(*net.TCPAddr).Port,
		tlsConfig:       baseConf,
		flatClassicConf: flatConf,
	}

	srv.wg.Add(1)
	go srv.serve()
	return srv, nil
}

func buildServerTLSConfig(cfg ServerConfig, chain *EphemeralChain, flatClassicalFallback bool) *tls.Config {
	tc := &tls.Config{
		Certificates: []tls.Certificate{chain.TLSCert},
		MinVersion:   cfg.MinVersion,
		MaxVersion:   cfg.MaxVersion,
	}
	if cfg.AllowRSAKT {
		tc.CipherSuites = []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		}
	}

	if flatClassicalFallback {
		tc.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
		return tc
	}

	switch cfg.GroupMode {
	case GroupModeHybridPreferred, GroupModeHybridSupported:
		tc.CurvePreferences = []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
		}
	case GroupModeHybridOnly:
		tc.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	case GroupModeClassicalOnly:
		tc.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	case GroupModeCNSAHybrid:
		tc.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024}
	case GroupModeCNSAPure:
		tc.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
	default:
		tc.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
	}
	return tc
}

func (s *LoopbackServer) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.Listener.Accept()
		if err != nil {
			if s.closed.Load() {
				return
			}
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

func (s *LoopbackServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	chosenCfg := s.tlsConfig
	var prefix []byte

	// Optional wire-level ClientHello peek to emulate flat OpenSSL ':' syntax
	// (no HRR when client sends X25519 share even though 4588 is in supported_groups),
	// and opt-in synthetic negative-test acceptors for draft-kyber / MLKEM512.
	needPeek := s.Config.GroupMode == GroupModeHybridSupported ||
		s.Config.AcceptDraft ||
		s.Config.Accept512

	if needPeek {
		chRec, err := readSingleTLSRecord(conn)
		if err != nil {
			return
		}
		prefix = chRec
		groups, shares := parseClientHelloGroupsAndShares(chRec)

		// Emulate OpenSSL flat list `X25519MLKEM768:X25519`: if client offers X25519
		// key share without X25519MLKEM768 key share, accept X25519 directly without HRR.
		if s.Config.GroupMode == GroupModeHybridSupported &&
			containsGroup(shares, probe.GroupX25519) &&
			!containsGroup(shares, probe.GroupX25519MLKEM768) {
			chosenCfg = s.flatClassicConf
		}

		// Emulate misconfigured server accepting obsolete draft Kyber768 (25497) or MLKEM512 (512).
		if s.Config.AcceptDraft && containsGroup(groups, groupDraftKyber768) {
			sendSyntheticServerHello(conn, groupDraftKyber768)
			return
		}
		if s.Config.Accept512 && containsGroup(groups, probe.GroupMLKEM512) {
			sendSyntheticServerHello(conn, probe.GroupMLKEM512)
			return
		}
	}

	wrapped := net.Conn(conn)
	if len(prefix) > 0 {
		wrapped = &prefixConn{Conn: conn, reader: io.MultiReader(bytes.NewReader(prefix), conn)}
	}
	tconn := tls.Server(wrapped, chosenCfg)
	if err := tconn.Handshake(); err != nil {
		return
	}
	_, _ = tconn.Write([]byte("OK"))
	_ = tconn.Close()
}

// Close shuts down the loopback server and waits for handlers to exit.
func (s *LoopbackServer) Close() {
	if s.closed.CompareAndSwap(false, true) {
		_ = s.Listener.Close()
	}
	s.wg.Wait()
}

type prefixConn struct {
	net.Conn
	reader io.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) {
	return p.reader.Read(b)
}

func readSingleTLSRecord(conn net.Conn) ([]byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return nil, err
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen > 16384+2048 {
		return nil, fmt.Errorf("TLS record too large: %d", recLen)
	}
	body := make([]byte, recLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	out := make([]byte, 5+recLen)
	copy(out, hdr)
	copy(out[5:], body)
	return out, nil
}

// parseClientHelloGroupsAndShares extracts supported_groups (0x000a) and key_share groups (0x0033).
func parseClientHelloGroupsAndShares(rec []byte) (groups []uint16, shareGroups []uint16) {
	if len(rec) < 9 || rec[0] != 22 || rec[5] != 1 {
		return nil, nil
	}
	hsLen := int(rec[6])<<16 | int(rec[7])<<8 | int(rec[8])
	if 9+hsLen > len(rec) || hsLen < 38 {
		return nil, nil
	}
	body := rec[9 : 9+hsLen]
	pos := 2 + 32 // legacy_version + random
	if pos >= len(body) {
		return nil, nil
	}
	sidLen := int(body[pos])
	pos += 1 + sidLen
	if pos+2 > len(body) {
		return nil, nil
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(body) {
		return nil, nil
	}
	compLen := int(body[pos])
	pos += 1 + compLen
	if pos+2 > len(body) {
		return nil, nil
	}
	extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	end := pos + extLen
	if end > len(body) {
		end = len(body)
	}
	for pos+4 <= end {
		et := binary.BigEndian.Uint16(body[pos : pos+2])
		el := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+el > end {
			break
		}
		eb := body[pos : pos+el]
		pos += el
		switch et {
		case 0x000a: // supported_groups
			if len(eb) >= 2 {
				listLen := int(binary.BigEndian.Uint16(eb[0:2]))
				for p := 2; p+2 <= len(eb) && p < 2+listLen; p += 2 {
					groups = append(groups, binary.BigEndian.Uint16(eb[p:p+2]))
				}
			}
		case 0x0033: // key_share
			if len(eb) >= 2 {
				listLen := int(binary.BigEndian.Uint16(eb[0:2]))
				p := 2
				limit := 2 + listLen
				if limit > len(eb) {
					limit = len(eb)
				}
				for p+4 <= limit {
					g := binary.BigEndian.Uint16(eb[p : p+2])
					kl := int(binary.BigEndian.Uint16(eb[p+2 : p+4]))
					shareGroups = append(shareGroups, g)
					p += 4 + kl
				}
			}
		}
	}
	return groups, shareGroups
}

func containsGroup(s []uint16, v uint16) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// sendSyntheticServerHello emits a minimal TLS 1.3 ServerHello selecting group g (for negative-test emulation).
func sendSyntheticServerHello(conn net.Conn, g uint16) {
	var sh []byte
	sh = append(sh, 0x03, 0x03) // legacy_version TLS 1.2
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	sh = append(sh, rnd...)
	sh = append(sh, 0)          // session_id_echo len
	sh = append(sh, 0x13, 0x02) // TLS_AES_256_GCM_SHA384
	sh = append(sh, 0)          // legacy_compression_method

	var exts []byte
	// supported_versions = TLS 1.3
	exts = append(exts, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
	// key_share = group + 32-byte dummy payload
	ks := make([]byte, 36)
	binary.BigEndian.PutUint16(ks[0:2], g)
	binary.BigEndian.PutUint16(ks[2:4], 32)
	exts = append(exts, 0x00, 0x33, 0x00, 0x24)
	exts = append(exts, ks...)

	sh = append(sh, byte(len(exts)>>8), byte(len(exts)))
	sh = append(sh, exts...)

	hs := make([]byte, 4+len(sh))
	hs[0] = 2 // ServerHello
	hs[1] = byte(len(sh) >> 16)
	hs[2] = byte(len(sh) >> 8)
	hs[3] = byte(len(sh))
	copy(hs[4:], sh)

	rec := make([]byte, 5+len(hs))
	rec[0] = 22
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	_, _ = conn.Write(rec)
}

// countingConn tracks wire bytes sent and received for a real loopback handshake.
type countingConn struct {
	net.Conn
	sent     atomic.Int64
	received atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.received.Add(int64(n))
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.sent.Add(int64(n))
	}
	return n, err
}

// buildLabClientHello builds a raw TLS ClientHello supporting ML-DSA signature schemes
// and optional negative-test dummy shares (25497 draft Kyber, 512 MLKEM512).
func buildLabClientHello(sni string, maxVersion uint16, ciphers, groups []uint16, shares []probe.RawKeyShare, includeMLDSASigs bool) []byte {
	var body []byte
	legacyVer := uint16(probe.TLSVersion12)
	if maxVersion == probe.TLSVersion10 || maxVersion == probe.TLSVersion11 {
		legacyVer = maxVersion
	}
	body = append(body, byte(legacyVer>>8), byte(legacyVer))

	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body = append(body, rnd...)

	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	body = append(body, byte(len(sid)))
	body = append(body, sid...)

	body = append(body, byte(len(ciphers)*2>>8), byte(len(ciphers)*2))
	for _, c := range ciphers {
		body = append(body, byte(c>>8), byte(c))
	}
	body = append(body, 1, 0) // null compression

	var exts []byte
	addExt := func(typ uint16, b []byte) {
		exts = append(exts, byte(typ>>8), byte(typ), byte(len(b)>>8), byte(len(b)))
		exts = append(exts, b...)
	}

	if sni != "" && net.ParseIP(sni) == nil {
		var l []byte
		l = append(l, 0, byte(len(sni)>>8), byte(len(sni)))
		l = append(l, []byte(sni)...)
		var se []byte
		se = append(se, byte(len(l)>>8), byte(len(l)))
		se = append(se, l...)
		addExt(0x0000, se)
	}

	if len(groups) > 0 {
		sg := make([]byte, 2+len(groups)*2)
		binary.BigEndian.PutUint16(sg[0:2], uint16(len(groups)*2))
		for i, g := range groups {
			binary.BigEndian.PutUint16(sg[2+i*2:4+i*2], g)
		}
		addExt(0x000a, sg)
	}

	addExt(0x000b, []byte{1, 0})

	sigAlgs := []uint16{0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601}
	if includeMLDSASigs {
		sigAlgs = append([]uint16{sigAlgMLDSA44, sigAlgMLDSA65, sigAlgMLDSA87}, sigAlgs...)
	}
	sa := make([]byte, 2+len(sigAlgs)*2)
	binary.BigEndian.PutUint16(sa[0:2], uint16(len(sigAlgs)*2))
	for i, s := range sigAlgs {
		binary.BigEndian.PutUint16(sa[2+i*2:4+i*2], s)
	}
	addExt(0x000d, sa)

	if maxVersion == probe.TLSVersion13 {
		addExt(0x002b, []byte{4, 0x03, 0x04, 0x03, 0x03})
		addExt(0x002d, []byte{1, 1})
		var ksList []byte
		for _, sh := range shares {
			ksList = append(ksList, byte(sh.Group>>8), byte(sh.Group), byte(len(sh.Data)>>8), byte(len(sh.Data)))
			ksList = append(ksList, sh.Data...)
		}
		ksBody := make([]byte, 2+len(ksList))
		binary.BigEndian.PutUint16(ksBody[0:2], uint16(len(ksList)))
		copy(ksBody[2:], ksList)
		addExt(0x0033, ksBody)
	}

	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = 1
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = 22
	rec[1] = 0x03
	rec[2] = 0x01
	if maxVersion == probe.TLSVersion10 || maxVersion == probe.TLSVersion11 {
		rec[2] = byte(maxVersion & 0xff)
	}
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func makeLabShare(g uint16) (probe.RawKeyShare, error) {
	switch g {
	case groupDraftKyber768:
		// Obsolete draft X25519Kyber768Draft00: 1184+32 = 1216 B synthetic share.
		buf := make([]byte, 1216)
		_, _ = rand.Read(buf)
		return probe.RawKeyShare{Group: g, Data: buf}, nil
	case probe.GroupMLKEM512:
		buf := make([]byte, 800)
		_, _ = rand.Read(buf)
		return probe.RawKeyShare{Group: g, Data: buf}, nil
	default:
		return probe.MakeKeyShare(g)
	}
}

// RunClientMatrix executes the required client profile matrix against a LoopbackServer
// using real Go 1.27.5 handshakes and Instrument R raw ClientHello probes.
func RunClientMatrix(ctx context.Context, srv *LoopbackServer, mssBytes int) ([]ClientResult, string, error) {
	if mssBytes <= 0 {
		mssBytes = DefaultMSSBytes
	}
	includeMLDSA := isMLDSACertProfile(srv.Config.CertProfile)
	pinned := netip.MustParseAddr("127.0.0.1")
	timeout := 3 * time.Second

	type matrixSpec struct {
		profile   string
		useGoTLS  bool
		maxVer    uint16
		minVer    uint16
		ciphers   []uint16
		groups    []uint16
		shares    []uint16
		negReject bool // expect rejection (unexpected-ok if SH accepted)
		optional  bool // may fail without harm unless the active profile asks for it
	}

	specs := []matrixSpec{
		{
			profile:  "modern-hybrid",
			useGoTLS: true,
			minVer:   tls.VersionTLS13,
			maxVer:   tls.VersionTLS13,
			groups:   []uint16{probe.GroupX25519MLKEM768, probe.GroupX25519, probe.GroupSecP256r1},
		},
		{
			profile:  "modern-classical",
			useGoTLS: true,
			minVer:   tls.VersionTLS13,
			maxVer:   tls.VersionTLS13,
			groups:   []uint16{probe.GroupX25519, probe.GroupSecP256r1, probe.GroupSecP384r1},
		},
		{
			profile: "hrr",
			maxVer:  probe.TLSVersion13,
			ciphers: labTLS13Ciphers,
			groups:  []uint16{probe.GroupX25519MLKEM768, probe.GroupX25519},
			shares:  []uint16{probe.GroupX25519},
		},
		{
			profile:  "tls12-ecdhe",
			useGoTLS: true,
			minVer:   tls.VersionTLS12,
			maxVer:   tls.VersionTLS12,
			ciphers:  labTLS12ECDHE,
			groups:   []uint16{probe.GroupX25519, probe.GroupSecP256r1, probe.GroupSecP384r1},
		},
		{
			profile:  "tls12-dhe",
			optional: true,
			maxVer:   probe.TLSVersion12,
			ciphers:  labTLS12DHE,
		},
		{
			profile:   "tls12-rsa",
			maxVer:    probe.TLSVersion12,
			ciphers:   labTLS12RSAKT,
			groups:    []uint16{probe.GroupX25519, probe.GroupSecP256r1},
			negReject: true,
		},
		{
			profile:  "cnsa-hybrid",
			optional: true,
			useGoTLS: true,
			minVer:   tls.VersionTLS13,
			maxVer:   tls.VersionTLS13,
			groups:   []uint16{probe.GroupSecP384MLKEM1024},
		},
		{
			profile:  "cnsa-pure",
			optional: true,
			useGoTLS: true,
			minVer:   tls.VersionTLS13,
			maxVer:   tls.VersionTLS13,
			groups:   []uint16{probe.GroupMLKEM1024},
		},
		{
			profile:   "legacy-tls11",
			maxVer:    probe.TLSVersion11,
			ciphers:   labLegacyAll,
			groups:    []uint16{probe.GroupSecP256r1, probe.GroupSecP384r1},
			negReject: true,
		},
		{
			profile:   "draft-kyber-neg",
			maxVer:    probe.TLSVersion13,
			ciphers:   labTLS13Ciphers,
			groups:    []uint16{groupDraftKyber768},
			shares:    []uint16{groupDraftKyber768},
			negReject: true,
		},
		{
			profile:   "mlkem512-neg",
			maxVer:    probe.TLSVersion13,
			ciphers:   labTLS13Ciphers,
			groups:    []uint16{probe.GroupMLKEM512},
			shares:    []uint16{probe.GroupMLKEM512},
			negReject: true,
		},
	}

	results := make([]ClientResult, 0, len(specs))
	for _, sp := range specs {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		var cr ClientResult
		// No answer at all on loopback means a busy machine, not a server that refuses:
		// try again, so that load neither fails a good client nor passes a negative one.
		for try := 0; try < 3; try++ {
			if sp.useGoTLS {
				cr = runGoTLSClient(ctx, srv, sp.profile, sp.minVer, sp.maxVer, sp.groups, sp.ciphers, mssBytes)
			} else {
				cr = runRawClient(ctx, pinned, srv.Port, timeout, sp.profile, sp.maxVer, sp.ciphers, sp.groups, sp.shares, includeMLDSA, sp.negReject, mssBytes, srv.Chain.TotalDERBytes)
			}
			if cr.Result != "fail" || cr.TLSAlert != nil || ctx.Err() != nil {
				break
			}
		}
		switch {
		case sp.negReject:
			cr.Expected = "reject"
		case sp.optional:
			cr.Expected = "optional"
		default:
			cr.Expected = "ok"
		}
		results = append(results, cr)
	}

	// Also run Instrument R summary probes (T1, T2, T5, T6, T4_4589, T4_514) for canonical probe verdict.
	probeVerdict := runInstrumentRVerdict(ctx, pinned, srv.Port, timeout, includeMLDSA)
	return results, probeVerdict, nil
}

func runGoTLSClient(ctx context.Context, srv *LoopbackServer, profile string, minVer, maxVer uint16, groups, ciphers []uint16, mssBytes int) ClientResult {
	cr := ClientResult{
		Profile:           profile,
		ExtraRTTIW10Basis: IW10BasisComputed,
	}

	dialer := net.Dialer{Timeout: 3 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", srv.Addr)
	if err != nil {
		cr.Result = "fail"
		cr.Detail = err.Error()
		return cr
	}
	cc := &countingConn{Conn: rawConn}
	defer func() { _ = cc.Close() }()

	curvePrefs := make([]tls.CurveID, 0, len(groups))
	for _, g := range groups {
		curvePrefs = append(curvePrefs, tls.CurveID(g))
	}
	tc := &tls.Config{
		RootCAs:          srv.Chain.RootPool,
		ServerName:       "localhost",
		MinVersion:       minVer,
		MaxVersion:       maxVer,
		CurvePreferences: curvePrefs,
	}
	if len(ciphers) > 0 && maxVer == tls.VersionTLS12 {
		tc.CipherSuites = ciphers
	}

	// Measure ClientHello bytes precisely via a peeking wrapper on the first write.
	peeker := &firstWriteConn{Conn: cc}
	tconn := tls.Client(peeker, tc)
	_ = tconn.SetDeadline(time.Now().Add(3 * time.Second))
	herr := tconn.Handshake()
	state := tconn.ConnectionState()

	cr.ClientHelloBytes = peeker.firstWriteLen()
	cr.BytesSent = int(cc.sent.Load())
	cr.BytesReceived = int(cc.received.Load())
	cr.ServerFlightBytes = cr.BytesReceived
	cr.ExtraRTTIW10Computed = ComputeIW10ExtraRTT(cr.ServerFlightBytes, mssBytes)

	if herr != nil {
		cr.Result = "fail"
		cr.Detail = herr.Error()
		if code, ok := extractAlertFromError(herr); ok {
			cr.TLSAlert = alertInfo(code)
		}
		return cr
	}

	cr.Result = "ok"
	cr.NegotiatedVersion = versionName(state.Version)
	cr.NegotiatedGroupID = uint16(state.CurveID)
	cr.NegotiatedGroup = groupDisplayName(uint16(state.CurveID))
	cr.HRRTriggered = state.HelloRetryRequest
	if state.Version == tls.VersionTLS13 {
		cr.RoundTripsMeasured = 1
		if state.HelloRetryRequest {
			cr.RoundTripsMeasured = 2
		}
	} else {
		cr.RoundTripsMeasured = 2
	}
	return cr
}

type firstWriteConn struct {
	net.Conn
	mu    sync.Mutex
	first int
}

func (f *firstWriteConn) Write(p []byte) (int, error) {
	f.mu.Lock()
	if f.first == 0 && len(p) > 0 {
		f.first = len(p)
	}
	f.mu.Unlock()
	return f.Conn.Write(p)
}

func (f *firstWriteConn) firstWriteLen() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.first
}

func extractAlertFromError(err error) (uint8, bool) {
	if err == nil {
		return 0, false
	}
	msg := err.Error()
	switch {
	case containsSubstr(msg, "handshake failure"):
		return 40, true
	case containsSubstr(msg, "protocol version"):
		return 70, true
	case containsSubstr(msg, "illegal parameter"):
		return 47, true
	case containsSubstr(msg, "bad certificate"):
		return 42, true
	case containsSubstr(msg, "unknown certificate authority"), containsSubstr(msg, "unknown authority"):
		return 48, true
	case containsSubstr(msg, "internal error"):
		return 80, true
	case containsSubstr(msg, "insufficient security"):
		return 71, true
	default:
		return 0, false
	}
}

func containsSubstr(s, sub string) bool {
	return bytes.Contains([]byte(s), []byte(sub))
}

func runRawClient(
	ctx context.Context,
	pinned netip.Addr,
	port int,
	timeout time.Duration,
	profile string,
	maxVer uint16,
	ciphers, groups, shareGroups []uint16,
	includeMLDSA bool,
	negReject bool,
	mssBytes int,
	certChainBytes int,
) ClientResult {
	cr := ClientResult{
		Profile:           profile,
		ExtraRTTIW10Basis: IW10BasisComputed,
	}

	var shares []probe.RawKeyShare
	for _, g := range shareGroups {
		sh, err := makeLabShare(g)
		if err != nil {
			cr.Result = "fail"
			cr.Detail = err.Error()
			return cr
		}
		shares = append(shares, sh)
	}

	ch := buildLabClientHello("localhost", maxVer, ciphers, groups, shares, includeMLDSA)
	cr.ClientHelloBytes = len(ch)
	cr.BytesSent = len(ch)

	readSKE := profile == "tls12-ecdhe" || profile == "tls12-dhe"
	res := probe.SendRawProbe(ctx, pinned, port, timeout, profile, ch, groups, readSKE, nil)

	switch res.Kind {
	case "SH":
		cr.NegotiatedVersion = versionName(res.Version)
		cr.NegotiatedGroupID = res.Group
		cr.NegotiatedGroup = groupDisplayName(res.Group)
		cr.RoundTripsMeasured = 1
		if res.Version != probe.TLSVersion13 {
			cr.RoundTripsMeasured = 2
		}
		cr.ServerFlightBytes = certChainBytes + 128
		cr.BytesReceived = cr.ServerFlightBytes
		cr.ExtraRTTIW10Computed = ComputeIW10ExtraRTT(cr.ServerFlightBytes, mssBytes)
		if negReject {
			cr.Result = "unexpected-ok"
			cr.Detail = fmt.Sprintf("server accepted disallowed profile %s (%s %s)", profile, cr.NegotiatedVersion, cr.NegotiatedGroup)
		} else {
			cr.Result = "ok"
		}
	case "HRR":
		cr.HRRTriggered = true
		cr.NegotiatedVersion = versionName(res.Version)
		cr.NegotiatedGroupID = res.Group
		cr.NegotiatedGroup = groupDisplayName(res.Group)
		cr.RoundTripsMeasured = 2
		// Build CH2 size estimate by generating the requested group's share.
		if ch2Share, err := makeLabShare(res.Group); err == nil {
			ch2 := buildLabClientHello("localhost", maxVer, ciphers, groups, []probe.RawKeyShare{ch2Share}, includeMLDSA)
			cr.ClientHello2Bytes = len(ch2)
			cr.BytesSent += len(ch2)
		}
		cr.ServerFlightBytes = certChainBytes + 220
		cr.BytesReceived = cr.ServerFlightBytes
		cr.ExtraRTTIW10Computed = ComputeIW10ExtraRTT(cr.ServerFlightBytes, mssBytes)
		if negReject {
			cr.Result = "unexpected-ok"
		} else {
			cr.Result = "ok"
		}
	case "alert":
		cr.TLSAlert = alertInfo(res.AlertDesc)
		cr.Detail = res.Detail
		cr.Result = "fail"
	default:
		cr.Detail = res.Detail
		cr.Result = "fail"
	}
	return cr
}

func runInstrumentRVerdict(ctx context.Context, pinned netip.Addr, port int, timeout time.Duration, includeMLDSA bool) string {
	s4588, err1 := probe.MakeKeyShare(probe.GroupX25519MLKEM768)
	s29, err2 := probe.MakeKeyShare(probe.GroupX25519)
	s4589, err3 := probe.MakeKeyShare(probe.GroupSecP384MLKEM1024)
	s514, err4 := probe.MakeKeyShare(probe.GroupMLKEM1024)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return "unknown"
	}

	t1Groups := []uint16{probe.GroupX25519MLKEM768}
	t1CH := buildLabClientHello("localhost", probe.TLSVersion13, labTLS13Ciphers, t1Groups, []probe.RawKeyShare{s4588}, includeMLDSA)
	t2Groups := []uint16{probe.GroupX25519MLKEM768, probe.GroupX25519}
	t2CH := buildLabClientHello("localhost", probe.TLSVersion13, labTLS13Ciphers, t2Groups, []probe.RawKeyShare{s29}, includeMLDSA)
	t5Groups := []uint16{probe.GroupX25519, probe.GroupSecP256r1, probe.GroupSecP384r1}
	t5CH := buildLabClientHello("localhost", probe.TLSVersion13, labTLS13Ciphers, t5Groups, []probe.RawKeyShare{s29}, includeMLDSA)
	t6CH := probe.BuildClientHello("localhost", probe.TLSVersion13, labTLS13Ciphers, t5Groups, []probe.RawKeyShare{s29}, len(t1CH))
	if includeMLDSA {
		t6CH = padClientHello(t5CH, len(t1CH))
	}
	t4_4589CH := buildLabClientHello("localhost", probe.TLSVersion13, labTLS13Ciphers, []uint16{probe.GroupSecP384MLKEM1024}, []probe.RawKeyShare{s4589}, includeMLDSA)
	t4_514CH := buildLabClientHello("localhost", probe.TLSVersion13, labTLS13Ciphers, []uint16{probe.GroupMLKEM1024}, []probe.RawKeyShare{s514}, includeMLDSA)

	probes := map[string]probe.FlightResult{
		"T1":      probe.SendRawProbe(ctx, pinned, port, timeout, "T1", t1CH, t1Groups, false, nil),
		"T2":      probe.SendRawProbe(ctx, pinned, port, timeout, "T2", t2CH, t2Groups, false, nil),
		"T5":      probe.SendRawProbe(ctx, pinned, port, timeout, "T5", t5CH, t5Groups, false, nil),
		"T6":      probe.SendRawProbe(ctx, pinned, port, timeout, "T6", t6CH, t5Groups, false, nil),
		"T4_4589": probe.SendRawProbe(ctx, pinned, port, timeout, "T4_4589", t4_4589CH, []uint16{probe.GroupSecP384MLKEM1024}, false, nil),
		"T4_514":  probe.SendRawProbe(ctx, pinned, port, timeout, "T4_514", t4_514CH, []uint16{probe.GroupMLKEM1024}, false, nil),
	}
	return probe.ClassifyTLSVerdict(probes)
}

func padClientHello(ch []byte, targetRecordSize int) []byte {
	if targetRecordSize <= len(ch)+4 || len(ch) < 9 {
		return ch
	}
	padLen := targetRecordSize - len(ch) - 4
	padExt := make([]byte, 4+padLen)
	binary.BigEndian.PutUint16(padExt[0:2], 0x0015) // RFC 7685 padding
	binary.BigEndian.PutUint16(padExt[2:4], uint16(padLen))

	out := make([]byte, len(ch)+len(padExt))
	copy(out, ch)
	copy(out[len(ch):], padExt)

	// Locate extensions length field inside ClientHello body.
	hsBody := out[9:]
	pos := 2 + 32
	if pos >= len(hsBody) {
		return ch
	}
	pos += 1 + int(hsBody[pos]) // session_id
	if pos+2 > len(hsBody) {
		return ch
	}
	pos += 2 + int(binary.BigEndian.Uint16(hsBody[pos:pos+2])) // cipher_suites
	if pos >= len(hsBody) {
		return ch
	}
	pos += 1 + int(hsBody[pos]) // compression_methods
	if pos+2 > len(hsBody) {
		return ch
	}
	curExtLen := int(binary.BigEndian.Uint16(hsBody[pos : pos+2]))
	binary.BigEndian.PutUint16(hsBody[pos:pos+2], uint16(curExtLen+len(padExt)))

	newHSLen := len(out) - 9
	out[6] = byte(newHSLen >> 16)
	out[7] = byte(newHSLen >> 8)
	out[8] = byte(newHSLen)
	binary.BigEndian.PutUint16(out[3:5], uint16(len(out)-5))
	return out
}
