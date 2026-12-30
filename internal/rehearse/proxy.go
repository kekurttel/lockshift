package rehearse

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kekurttel/lockshift/internal/probe"
)

// FaultMode specifies the middlebox fault-injection behavior on a loopback proxy.
type FaultMode string

const (
	FaultSplitClientHello FaultMode = "split-client-hello"
	FaultDropLargeHello   FaultMode = "drop-large-hello"
	FaultRSTLargeHello    FaultMode = "rst-large-hello"
	FaultLBAlternating    FaultMode = "lb-alternating"
)

// FaultProxy is a loopback TCP proxy that segments ClientHellos or injects middlebox faults.
type FaultProxy struct {
	Mode        FaultMode
	CutBytes    int
	CutDelay    time.Duration
	SizeCutoff  int
	TargetAddr  string
	AltAddr     string // used by FaultLBAlternating
	Listener    net.Listener
	Addr        string
	Port        int
	connCounter atomic.Uint64
	wg          sync.WaitGroup
	closed      atomic.Bool
}

// StartFaultProxy launches a loopback fault-injection proxy forwarding to targetAddr.
func StartFaultProxy(mode FaultMode, targetAddr, altAddr string, cutBytes int, cutDelay time.Duration, sizeCutoff int) (*FaultProxy, error) {
	if sizeCutoff <= 0 {
		sizeCutoff = DropLargeHelloCutoff
	}
	if cutDelay < 0 {
		cutDelay = 0
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &FaultProxy{
		Mode:       mode,
		CutBytes:   cutBytes,
		CutDelay:   cutDelay,
		SizeCutoff: sizeCutoff,
		TargetAddr: targetAddr,
		AltAddr:    altAddr,
		Listener:   ln,
		Addr:       ln.Addr().String(),
		Port:       ln.Addr().(*net.TCPAddr).Port,
	}
	p.wg.Add(1)
	go p.serve()
	return p, nil
}

func (p *FaultProxy) serve() {
	defer p.wg.Done()
	for {
		c, err := p.Listener.Accept()
		if err != nil {
			if p.closed.Load() {
				return
			}
			continue
		}
		p.wg.Add(1)
		go func(conn net.Conn) {
			defer p.wg.Done()
			p.handle(conn)
		}(c)
	}
}

func (p *FaultProxy) handle(client net.Conn) {
	defer func() { _ = client.Close() }()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))

	target := p.TargetAddr
	if p.Mode == FaultLBAlternating && p.AltAddr != "" {
		n := p.connCounter.Add(1)
		if n%2 == 0 {
			target = p.AltAddr
		}
	}

	switch p.Mode {
	case FaultDropLargeHello, FaultRSTLargeHello:
		rec, err := readSingleTLSRecord(client)
		if err != nil {
			return
		}
		if len(rec) > p.SizeCutoff {
			if p.Mode == FaultRSTLargeHello {
				if tc, ok := client.(*net.TCPConn); ok {
					_ = tc.SetLinger(0)
				}
				return
			}
			// FaultDropLargeHello: blackhole silently until client times out or proxy closes.
			time.Sleep(1500 * time.Millisecond)
			return
		}
		upstream, err := net.DialTimeout("tcp", target, 2*time.Second)
		if err != nil {
			return
		}
		defer func() { _ = upstream.Close() }()
		if _, err := upstream.Write(rec); err != nil {
			return
		}
		relayBidirectional(client, upstream)

	case FaultSplitClientHello:
		rec, err := readSingleTLSRecord(client)
		if err != nil {
			return
		}
		upstream, err := net.DialTimeout("tcp", target, 2*time.Second)
		if err != nil {
			return
		}
		defer func() { _ = upstream.Close() }()
		if err := writeSegmented(upstream, rec, p.CutBytes, p.CutDelay); err != nil {
			return
		}
		relayBidirectional(client, upstream)

	default:
		upstream, err := net.DialTimeout("tcp", target, 2*time.Second)
		if err != nil {
			return
		}
		defer func() { _ = upstream.Close() }()
		relayBidirectional(client, upstream)
	}
}

func writeSegmented(w io.Writer, data []byte, cut int, delay time.Duration) error {
	if cut <= 0 || cut >= len(data) {
		_, err := w.Write(data)
		return err
	}
	if _, err := w.Write(data[:cut]); err != nil {
		return err
	}
	if delay > 0 {
		time.Sleep(delay)
	}
	// If cut == 1, send a second small slice as well to exercise byte-level framing.
	if cut == 1 && len(data) > 5 {
		if _, err := w.Write(data[1:5]); err != nil {
			return err
		}
		if delay > 0 {
			time.Sleep(delay)
		}
		_, err := w.Write(data[5:])
		return err
	}
	_, err := w.Write(data[cut:])
	return err
}

func relayBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyClose := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}
	go copyClose(b, a)
	go copyClose(a, b)
	wg.Wait()
}

// Close shuts down the fault proxy and waits for active relays to complete.
func (p *FaultProxy) Close() {
	if p.closed.CompareAndSwap(false, true) {
		_ = p.Listener.Close()
	}
	p.wg.Wait()
}

// DefaultSplitCuts returns the standard ClientHello segmentation cut points (spec/09 §1.2).
func DefaultSplitCuts() []int {
	return []int{1, 100, 1200}
}

// RunSplitClientHelloTests verifies that srv tolerates fragmented ClientHellos across TCP segments.
func RunSplitClientHelloTests(ctx context.Context, srv *LoopbackServer, cuts []int, delay time.Duration) SplitHelloResult {
	if len(cuts) == 0 {
		cuts = DefaultSplitCuts()
	}
	if delay <= 0 {
		delay = DefaultSplitDelayMS * time.Millisecond
	}

	out := SplitHelloResult{
		CutsBytes:          append([]int(nil), cuts...),
		CH2AndServerFlight: true,
		AllPassed:          true,
		Results:            make([]SplitCutResult, 0, len(cuts)),
	}

	baseline := runGoTLSClient(ctx, srv, "modern-hybrid", tls.VersionTLS13, tls.VersionTLS13,
		[]uint16{probe.GroupX25519MLKEM768, probe.GroupX25519, probe.GroupSecP256r1}, nil, DefaultMSSBytes)

	for _, cut := range cuts {
		cr := SplitCutResult{CutBytes: cut}
		px, err := StartFaultProxy(FaultSplitClientHello, srv.Addr, "", cut, delay, 0)
		if err != nil {
			cr.Passed = false
			cr.Detail = err.Error()
			out.AllPassed = false
			out.Results = append(out.Results, cr)
			continue
		}

		dialer := net.Dialer{Timeout: 3 * time.Second}
		rawConn, err := dialer.DialContext(ctx, "tcp", px.Addr)
		if err != nil {
			px.Close()
			cr.Passed = false
			cr.Detail = err.Error()
			out.AllPassed = false
			out.Results = append(out.Results, cr)
			continue
		}

		tc := &tls.Config{
			RootCAs:          srv.Chain.RootPool,
			ServerName:       "localhost",
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		}
		tconn := tls.Client(rawConn, tc)
		_ = tconn.SetDeadline(time.Now().Add(3 * time.Second))
		herr := tconn.Handshake()
		state := tconn.ConnectionState()
		_ = tconn.Close()
		px.Close()

		if herr != nil {
			cr.Passed = false
			cr.Detail = herr.Error()
			out.AllPassed = false
		} else {
			cr.NegotiatedVersion = versionName(state.Version)
			cr.NegotiatedGroupID = uint16(state.CurveID)
			cr.NegotiatedGroup = groupDisplayName(uint16(state.CurveID))
			if cr.NegotiatedVersion == baseline.NegotiatedVersion && cr.NegotiatedGroupID == baseline.NegotiatedGroupID {
				cr.Passed = true
			} else {
				cr.Passed = false
				cr.Detail = "mismatch with unsplit baseline"
				out.AllPassed = false
			}
		}
		out.Results = append(out.Results, cr)
	}

	return out
}

// RunMiddleboxSelfTests verifies Instrument R classifies fault-injected middleboxes honestly:
// drop-large-hello -> size-intolerant (never classical-only),
// rst-large-hello -> size-intolerant,
// lb-alternating -> mixed (unstable across repeats).
func RunMiddleboxSelfTests(ctx context.Context) (*MiddleboxSelfTest, error) {
	hybSrv, err := StartLoopbackServer(ServerConfig{
		Label:       "self-test-hybrid",
		GroupMode:   GroupModeHybridPreferred,
		MinVersion:  tls.VersionTLS12,
		MaxVersion:  tls.VersionTLS13,
		CertProfile: CertECDSAP384,
		ChainLength: 2,
	})
	if err != nil {
		return nil, err
	}
	defer hybSrv.Close()

	clsSrv, err := StartLoopbackServer(ServerConfig{
		Label:       "self-test-classical",
		GroupMode:   GroupModeClassicalOnly,
		MinVersion:  tls.VersionTLS12,
		MaxVersion:  tls.VersionTLS13,
		CertProfile: CertECDSAP384,
		ChainLength: 2,
	})
	if err != nil {
		return nil, err
	}
	defer clsSrv.Close()

	pinned := netip.MustParseAddr("127.0.0.1")
	timeout := 600 * time.Millisecond

	st := &MiddleboxSelfTest{Passed: true}

	// 1. drop-large-hello
	dropPx, err := StartFaultProxy(FaultDropLargeHello, hybSrv.Addr, "", 0, 0, DropLargeHelloCutoff)
	if err != nil {
		return nil, err
	}
	dropVerdict := classifyThroughProxy(ctx, pinned, dropPx.Port, timeout)
	dropPx.Close()
	st.DropLargeHelloClassifiedAs = dropVerdict
	st.DropLargeHelloPassed = dropVerdict == "size-intolerant"
	if !st.DropLargeHelloPassed {
		st.Passed = false
	}

	// 2. rst-large-hello
	rstPx, err := StartFaultProxy(FaultRSTLargeHello, hybSrv.Addr, "", 0, 0, DropLargeHelloCutoff)
	if err != nil {
		return nil, err
	}
	rstVerdict := classifyThroughProxy(ctx, pinned, rstPx.Port, timeout)
	rstPx.Close()
	st.RSTLargeHelloClassifiedAs = rstVerdict
	st.RSTLargeHelloPassed = rstVerdict == "size-intolerant"
	if !st.RSTLargeHelloPassed {
		st.Passed = false
	}

	// 3. lb-alternating (hybrid-preferred <-> classical-only)
	lbPx, err := StartFaultProxy(FaultLBAlternating, hybSrv.Addr, clsSrv.Addr, 0, 0, 0)
	if err != nil {
		return nil, err
	}
	stable, _, _, _ := probe.RunConsistencyCheck(ctx, pinned, lbPx.Port, "localhost", timeout, 3, nil, nil, nil)
	lbPx.Close()
	if !stable {
		st.LBAlternatingClassifiedAs = "mixed"
		st.LBAlternatingPassed = true
	} else {
		st.LBAlternatingClassifiedAs = "hybrid-preferred"
		st.LBAlternatingPassed = false
		st.Passed = false
	}

	return st, nil
}

func classifyThroughProxy(ctx context.Context, pinned netip.Addr, port int, timeout time.Duration) string {
	s4588, err1 := probe.MakeKeyShare(probe.GroupX25519MLKEM768)
	s29, err2 := probe.MakeKeyShare(probe.GroupX25519)
	if err1 != nil || err2 != nil {
		return "unknown"
	}
	t1Groups := []uint16{probe.GroupX25519MLKEM768}
	t1CH := probe.BuildClientHello("localhost", probe.TLSVersion13, labTLS13Ciphers, t1Groups, []probe.RawKeyShare{s4588}, 0)
	t2Groups := []uint16{probe.GroupX25519MLKEM768, probe.GroupX25519}
	t2CH := probe.BuildClientHello("localhost", probe.TLSVersion13, labTLS13Ciphers, t2Groups, []probe.RawKeyShare{s29}, 0)
	t5Groups := []uint16{probe.GroupX25519, probe.GroupSecP256r1, probe.GroupSecP384r1}
	t5CH := probe.BuildClientHello("localhost", probe.TLSVersion13, labTLS13Ciphers, t5Groups, []probe.RawKeyShare{s29}, 0)
	// Ensure padded T6 exceeds the cutoff (> 1,400 B) matching oversized T1 ClientHello.
	t6Target := len(t1CH)
	if t6Target <= DropLargeHelloCutoff {
		t6Target = DropLargeHelloCutoff + 16
	}
	// When testing drop/rst at 1,400 B, also make sure T1 itself is > 1,400 B by padding if needed.
	if len(t1CH) <= DropLargeHelloCutoff {
		t1CH = probe.BuildClientHello("localhost", probe.TLSVersion13, labTLS13Ciphers, t1Groups, []probe.RawKeyShare{s4588}, t6Target)
	}
	t6CH := probe.BuildClientHello("localhost", probe.TLSVersion13, labTLS13Ciphers, t5Groups, []probe.RawKeyShare{s29}, t6Target)

	probes := map[string]probe.FlightResult{
		"T1": probe.SendRawProbe(ctx, pinned, port, timeout, "T1", t1CH, t1Groups, false, nil),
		"T2": probe.SendRawProbe(ctx, pinned, port, timeout, "T2", t2CH, t2Groups, false, nil),
		"T5": probe.SendRawProbe(ctx, pinned, port, timeout, "T5", t5CH, t5Groups, false, nil),
		"T6": probe.SendRawProbe(ctx, pinned, port, timeout, "T6", t6CH, t5Groups, false, nil),
	}
	return probe.ClassifyTLSVerdict(probes)
}
