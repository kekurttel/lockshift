package pcap

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"
)

// ErrUnsupportedFormat is returned when input is not a classic libpcap file.
var ErrUnsupportedFormat = errors.New("unsupported capture format")

// ErrUnsupportedLinkType is returned when the libpcap link type is not supported.
var ErrUnsupportedLinkType = errors.New("unsupported link type")

var (
	magicLEUS = [4]byte{0xd4, 0xc3, 0xb2, 0xa1} // 0xa1b2c3d4 in LE
	magicBEUS = [4]byte{0xa1, 0xb2, 0xc3, 0xd4} // 0xa1b2c3d4 in BE
	magicLENS = [4]byte{0x4d, 0x3c, 0xb2, 0xa1} // 0xa1b23c4d in LE
	magicBENS = [4]byte{0xa1, 0xb2, 0x3c, 0x4d} // 0xa1b23c4d in BE
	magicNG   = [4]byte{0x0a, 0x0d, 0x0d, 0x0a} // pcapng Section Header Block
)

// AnalyzeFile opens a classic libpcap file (refusing symlinks) and analyzes unencrypted
// TLS and SSH handshakes offline without decryption or live capture.
func AnalyzeFile(path string, opts Options) (*Report, error) {
	opts = opts.withDefaults()
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular file %q", path)
	}
	return Analyze(f, opts)
}

// Analyze reads a classic libpcap stream up to opts.MaxFileBytes and returns
// a privacy-preserving Report containing only aggregate counts and anonymized flow summaries.
func Analyze(r io.Reader, opts Options) (*Report, error) {
	opts = opts.withDefaults()

	rep := &Report{
		Notice: PrivacyNotice,
		Coverage: Coverage{
			MaxFileBytes:    opts.MaxFileBytes,
			MaxFlows:        opts.MaxFlows,
			MaxSnaplen:      opts.MaxSnaplen,
			MaxBytesPerFlow: opts.MaxBytesPerFlow,
		},
		TLS: TLSSummary{
			Versions:          map[string]int{},
			SupportedGroups:   map[string]int{},
			KeyShareGroups:    map[string]int{},
			SelectedGroups:    map[string]int{},
			HRRSelectedGroups: map[string]int{},
		},
		SSH: SSHSummary{
			KexAlgorithms:       map[string]int{},
			HostKeyAlgorithms:   map[string]int{},
			ServerBannersByName: map[string]int{},
		},
		Flows: []FlowSummary{},
	}

	// Enforce total read cap without unbounded buffering.
	limited := &countingReader{r: io.LimitReader(r, opts.MaxFileBytes+1), limit: opts.MaxFileBytes}

	var ghdr [24]byte
	if _, err := io.ReadFull(limited, ghdr[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("%w: truncated libpcap global header", ErrUnsupportedFormat)
		}
		return nil, err
	}

	var bo binary.ByteOrder
	var magic [4]byte
	copy(magic[:], ghdr[0:4])
	switch magic {
	case magicLEUS:
		bo = binary.LittleEndian
		rep.Coverage.ByteOrder = "little"
	case magicBEUS:
		bo = binary.BigEndian
		rep.Coverage.ByteOrder = "big"
	case magicLENS:
		bo = binary.LittleEndian
		rep.Coverage.ByteOrder = "little"
		rep.Coverage.NanoTimestamps = true
	case magicBENS:
		bo = binary.BigEndian
		rep.Coverage.ByteOrder = "big"
		rep.Coverage.NanoTimestamps = true
	case magicNG:
		return nil, fmt.Errorf("%w: pcapng is not supported yet; convert to classic libpcap (e.g. editcap -F pcap)", ErrUnsupportedFormat)
	default:
		return nil, fmt.Errorf("%w: unrecognized magic bytes %x", ErrUnsupportedFormat, magic)
	}

	linkType := bo.Uint32(ghdr[20:24])
	rep.Coverage.LinkType = linkType
	rep.Coverage.LinkTypeName = LinkTypeName(linkType)
	switch linkType {
	case LinkTypeNull, LinkTypeEthernet, LinkTypeRaw, LinkTypeLinuxSLL:
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedLinkType, rep.Coverage.LinkTypeName)
	}

	var salt [16]byte
	_, _ = rand.Read(salt[:])

	flows := make(map[[16]byte]*tcpFlow)
	pktBuf := make([]byte, 0, min(int(opts.MaxSnaplen), 4096))

	var phdr [16]byte
	for {
		n, err := io.ReadFull(limited, phdr[:])
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			if errors.Is(err, io.ErrUnexpectedEOF) {
				if n > 0 {
					rep.Coverage.FileTruncated = true
				}
				break
			}
			return nil, err
		}
		if limited.exceeded {
			rep.Coverage.FileTruncated = true
			break
		}

		inclLen := bo.Uint32(phdr[8:12])
		origLen := bo.Uint32(phdr[12:16])
		rep.Coverage.PacketsTotal++

		if inclLen > opts.MaxSnaplen {
			rep.Coverage.PacketsMalformed++
			rep.Coverage.PacketsDropped++
			rep.Coverage.FileTruncated = true
			break
		}
		if origLen > inclLen {
			rep.Coverage.PacketsTruncated++
		}

		if cap(pktBuf) < int(inclLen) {
			pktBuf = make([]byte, inclLen)
		} else {
			pktBuf = pktBuf[:inclLen]
		}
		if inclLen > 0 {
			if _, err := io.ReadFull(limited, pktBuf); err != nil {
				rep.Coverage.PacketsTruncated++
				rep.Coverage.FileTruncated = true
				break
			}
		}
		if limited.exceeded {
			rep.Coverage.FileTruncated = true
			break
		}

		l3, isIPv6, ok := decodeLink(linkType, pktBuf)
		if !ok {
			rep.Coverage.PacketsNonIP++
			continue
		}
		srcIP, dstIP, l4, frag, truncated, ok := decodeIP(l3, isIPv6)
		if frag {
			rep.Coverage.PacketsFragmented++
			continue
		}
		if truncated {
			rep.Coverage.PacketsTruncated++
		}
		if !ok {
			if len(l4) == 0 && srcIP == nil && dstIP == nil {
				rep.Coverage.PacketsMalformed++
			} else {
				rep.Coverage.PacketsNonTCP++
			}
			continue
		}
		srcPort, dstPort, seq, flags, payload, ok := decodeTCP(l4)
		if !ok {
			rep.Coverage.PacketsMalformed++
			continue
		}
		rep.Coverage.PacketsParsed++

		isSYN := flags&0x02 != 0
		isPureSYN := isSYN && (flags&0x10 == 0)
		if len(payload) == 0 && !isSYN {
			continue
		}

		key, dir := makeFlowKey(salt, srcIP, srcPort, dstIP, dstPort)
		fl, exists := flows[key]
		if !exists {
			if len(flows) >= opts.MaxFlows {
				rep.Coverage.FlowsDropped++
				rep.Coverage.PacketsDropped++
				continue
			}
			fl = &tcpFlow{}
			flows[key] = fl
		}
		if isPureSYN && !fl.synKnown {
			fl.synKnown = true
			fl.clientDir = dir
			fl.serverPort = dstPort
		}
		d := &fl.dirs[dir]
		if d.dstPort == 0 && d.srcPort == 0 {
			d.srcPort = srcPort
			d.dstPort = dstPort
		}
		if isSYN && !d.hasSeq {
			d.hasSeq = true
			d.nextSeq = seq + 1
		}
		if len(payload) > 0 {
			d.add(seq, payload, opts.MaxBytesPerFlow, opts.MaxOOOSegments)
		}
	}

	if limited.exceeded {
		rep.Coverage.FileTruncated = true
	}
	rep.Coverage.BytesRead = limited.n
	rep.Coverage.FlowsTotal = len(flows)

	// Analyze each flow and immediately drop raw reassembly buffers.
	for _, fl := range flows {
		fl.dirs[0].ooo = nil
		fl.dirs[1].ooo = nil
		summary, truncated, hasTLS, hasSSH := analyzeFlow(fl)
		fl.dirs[0].buf = nil
		fl.dirs[1].buf = nil

		if truncated {
			rep.Coverage.FlowsTruncated++
		}
		if hasTLS {
			rep.Coverage.FlowsWithTLS++
			recordTLSSummary(&rep.TLS, summary)
			rep.Flows = append(rep.Flows, summary)
		} else if hasSSH {
			rep.Coverage.FlowsWithSSH++
			recordSSHSummary(&rep.SSH, summary)
			rep.Flows = append(rep.Flows, summary)
		} else {
			rep.Coverage.FlowsUnparsed++
		}
	}

	sort.Slice(rep.Flows, func(i, j int) bool {
		a, b := rep.Flows[i], rep.Flows[j]
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		if a.ServerPort != b.ServerPort {
			return a.ServerPort < b.ServerPort
		}
		if a.SNI != b.SNI {
			return a.SNI < b.SNI
		}
		if a.SelectedGroup != b.SelectedGroup {
			return a.SelectedGroup < b.SelectedGroup
		}
		return a.SSHServerBanner < b.SSHServerBanner
	})

	// Clean empty maps so JSON stays compact.
	if len(rep.TLS.Versions) == 0 {
		rep.TLS.Versions = nil
	}
	if len(rep.TLS.SupportedGroups) == 0 {
		rep.TLS.SupportedGroups = nil
	}
	if len(rep.TLS.KeyShareGroups) == 0 {
		rep.TLS.KeyShareGroups = nil
	}
	if len(rep.TLS.SelectedGroups) == 0 {
		rep.TLS.SelectedGroups = nil
	}
	if len(rep.TLS.HRRSelectedGroups) == 0 {
		rep.TLS.HRRSelectedGroups = nil
	}
	if len(rep.SSH.KexAlgorithms) == 0 {
		rep.SSH.KexAlgorithms = nil
	}
	if len(rep.SSH.HostKeyAlgorithms) == 0 {
		rep.SSH.HostKeyAlgorithms = nil
	}
	if len(rep.SSH.ServerBannersByName) == 0 {
		rep.SSH.ServerBannersByName = nil
	}

	rep.Coverage.Complete = !rep.Coverage.FileTruncated &&
		rep.Coverage.PacketsTruncated == 0 &&
		rep.Coverage.PacketsMalformed == 0 &&
		rep.Coverage.PacketsDropped == 0 &&
		rep.Coverage.FlowsDropped == 0 &&
		rep.Coverage.FlowsTruncated == 0

	return rep, nil
}

type countingReader struct {
	r        io.Reader
	n        int64
	limit    int64
	exceeded bool
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.limit {
		c.exceeded = true
		c.n = c.limit
	}
	return n, err
}

func decodeLink(dlt uint32, pkt []byte) (l3 []byte, isIPv6 bool, ok bool) {
	switch dlt {
	case LinkTypeEthernet:
		if len(pkt) < 14 {
			return nil, false, false
		}
		ethType := binary.BigEndian.Uint16(pkt[12:14])
		off := 14
		// Handle up to 4 stacked 802.1Q / 802.1ad VLAN tags.
		for tags := 0; tags < 4 && (ethType == 0x8100 || ethType == 0x88a8); tags++ {
			if off+4 > len(pkt) {
				return nil, false, false
			}
			ethType = binary.BigEndian.Uint16(pkt[off+2 : off+4])
			off += 4
		}
		switch ethType {
		case 0x0800:
			return pkt[off:], false, true
		case 0x86dd:
			return pkt[off:], true, true
		default:
			return nil, false, false
		}

	case LinkTypeLinuxSLL:
		if len(pkt) < 16 {
			return nil, false, false
		}
		proto := binary.BigEndian.Uint16(pkt[14:16])
		switch proto {
		case 0x0800:
			return pkt[16:], false, true
		case 0x86dd:
			return pkt[16:], true, true
		default:
			return nil, false, false
		}

	case LinkTypeRaw:
		if len(pkt) < 1 {
			return nil, false, false
		}
		switch pkt[0] >> 4 {
		case 4:
			return pkt, false, true
		case 6:
			return pkt, true, true
		default:
			return nil, false, false
		}

	case LinkTypeNull:
		if len(pkt) < 4 {
			return nil, false, false
		}
		afLE := binary.LittleEndian.Uint32(pkt[0:4])
		afBE := binary.BigEndian.Uint32(pkt[0:4])
		switch {
		case afLE == 2 || afBE == 2:
			return pkt[4:], false, true
		case afLE == 24 || afLE == 28 || afLE == 30 || afBE == 24 || afBE == 28 || afBE == 30:
			return pkt[4:], true, true
		default:
			return nil, false, false
		}

	default:
		return nil, false, false
	}
}

func decodeIP(l3 []byte, isIPv6 bool) (srcIP, dstIP []byte, l4 []byte, fragmented, truncated, ok bool) {
	if !isIPv6 {
		if len(l3) < 20 || (l3[0]>>4) != 4 {
			return nil, nil, nil, false, false, false
		}
		ihl := int(l3[0]&0x0f) * 4
		if ihl < 20 || ihl > len(l3) {
			return nil, nil, nil, false, false, false
		}
		totalLen := int(binary.BigEndian.Uint16(l3[2:4]))
		end := len(l3)
		if totalLen > 0 {
			if totalLen < ihl {
				return nil, nil, nil, false, false, false
			}
			if totalLen > len(l3) {
				truncated = true
			} else {
				end = totalLen
			}
		}
		frag := binary.BigEndian.Uint16(l3[6:8])
		if (frag&0x1fff) != 0 || (frag&0x2000) != 0 {
			return nil, nil, nil, true, truncated, false
		}
		if l3[9] != 6 { // TCP
			return l3[12:16], l3[16:20], nil, false, truncated, false
		}
		return l3[12:16], l3[16:20], l3[ihl:end], false, truncated, true
	}

	// IPv6
	if len(l3) < 40 || (l3[0]>>4) != 6 {
		return nil, nil, nil, false, false, false
	}
	payloadLen := int(binary.BigEndian.Uint16(l3[4:6]))
	end := len(l3)
	if payloadLen > 0 {
		if 40+payloadLen > len(l3) {
			truncated = true
		} else {
			end = 40 + payloadLen
		}
	}
	nextHdr := l3[6]
	off := 40
	// Walk bounded IPv6 extension headers.
	for i := 0; i < 8 && nextHdr != 6; i++ {
		switch nextHdr {
		case 0, 43, 60, 135: // Hop-by-Hop, Routing, Destination Options, Mobility
			if off+2 > end {
				return nil, nil, nil, false, truncated, false
			}
			extLen := (int(l3[off+1]) + 1) * 8
			if off+extLen > end {
				return nil, nil, nil, false, true, false
			}
			nextHdr = l3[off]
			off += extLen
		case 44: // Fragment
			return nil, nil, nil, true, truncated, false
		case 51: // AH
			if off+2 > end {
				return nil, nil, nil, false, truncated, false
			}
			extLen := (int(l3[off+1]) + 2) * 4
			if off+extLen > end {
				return nil, nil, nil, false, true, false
			}
			nextHdr = l3[off]
			off += extLen
		default:
			return l3[8:24], l3[24:40], nil, false, truncated, false
		}
	}
	if nextHdr != 6 || off > end {
		return l3[8:24], l3[24:40], nil, false, truncated, false
	}
	return l3[8:24], l3[24:40], l3[off:end], false, truncated, true
}

func decodeTCP(l4 []byte) (srcPort, dstPort uint16, seq uint32, flags byte, payload []byte, ok bool) {
	if len(l4) < 20 {
		return 0, 0, 0, 0, nil, false
	}
	srcPort = binary.BigEndian.Uint16(l4[0:2])
	dstPort = binary.BigEndian.Uint16(l4[2:4])
	seq = binary.BigEndian.Uint32(l4[4:8])
	dataOff := int(l4[12]>>4) * 4
	if dataOff < 20 || dataOff > len(l4) {
		return 0, 0, 0, 0, nil, false
	}
	flags = l4[13]
	return srcPort, dstPort, seq, flags, l4[dataOff:], true
}

// makeFlowKey returns an opaque, salted 16-byte bidirectional flow key and direction bit (0 or 1).
// Client and server IPs are never stored in the flow map or output.
func makeFlowKey(salt [16]byte, srcIP []byte, srcPort uint16, dstIP []byte, dstPort uint16) ([16]byte, int) {
	cmp := compareEndpoints(srcIP, srcPort, dstIP, dstPort)
	dir := 0
	aIP, aPort, bIP, bPort := srcIP, srcPort, dstIP, dstPort
	if cmp > 0 {
		dir = 1
		aIP, aPort, bIP, bPort = dstIP, dstPort, srcIP, srcPort
	}
	h := sha256.New()
	h.Write(salt[:])
	var b [4]byte
	b[0] = byte(len(aIP))
	binary.BigEndian.PutUint16(b[1:3], aPort)
	h.Write(b[:3])
	h.Write(aIP)
	b[0] = byte(len(bIP))
	binary.BigEndian.PutUint16(b[1:3], bPort)
	h.Write(b[:3])
	h.Write(bIP)
	var sum [32]byte
	h.Sum(sum[:0])
	var key [16]byte
	copy(key[:], sum[:16])
	return key, dir
}

func compareEndpoints(ipA []byte, pA uint16, ipB []byte, pB uint16) int {
	if len(ipA) != len(ipB) {
		if len(ipA) < len(ipB) {
			return -1
		}
		return 1
	}
	if c := bytes.Compare(ipA, ipB); c != 0 {
		return c
	}
	if pA < pB {
		return -1
	}
	if pA > pB {
		return 1
	}
	return 0
}

type tcpSeg struct {
	seq  uint32
	data []byte
}

type tcpDir struct {
	srcPort   uint16
	dstPort   uint16
	hasSeq    bool
	nextSeq   uint32
	buf       []byte
	ooo       []tcpSeg
	truncated bool
}

func (d *tcpDir) add(seq uint32, payload []byte, maxBytes, maxOOO int) {
	if d.truncated || len(d.buf) >= maxBytes || len(payload) == 0 {
		if len(d.buf) >= maxBytes && len(payload) > 0 {
			d.truncated = true
		}
		return
	}
	if !d.hasSeq {
		d.hasSeq = true
		d.nextSeq = seq
	}

	diff := int32(seq - d.nextSeq)
	if diff <= 0 {
		// Starts at or before nextSeq (retransmission or overlap).
		skip := int(-diff)
		if skip >= len(payload) {
			return // fully duplicate
		}
		d.appendBytes(payload[skip:], maxBytes)
		d.drainOOO(maxBytes)
		return
	}

	// Future out-of-order segment.
	if len(d.ooo) >= maxOOO || diff > int32(maxBytes) {
		d.truncated = true
		return
	}
	segData := payload
	if len(segData) > maxBytes-len(d.buf) {
		segData = segData[:maxBytes-len(d.buf)]
		d.truncated = true
	}
	cp := make([]byte, len(segData))
	copy(cp, segData)
	d.ooo = append(d.ooo, tcpSeg{seq: seq, data: cp})
}

func (d *tcpDir) appendBytes(p []byte, maxBytes int) {
	rem := maxBytes - len(d.buf)
	if rem <= 0 {
		d.truncated = true
		return
	}
	if len(p) > rem {
		p = p[:rem]
		d.truncated = true
	}
	d.buf = append(d.buf, p...)
	d.nextSeq += uint32(len(p))
}

func (d *tcpDir) drainOOO(maxBytes int) {
	for progressed := true; progressed && len(d.ooo) > 0; {
		progressed = false
		for i := 0; i < len(d.ooo); i++ {
			seg := d.ooo[i]
			diff := int32(seg.seq - d.nextSeq)
			if diff <= 0 {
				skip := int(-diff)
				if skip < len(seg.data) {
					d.appendBytes(seg.data[skip:], maxBytes)
				}
				d.ooo[i] = d.ooo[len(d.ooo)-1]
				d.ooo = d.ooo[:len(d.ooo)-1]
				progressed = true
				break
			}
		}
	}
}

type tcpFlow struct {
	dirs       [2]tcpDir
	synKnown   bool
	clientDir  int
	serverPort uint16
}

func analyzeFlow(fl *tcpFlow) (summary FlowSummary, truncated, hasTLS, hasSSH bool) {
	truncated = fl.dirs[0].truncated || fl.dirs[1].truncated
	if len(fl.dirs[0].buf) == 0 && len(fl.dirs[1].buf) == 0 {
		return FlowSummary{}, truncated, false, false
	}

	// 1. Inspect both directions for unencrypted TLS handshakes.
	var ch *parsedTLSClientHello
	var hrr *parsedTLSServerHello
	var sh *parsedTLSServerHello
	var serverPort uint16
	for i := 0; i < 2; i++ {
		d := &fl.dirs[i]
		c, h, s, ok := parseTLSStream(d.buf)
		if !ok {
			continue
		}
		if c != nil && ch == nil {
			ch = c
			serverPort = d.dstPort
		}
		if h != nil && hrr == nil {
			hrr = h
			if serverPort == 0 {
				serverPort = d.srcPort
			}
		}
		if s != nil && sh == nil {
			sh = s
			if serverPort == 0 {
				serverPort = d.srcPort
			}
		}
	}
	if ch != nil || hrr != nil || sh != nil {
		if serverPort == 0 {
			serverPort = fl.serverPort
		}
		fs := FlowSummary{
			Protocol:   "tls",
			ServerPort: serverPort,
			Truncated:  truncated,
		}
		if ch != nil {
			fs.SNI = ch.SNI
			fs.TLSVersion = ch.Version
			for _, g := range ch.SupportedGroups {
				fs.SupportedGroups = append(fs.SupportedGroups, GroupName(g))
			}
			for _, g := range ch.KeyShareGroups {
				fs.KeyShareGroups = append(fs.KeyShareGroups, GroupName(g))
			}
		}
		if hrr != nil {
			fs.HelloRetryRequest = true
			if hrr.HasSelectedGroup {
				fs.HRRSelectedGroup = GroupName(hrr.SelectedGroup)
			}
			if fs.TLSVersion == "" {
				fs.TLSVersion = hrr.Version
			}
		}
		if sh != nil {
			if sh.Version != "" {
				fs.TLSVersion = sh.Version
			}
			if sh.HasSelectedGroup {
				fs.SelectedGroup = GroupName(sh.SelectedGroup)
				fs.SelectedGroupClass = ClassifyTLSGroup(sh.SelectedGroup)
			}
		}
		return fs, truncated, true, false
	}

	// 2. Inspect both directions for unencrypted SSH-2.0 banners + KEXINIT.
	s0 := parseSSHStream(fl.dirs[0].buf)
	s1 := parseSSHStream(fl.dirs[1].buf)
	if s0 != nil || s1 != nil {
		var clientSSH, serverSSH *parsedSSHStream
		if fl.synKnown {
			if fl.clientDir == 0 {
				clientSSH, serverSSH = s0, s1
			} else {
				clientSSH, serverSSH = s1, s0
			}
			serverPort = fl.serverPort
		} else {
			// Infer server side from well-known SSH port or lower port number.
			switch {
			case fl.dirs[0].srcPort == 22 && fl.dirs[1].srcPort != 22:
				serverSSH, clientSSH = s0, s1
				serverPort = fl.dirs[0].srcPort
			case fl.dirs[1].srcPort == 22 && fl.dirs[0].srcPort != 22:
				serverSSH, clientSSH = s1, s0
				serverPort = fl.dirs[1].srcPort
			case s0 != nil && s1 == nil:
				if fl.dirs[0].srcPort < fl.dirs[0].dstPort {
					serverSSH = s0
					serverPort = fl.dirs[0].srcPort
				} else {
					clientSSH = s0
					serverPort = fl.dirs[0].dstPort
				}
			case s1 != nil && s0 == nil:
				if fl.dirs[1].srcPort < fl.dirs[1].dstPort {
					serverSSH = s1
					serverPort = fl.dirs[1].srcPort
				} else {
					clientSSH = s1
					serverPort = fl.dirs[1].dstPort
				}
			default:
				if fl.dirs[0].srcPort <= fl.dirs[1].srcPort {
					serverSSH, clientSSH = s0, s1
					serverPort = fl.dirs[0].srcPort
				} else {
					serverSSH, clientSSH = s1, s0
					serverPort = fl.dirs[1].srcPort
				}
			}
		}

		fs := FlowSummary{
			Protocol:   "ssh",
			ServerPort: serverPort,
			Truncated:  truncated,
		}
		if clientSSH != nil {
			fs.SSHClientBanner = clientSSH.Banner
			fs.SSHClientKex = clientSSH.KexAlgs
		}
		if serverSSH != nil {
			fs.SSHServerBanner = serverSSH.Banner
			fs.SSHServerKex = serverSSH.KexAlgs
			fs.SSHServerHostKeys = serverSSH.HostKeyAlgs
			fs.SSHServerKexClass = classifySSHServerKex(serverSSH.KexAlgs)
		}
		return fs, truncated, false, true
	}

	return FlowSummary{}, truncated, false, false
}

func recordTLSSummary(s *TLSSummary, f FlowSummary) {
	if len(f.SupportedGroups) > 0 || len(f.KeyShareGroups) > 0 || f.SNI != "" {
		s.ClientHellos++
	}
	if f.TLSVersion != "" {
		s.Versions[f.TLSVersion]++
	}
	for _, g := range f.SupportedGroups {
		s.SupportedGroups[g]++
	}
	for _, g := range f.KeyShareGroups {
		s.KeyShareGroups[g]++
	}
	if f.HelloRetryRequest {
		s.HelloRetryRequests++
		if f.HRRSelectedGroup != "" {
			s.HRRSelectedGroups[f.HRRSelectedGroup]++
		}
	}
	if f.SelectedGroup != "" {
		s.ServerHellos++
		s.SelectedGroups[f.SelectedGroup]++
		switch f.SelectedGroupClass {
		case "hybrid-pq", "hybrid-pq-draft":
			s.HybridPQSelected++
		case "pqc-pure":
			s.PQCPureSelected++
		case "classical":
			s.ClassicalSelected++
		}
	}
}

func recordSSHSummary(s *SSHSummary, f FlowSummary) {
	if f.SSHClientBanner != "" {
		s.ClientBanners++
	}
	if len(f.SSHClientKex) > 0 {
		s.ClientKexInits++
	}
	if f.SSHServerBanner != "" {
		s.ServerBanners++
		s.ServerBannersByName[f.SSHServerBanner]++
	}
	if len(f.SSHServerKex) > 0 {
		s.ServerKexInits++
		for _, a := range f.SSHServerKex {
			s.KexAlgorithms[a]++
		}
		switch f.SSHServerKexClass {
		case "hybrid-pq":
			s.ServerHybridPQ++
		case "weak":
			s.ServerWeakKex++
		case "classical-only":
			s.ServerClassicalOnly++
		}
	}
	for _, hk := range f.SSHServerHostKeys {
		s.HostKeyAlgorithms[hk]++
	}
}

// FormatJSON encodes the Report as indented JSON.
func FormatJSON(rep *Report) ([]byte, error) {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// FormatText formats the Report as concise, privacy-preserving plain text.
func FormatText(rep *Report) string {
	var b strings.Builder
	b.WriteString(rep.Notice)
	b.WriteString("\n\n")
	c := rep.Coverage
	fmt.Fprintf(&b, "Coverage: complete=%v link=%s byte_order=%s nano=%v bytes=%d\n",
		c.Complete, c.LinkTypeName, c.ByteOrder, c.NanoTimestamps, c.BytesRead)
	fmt.Fprintf(&b, "  packets: total=%d parsed=%d non_ip=%d non_tcp=%d frag=%d truncated=%d malformed=%d dropped=%d\n",
		c.PacketsTotal, c.PacketsParsed, c.PacketsNonIP, c.PacketsNonTCP,
		c.PacketsFragmented, c.PacketsTruncated, c.PacketsMalformed, c.PacketsDropped)
	fmt.Fprintf(&b, "  flows:   total=%d tls=%d ssh=%d unparsed=%d truncated=%d dropped=%d\n",
		c.FlowsTotal, c.FlowsWithTLS, c.FlowsWithSSH, c.FlowsUnparsed, c.FlowsTruncated, c.FlowsDropped)
	if c.FileTruncated {
		b.WriteString("  warning: capture file truncated or hit size/snaplen cap\n")
	}

	b.WriteString("\nTLS Summary:\n")
	fmt.Fprintf(&b, "  client_hellos=%d server_hellos=%d hrr=%d hybrid_pq=%d pqc_pure=%d classical=%d\n",
		rep.TLS.ClientHellos, rep.TLS.ServerHellos, rep.TLS.HelloRetryRequests,
		rep.TLS.HybridPQSelected, rep.TLS.PQCPureSelected, rep.TLS.ClassicalSelected)
	writeCountMapText(&b, "  versions", rep.TLS.Versions)
	writeCountMapText(&b, "  selected_groups", rep.TLS.SelectedGroups)
	writeCountMapText(&b, "  hrr_selected_groups", rep.TLS.HRRSelectedGroups)
	writeCountMapText(&b, "  key_share_groups", rep.TLS.KeyShareGroups)
	writeCountMapText(&b, "  supported_groups", rep.TLS.SupportedGroups)

	b.WriteString("\nSSH Summary:\n")
	fmt.Fprintf(&b, "  client_banners=%d server_banners=%d client_kexinit=%d server_kexinit=%d hybrid_pq=%d classical_only=%d weak=%d\n",
		rep.SSH.ClientBanners, rep.SSH.ServerBanners, rep.SSH.ClientKexInits, rep.SSH.ServerKexInits,
		rep.SSH.ServerHybridPQ, rep.SSH.ServerClassicalOnly, rep.SSH.ServerWeakKex)
	writeCountMapText(&b, "  server_banners_by_name", rep.SSH.ServerBannersByName)
	writeCountMapText(&b, "  kex_algorithms", rep.SSH.KexAlgorithms)
	writeCountMapText(&b, "  host_key_algorithms", rep.SSH.HostKeyAlgorithms)

	if len(rep.Flows) > 0 {
		b.WriteString("\nFlows (client source IPs and raw payloads omitted):\n")
		for _, f := range rep.Flows {
			switch f.Protocol {
			case "tls":
				fmt.Fprintf(&b, "  [tls] port=%d sni=%q ver=%q selected=%q class=%s hrr=%v",
					f.ServerPort, f.SNI, f.TLSVersion, f.SelectedGroup, f.SelectedGroupClass, f.HelloRetryRequest)
				if f.HRRSelectedGroup != "" {
					fmt.Fprintf(&b, " hrr_group=%q", f.HRRSelectedGroup)
				}
				if f.Truncated {
					b.WriteString(" truncated=true")
				}
				b.WriteByte('\n')
			case "ssh":
				fmt.Fprintf(&b, "  [ssh] port=%d server_banner=%q class=%s kex=%s host_keys=%s",
					f.ServerPort, f.SSHServerBanner, f.SSHServerKexClass,
					strings.Join(f.SSHServerKex, ","), strings.Join(f.SSHServerHostKeys, ","))
				if f.Truncated {
					b.WriteString(" truncated=true")
				}
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

// FormatMarkdown formats the Report as clean Markdown.
func FormatMarkdown(rep *Report) string {
	var b strings.Builder
	b.WriteString("# Offline PCAP Handshake Report\n\n")
	fmt.Fprintf(&b, "> %s\n\n", rep.Notice)
	c := rep.Coverage
	b.WriteString("## Coverage\n\n")
	fmt.Fprintf(&b, "- Complete: `%v`\n", c.Complete)
	fmt.Fprintf(&b, "- Link type: `%s` (%s byte order, nano=`%v`)\n", c.LinkTypeName, c.ByteOrder, c.NanoTimestamps)
	fmt.Fprintf(&b, "- Bytes read: `%d` (cap `%d`)\n", c.BytesRead, c.MaxFileBytes)
	fmt.Fprintf(&b, "- Packets: total=`%d`, parsed=`%d`, non_ip=`%d`, non_tcp=`%d`, frag=`%d`, truncated=`%d`, malformed=`%d`, dropped=`%d`\n",
		c.PacketsTotal, c.PacketsParsed, c.PacketsNonIP, c.PacketsNonTCP,
		c.PacketsFragmented, c.PacketsTruncated, c.PacketsMalformed, c.PacketsDropped)
	fmt.Fprintf(&b, "- Flows: total=`%d`, tls=`%d`, ssh=`%d`, unparsed=`%d`, truncated=`%d`, dropped=`%d`\n\n",
		c.FlowsTotal, c.FlowsWithTLS, c.FlowsWithSSH, c.FlowsUnparsed, c.FlowsTruncated, c.FlowsDropped)

	b.WriteString("## TLS Handshakes\n\n")
	fmt.Fprintf(&b, "- ClientHellos: `%d` | ServerHellos: `%d` | HelloRetryRequests: `%d`\n",
		rep.TLS.ClientHellos, rep.TLS.ServerHellos, rep.TLS.HelloRetryRequests)
	fmt.Fprintf(&b, "- Selected groups: hybrid_pq=`%d`, pqc_pure=`%d`, classical=`%d`\n\n",
		rep.TLS.HybridPQSelected, rep.TLS.PQCPureSelected, rep.TLS.ClassicalSelected)
	writeCountMapMD(&b, "Selected Groups", rep.TLS.SelectedGroups)
	writeCountMapMD(&b, "Supported Groups", rep.TLS.SupportedGroups)

	b.WriteString("## SSH Handshakes\n\n")
	fmt.Fprintf(&b, "- Client banners: `%d` | Server banners: `%d` | Server KEXINIT: `%d`\n",
		rep.SSH.ClientBanners, rep.SSH.ServerBanners, rep.SSH.ServerKexInits)
	fmt.Fprintf(&b, "- Server KEX posture: hybrid_pq=`%d`, classical_only=`%d`, weak=`%d`\n\n",
		rep.SSH.ServerHybridPQ, rep.SSH.ServerClassicalOnly, rep.SSH.ServerWeakKex)
	writeCountMapMD(&b, "SSH KEX Algorithms", rep.SSH.KexAlgorithms)
	writeCountMapMD(&b, "SSH Host-Key Algorithms", rep.SSH.HostKeyAlgorithms)

	if len(rep.Flows) > 0 {
		b.WriteString("## Flows (Client IPs & Raw Payloads Omitted)\n\n")
		b.WriteString("| Protocol | Port | SNI / Server Banner | Version / Class | Selected / KEX |\n")
		b.WriteString("| --- | ---: | --- | --- | --- |\n")
		for _, f := range rep.Flows {
			switch f.Protocol {
			case "tls":
				sel := f.SelectedGroup
				if f.HelloRetryRequest {
					sel = "HRR:" + f.HRRSelectedGroup + " -> " + sel
				}
				fmt.Fprintf(&b, "| tls | %d | %s | %s / %s | %s |\n",
					f.ServerPort, mdCell(f.SNI), mdCell(f.TLSVersion), mdCell(f.SelectedGroupClass), mdCell(sel))
			case "ssh":
				fmt.Fprintf(&b, "| ssh | %d | %s | %s | %s |\n",
					f.ServerPort, mdCell(f.SSHServerBanner), mdCell(f.SSHServerKexClass), mdCell(strings.Join(f.SSHServerKex, ", ")))
			}
		}
	}
	return b.String()
}

func writeCountMapText(b *strings.Builder, label string, m map[string]int) {
	if len(m) == 0 {
		return
	}
	keys := sortedKeys(m)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	fmt.Fprintf(b, "%s: %s\n", label, strings.Join(parts, ", "))
}

func writeCountMapMD(b *strings.Builder, heading string, m map[string]int) {
	if len(m) == 0 {
		return
	}
	fmt.Fprintf(b, "### %s\n\n| Name | Count |\n| --- | ---: |\n", heading)
	for _, k := range sortedKeys(m) {
		fmt.Fprintf(b, "| %s | %d |\n", mdCell(k), m[k])
	}
	b.WriteByte('\n')
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	return keys
}

func mdCell(s string) string {
	s = sanitizeText(s, 200)
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "`", "'")
	return s
}
