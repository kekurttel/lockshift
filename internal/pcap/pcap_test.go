package pcap

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --- Synthetic PCAP/packet builders (zero real captured traffic) ---

type pcapPacket struct {
	data    []byte
	origLen uint32
}

func buildPCAP(bo binary.ByteOrder, nano bool, linkType uint32, pkts []pcapPacket) []byte {
	var buf bytes.Buffer
	var magic [4]byte
	switch {
	case bo == binary.LittleEndian && !nano:
		magic = magicLEUS
	case bo == binary.BigEndian && !nano:
		magic = magicBEUS
	case bo == binary.LittleEndian && nano:
		magic = magicLENS
	default:
		magic = magicBENS
	}
	buf.Write(magic[:])
	_ = binary.Write(&buf, bo, uint16(2))
	_ = binary.Write(&buf, bo, uint16(4))
	_ = binary.Write(&buf, bo, int32(0))
	_ = binary.Write(&buf, bo, uint32(0))
	_ = binary.Write(&buf, bo, uint32(65535))
	_ = binary.Write(&buf, bo, linkType)
	for _, p := range pkts {
		orig := p.origLen
		if orig == 0 {
			orig = uint32(len(p.data))
		}
		_ = binary.Write(&buf, bo, uint32(1700000000))
		_ = binary.Write(&buf, bo, uint32(123))
		_ = binary.Write(&buf, bo, uint32(len(p.data)))
		_ = binary.Write(&buf, bo, orig)
		buf.Write(p.data)
	}
	return buf.Bytes()
}

func wrapEthernet(ethType uint16, vlanTags []uint16, l3 []byte) []byte {
	var b bytes.Buffer
	b.Write([]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}) // dst MAC
	b.Write([]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}) // src MAC
	for _, tpid := range vlanTags {
		_ = binary.Write(&b, binary.BigEndian, tpid)
		_ = binary.Write(&b, binary.BigEndian, uint16(100)) // TCI
	}
	_ = binary.Write(&b, binary.BigEndian, ethType)
	b.Write(l3)
	return b.Bytes()
}

func wrapLinuxSLL(proto uint16, l3 []byte) []byte {
	var b bytes.Buffer
	var hdr [16]byte
	binary.BigEndian.PutUint16(hdr[14:16], proto)
	b.Write(hdr[:])
	b.Write(l3)
	return b.Bytes()
}

func wrapNull(bo binary.ByteOrder, af uint32, l3 []byte) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, bo, af)
	b.Write(l3)
	return b.Bytes()
}

func buildIPv4TCP(srcIP, dstIP string, srcPort, dstPort uint16, seq uint32, flags byte, payload []byte) []byte {
	src := netip.MustParseAddr(srcIP).As4()
	dst := netip.MustParseAddr(dstIP).As4()
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 0x50 // 20 bytes
	tcp[13] = flags
	copy(tcp[20:], payload)

	ip := make([]byte, 20+len(tcp))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	ip[9] = 6 // TCP
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	copy(ip[20:], tcp)
	return ip
}

func buildIPv6TCP(srcIP, dstIP string, srcPort, dstPort uint16, seq uint32, flags byte, extHdrs bool, payload []byte) []byte {
	src := netip.MustParseAddr(srcIP).As16()
	dst := netip.MustParseAddr(dstIP).As16()
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 0x50
	tcp[13] = flags
	copy(tcp[20:], payload)

	var ext []byte
	nextHdr := byte(6)
	if extHdrs {
		nextHdr = 0 // Hop-by-Hop
		// Hop-by-Hop (8 bytes) -> Destination Options (8 bytes) -> TCP (6)
		ext = []byte{
			60, 0, 0, 0, 0, 0, 0, 0,
			6, 0, 0, 0, 0, 0, 0, 0,
		}
	}

	ip := make([]byte, 40+len(ext)+len(tcp))
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(len(ext)+len(tcp)))
	ip[6] = nextHdr
	ip[7] = 64
	copy(ip[8:24], src[:])
	copy(ip[24:40], dst[:])
	copy(ip[40:], ext)
	copy(ip[40+len(ext):], tcp)
	return ip
}

func tlsRecord(ct byte, ver uint16, payload []byte) []byte {
	b := make([]byte, 5+len(payload))
	b[0] = ct
	binary.BigEndian.PutUint16(b[1:3], ver)
	binary.BigEndian.PutUint16(b[3:5], uint16(len(payload)))
	copy(b[5:], payload)
	return b
}

func tlsHandshakeMsg(msgType byte, body []byte) []byte {
	b := make([]byte, 4+len(body))
	b[0] = msgType
	b[1] = byte(len(body) >> 16)
	b[2] = byte(len(body) >> 8)
	b[3] = byte(len(body))
	copy(b[4:], body)
	return b
}

func tlsExt(extType uint16, data []byte) []byte {
	b := make([]byte, 4+len(data))
	binary.BigEndian.PutUint16(b[0:2], extType)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(data)))
	copy(b[4:], data)
	return b
}

func buildClientHello(sni string, supportedGroups, keyShareGroups []uint16, sessionID, ticket, keySentinel []byte) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0303)) // legacy_version TLS 1.2
	body.Write(bytes.Repeat([]byte{0x11}, 32))                // random
	body.WriteByte(byte(len(sessionID)))
	body.Write(sessionID)
	_ = binary.Write(&body, binary.BigEndian, uint16(2)) // cipher_suites len
	_ = binary.Write(&body, binary.BigEndian, uint16(0x1301))
	body.WriteByte(1) // compression methods len
	body.WriteByte(0)

	var exts bytes.Buffer
	if sni != "" {
		var sniData bytes.Buffer
		_ = binary.Write(&sniData, binary.BigEndian, uint16(3+len(sni)))
		sniData.WriteByte(0)
		_ = binary.Write(&sniData, binary.BigEndian, uint16(len(sni)))
		sniData.WriteString(sni)
		exts.Write(tlsExt(tlsExtServerName, sniData.Bytes()))
	}
	if len(supportedGroups) > 0 {
		var sg bytes.Buffer
		_ = binary.Write(&sg, binary.BigEndian, uint16(len(supportedGroups)*2))
		for _, g := range supportedGroups {
			_ = binary.Write(&sg, binary.BigEndian, g)
		}
		exts.Write(tlsExt(tlsExtSupportedGroups, sg.Bytes()))
	}
	if len(keyShareGroups) > 0 {
		var shares bytes.Buffer
		for _, g := range keyShareGroups {
			_ = binary.Write(&shares, binary.BigEndian, g)
			_ = binary.Write(&shares, binary.BigEndian, uint16(len(keySentinel)))
			shares.Write(keySentinel)
		}
		var ks bytes.Buffer
		_ = binary.Write(&ks, binary.BigEndian, uint16(shares.Len()))
		ks.Write(shares.Bytes())
		exts.Write(tlsExt(tlsExtKeyShare, ks.Bytes()))
	}
	// supported_versions: GREASE + TLS 1.3 + TLS 1.2
	exts.Write(tlsExt(tlsExtSupportedVersions, []byte{6, 0x2a, 0x2a, 0x03, 0x04, 0x03, 0x03}))
	if len(ticket) > 0 {
		exts.Write(tlsExt(0x0023, ticket))
	}

	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())
	return tlsRecord(tlsContentTypeHandshake, 0x0301, tlsHandshakeMsg(tlsHandshakeClientHello, body.Bytes()))
}

func buildServerHello(selectedGroup uint16, hrr bool) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0303))
	if hrr {
		body.Write(hrrSentinel[:])
	} else {
		body.Write(bytes.Repeat([]byte{0x22}, 32))
	}
	body.WriteByte(0) // session_id_len
	_ = binary.Write(&body, binary.BigEndian, uint16(0x1301))
	body.WriteByte(0) // compression

	var exts bytes.Buffer
	exts.Write(tlsExt(tlsExtSupportedVersions, []byte{0x03, 0x04}))
	if hrr {
		var g [2]byte
		binary.BigEndian.PutUint16(g[:], selectedGroup)
		exts.Write(tlsExt(tlsExtKeyShare, g[:]))
	} else {
		var ks bytes.Buffer
		_ = binary.Write(&ks, binary.BigEndian, selectedGroup)
		_ = binary.Write(&ks, binary.BigEndian, uint16(4))
		ks.Write([]byte{0xde, 0xad, 0xbe, 0xef})
		exts.Write(tlsExt(tlsExtKeyShare, ks.Bytes()))
	}
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())
	return tlsRecord(tlsContentTypeHandshake, 0x0303, tlsHandshakeMsg(tlsHandshakeServerHello, body.Bytes()))
}

func buildSSHKexInitStream(banner string, preBanner []string, kexAlgs, hostKeyAlgs []string) []byte {
	var out bytes.Buffer
	for _, line := range preBanner {
		out.WriteString(line)
		out.WriteString("\r\n")
	}
	out.WriteString(banner)
	out.WriteString("\r\n")

	var payload bytes.Buffer
	payload.WriteByte(sshMsgKexInit)
	payload.Write(bytes.Repeat([]byte{0x5a}, 16)) // cookie
	writeList := func(items []string) {
		s := strings.Join(items, ",")
		_ = binary.Write(&payload, binary.BigEndian, uint32(len(s)))
		payload.WriteString(s)
	}
	writeList(kexAlgs)
	writeList(hostKeyAlgs)
	for i := 0; i < 8; i++ {
		writeList(nil)
	}
	payload.WriteByte(0) // first_kex_packet_follows
	_ = binary.Write(&payload, binary.BigEndian, uint32(0))

	padLen := byte(4)
	pktLen := uint32(1 + payload.Len() + int(padLen))
	_ = binary.Write(&out, binary.BigEndian, pktLen)
	out.WriteByte(padLen)
	out.Write(payload.Bytes())
	out.Write(bytes.Repeat([]byte{0x00}, int(padLen)))
	return out.Bytes()
}

// --- Tests ---

func TestAnalyze_TLSHybridAndPrivacy(t *testing.T) {
	sessionID := []byte("SUPER-SECRET-SESSION-ID-12345678")
	ticket := []byte("TOP-SECRET-SESSION-TICKET-DATA-XYZ")
	keyBytes := []byte("RAW-EPHEMERAL-KEY-MATERIAL-SENTINEL")

	ch := buildClientHello(
		"Api.Example.COM",
		[]uint16{0x0a0a, GroupX25519MLKEM768, GroupX25519, GroupSecP256r1},
		[]uint16{0x4a4a, GroupX25519MLKEM768, GroupX25519},
		sessionID, ticket, keyBytes,
	)
	sh := buildServerHello(GroupX25519MLKEM768, false)

	// Fragment ClientHello across 3 out-of-order + overlapping TCP segments.
	s1 := ch[:40]
	s2 := ch[30:90] // overlaps 10 bytes
	s3 := ch[90:]
	pkts := []pcapPacket{
		{data: wrapEthernet(0x0800, nil, buildIPv4TCP("192.0.2.55", "198.51.100.10", 54321, 443, 1000, 0x02, nil))},
		{data: wrapEthernet(0x0800, nil, buildIPv4TCP("192.0.2.55", "198.51.100.10", 54321, 443, 1001+uint32(len(s1)+len(s2)-10), 0x18, s3))},
		{data: wrapEthernet(0x0800, nil, buildIPv4TCP("192.0.2.55", "198.51.100.10", 54321, 443, 1001, 0x18, s1))},
		{data: wrapEthernet(0x0800, nil, buildIPv4TCP("192.0.2.55", "198.51.100.10", 54321, 443, 1001+30, 0x18, s2))},
		{data: wrapEthernet(0x0800, nil, buildIPv4TCP("198.51.100.10", "192.0.2.55", 443, 54321, 2001, 0x18, sh))},
	}

	raw := buildPCAP(binary.LittleEndian, false, LinkTypeEthernet, pkts)
	rep, err := Analyze(bytes.NewReader(raw), Options{})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if !rep.Coverage.Complete {
		t.Fatalf("expected complete coverage, got %+v", rep.Coverage)
	}
	if rep.Notice != PrivacyNotice {
		t.Fatalf("unexpected notice: %q", rep.Notice)
	}
	if rep.TLS.ClientHellos != 1 || rep.TLS.ServerHellos != 1 || rep.TLS.HybridPQSelected != 1 {
		t.Fatalf("unexpected TLS summary: %+v", rep.TLS)
	}
	if rep.TLS.SelectedGroups["X25519MLKEM768"] != 1 {
		t.Fatalf("missing X25519MLKEM768 in selected_groups: %+v", rep.TLS.SelectedGroups)
	}
	if len(rep.Flows) != 1 || rep.Flows[0].SNI != "api.example.com" || rep.Flows[0].TLSVersion != "TLS 1.3" {
		t.Fatalf("unexpected flow summary: %+v", rep.Flows)
	}
	if rep.Flows[0].SelectedGroupClass != "hybrid-pq" {
		t.Fatalf("expected hybrid-pq class, got %q", rep.Flows[0].SelectedGroupClass)
	}

	// Privacy checks across ALL output formats (JSON, text, markdown).
	js, err := FormatJSON(rep)
	if err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	outputs := map[string]string{
		"json": string(js),
		"text": FormatText(rep),
		"md":   FormatMarkdown(rep),
	}
	forbidden := []string{
		"192.0.2.55",
		"198.51.100.10",
		string(sessionID),
		string(ticket),
		string(keyBytes),
	}
	for name, out := range outputs {
		if !strings.Contains(out, PrivacyNotice) {
			t.Errorf("%s output missing privacy notice", name)
		}
		for _, secret := range forbidden {
			if strings.Contains(out, secret) {
				t.Errorf("%s output leaked %q", name, secret)
			}
		}
	}
	var roundtrip Report
	if err := json.Unmarshal(js, &roundtrip); err != nil {
		t.Fatalf("JSON roundtrip failed: %v", err)
	}
}

func TestAnalyze_HelloRetryRequest(t *testing.T) {
	ch := buildClientHello("hrr.example.test", []uint16{GroupX25519MLKEM768, GroupSecP256r1}, []uint16{GroupX25519}, nil, nil, []byte{1, 2, 3, 4})
	hrr := buildServerHello(GroupX25519MLKEM768, true)
	sh := buildServerHello(GroupX25519MLKEM768, false)
	serverStream := append(hrr, sh...)

	pkts := []pcapPacket{
		{data: wrapEthernet(0x0800, []uint16{0x8100}, buildIPv4TCP("10.0.0.2", "10.0.0.3", 40000, 8443, 1, 0x18, ch))},
		{data: wrapEthernet(0x0800, []uint16{0x8100}, buildIPv4TCP("10.0.0.3", "10.0.0.2", 8443, 40000, 1, 0x18, serverStream))},
	}
	rep, err := Analyze(bytes.NewReader(buildPCAP(binary.BigEndian, true, LinkTypeEthernet, pkts)), Options{})
	if err != nil {
		t.Fatalf("Analyze BE+nano+VLAN: %v", err)
	}
	if rep.Coverage.ByteOrder != "big" || !rep.Coverage.NanoTimestamps {
		t.Fatalf("wrong header metadata: %+v", rep.Coverage)
	}
	if rep.TLS.HelloRetryRequests != 1 || rep.TLS.HRRSelectedGroups["X25519MLKEM768"] != 1 {
		t.Fatalf("expected HRR detection, got %+v", rep.TLS)
	}
	if len(rep.Flows) != 1 || !rep.Flows[0].HelloRetryRequest || rep.Flows[0].SelectedGroup != "X25519MLKEM768" {
		t.Fatalf("unexpected HRR flow: %+v", rep.Flows)
	}
}

func TestAnalyze_SSHAndLinkTypesAndIPv6(t *testing.T) {
	clientSSH := buildSSHKexInitStream("SSH-2.0-OpenSSH_10.0", nil,
		[]string{"mlkem768x25519-sha256", "curve25519-sha256"},
		[]string{"ssh-ed25519"},
	)
	serverHybrid := buildSSHKexInitStream("SSH-2.0-OpenSSH_10.0", []string{"Welcome notice"},
		[]string{"mlkem768x25519-sha256", "curve25519-sha256", "kex-strict-s-v00@openssh.com"},
		[]string{"ssh-ed25519", "rsa-sha2-512"},
	)
	serverWeak := buildSSHKexInitStream("SSH-2.0-LegacySSH_1.0", nil,
		[]string{"diffie-hellman-group14-sha1"},
		[]string{"ssh-rsa"},
	)

	cases := []struct {
		name string
		bo   binary.ByteOrder
		nano bool
		dlt  uint32
		pkts []pcapPacket
		want string
	}{
		{
			name: "DLT_LINUX_SLL IPv4 hybrid SSH",
			bo:   binary.LittleEndian,
			dlt:  LinkTypeLinuxSLL,
			pkts: []pcapPacket{
				{data: wrapLinuxSLL(0x0800, buildIPv4TCP("203.0.113.1", "203.0.113.2", 50000, 22, 10, 0x02, nil))},
				{data: wrapLinuxSLL(0x0800, buildIPv4TCP("203.0.113.1", "203.0.113.2", 50000, 22, 11, 0x18, clientSSH))},
				{data: wrapLinuxSLL(0x0800, buildIPv4TCP("203.0.113.2", "203.0.113.1", 22, 50000, 21, 0x18, serverHybrid))},
			},
			want: "hybrid-pq",
		},
		{
			name: "DLT_RAW IPv6 ext headers weak SSH",
			bo:   binary.LittleEndian,
			nano: true,
			dlt:  LinkTypeRaw,
			pkts: []pcapPacket{
				{data: buildIPv6TCP("2001:db8::1", "2001:db8::2", 51000, 2222, 100, 0x02, true, nil)},
				{data: buildIPv6TCP("2001:db8::1", "2001:db8::2", 51000, 2222, 101, 0x18, true, clientSSH)},
				{data: buildIPv6TCP("2001:db8::2", "2001:db8::1", 2222, 51000, 201, 0x18, true, serverWeak)},
			},
			want: "weak",
		},
		{
			name: "DLT_NULL IPv6 loopback hybrid SSH",
			bo:   binary.LittleEndian,
			dlt:  LinkTypeNull,
			pkts: []pcapPacket{
				{data: wrapNull(binary.LittleEndian, 30, buildIPv6TCP("::1", "::1", 52000, 22, 1, 0x02, false, nil))},
				{data: wrapNull(binary.LittleEndian, 30, buildIPv6TCP("::1", "::1", 52000, 22, 2, 0x18, false, clientSSH))},
				{data: wrapNull(binary.LittleEndian, 30, buildIPv6TCP("::1", "::1", 22, 52000, 2, 0x18, false, serverHybrid))},
			},
			want: "hybrid-pq",
		},
		{
			name: "DLT_NULL IPv4 big-endian",
			bo:   binary.BigEndian,
			dlt:  LinkTypeNull,
			pkts: []pcapPacket{
				{data: wrapNull(binary.BigEndian, 2, buildIPv4TCP("127.0.0.1", "127.0.0.1", 53000, 22, 1, 0x02, nil))},
				{data: wrapNull(binary.BigEndian, 2, buildIPv4TCP("127.0.0.1", "127.0.0.1", 22, 53000, 2, 0x18, serverHybrid))},
			},
			want: "hybrid-pq",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := Analyze(bytes.NewReader(buildPCAP(tc.bo, tc.nano, tc.dlt, tc.pkts)), Options{})
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			if rep.Coverage.FlowsWithSSH != 1 {
				t.Fatalf("expected 1 SSH flow, got %+v", rep.Coverage)
			}
			if rep.Flows[0].SSHServerKexClass != tc.want {
				t.Fatalf("expected %q, got %+v", tc.want, rep.Flows[0])
			}
			if tc.want == "hybrid-pq" && rep.SSH.KexAlgorithms["mlkem768x25519-sha256"] != 1 {
				t.Fatalf("missing mlkem768x25519-sha256: %+v", rep.SSH.KexAlgorithms)
			}
		})
	}
}

func TestAnalyze_CapsAndErrors(t *testing.T) {
	ch := buildClientHello("cap.example", []uint16{GroupX25519}, []uint16{GroupX25519}, nil, nil, []byte{1, 2, 3, 4})
	p1 := wrapEthernet(0x0800, nil, buildIPv4TCP("10.1.0.1", "10.1.0.2", 40001, 443, 1, 0x18, ch))
	p2 := wrapEthernet(0x0800, nil, buildIPv4TCP("10.1.0.3", "10.1.0.2", 40002, 443, 1, 0x18, ch))
	raw := buildPCAP(binary.LittleEndian, false, LinkTypeEthernet, []pcapPacket{{data: p1}, {data: p2}})

	// MaxFlows cap
	rep, err := Analyze(bytes.NewReader(raw), Options{MaxFlows: 1})
	if err != nil {
		t.Fatalf("MaxFlows Analyze: %v", err)
	}
	if rep.Coverage.FlowsDropped != 1 || rep.Coverage.Complete {
		t.Fatalf("expected 1 dropped flow and incomplete coverage, got %+v", rep.Coverage)
	}

	// MaxFileBytes cap
	rep, err = Analyze(bytes.NewReader(raw), Options{MaxFileBytes: 60})
	if err != nil {
		t.Fatalf("MaxFileBytes Analyze: %v", err)
	}
	if !rep.Coverage.FileTruncated || rep.Coverage.Complete {
		t.Fatalf("expected file truncation, got %+v", rep.Coverage)
	}

	// MaxBytesPerFlow cap
	rep, err = Analyze(bytes.NewReader(raw), Options{MaxBytesPerFlow: 16})
	if err != nil {
		t.Fatalf("MaxBytesPerFlow Analyze: %v", err)
	}
	if rep.Coverage.FlowsTruncated == 0 || rep.Coverage.Complete {
		t.Fatalf("expected flow truncation, got %+v", rep.Coverage)
	}

	// MaxSnaplen cap
	rep, err = Analyze(bytes.NewReader(raw), Options{MaxSnaplen: 10})
	if err != nil {
		t.Fatalf("MaxSnaplen Analyze: %v", err)
	}
	if rep.Coverage.PacketsMalformed == 0 || rep.Coverage.Complete {
		t.Fatalf("expected malformed/snaplen cap hit, got %+v", rep.Coverage)
	}

	// pcapng rejection
	if _, err := Analyze(bytes.NewReader(append(magicNG[:], make([]byte, 32)...)), Options{}); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("expected ErrUnsupportedFormat for pcapng, got %v", err)
	}

	// unsupported DLT rejection
	badDLT := buildPCAP(binary.LittleEndian, false, 999, nil)
	if _, err := Analyze(bytes.NewReader(badDLT), Options{}); !errors.Is(err, ErrUnsupportedLinkType) {
		t.Fatalf("expected ErrUnsupportedLinkType, got %v", err)
	}

	// symlink refusal in AnalyzeFile
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.pcap")
	linkFile := filepath.Join(dir, "link.pcap")
	if err := os.WriteFile(realFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatal(err)
	}
	if _, err := AnalyzeFile(linkFile, Options{}); err == nil {
		t.Fatalf("expected symlink refusal")
	}
}

func TestAnalyze_MalformedNoPanic(t *testing.T) {
	seeds := [][]byte{
		{},
		[]byte("not a pcap"),
		append(magicLEUS[:], 0x02, 0x00, 0x04, 0x00), // truncated global header
		buildPCAP(binary.LittleEndian, false, LinkTypeEthernet, []pcapPacket{
			{data: []byte{}},
			{data: []byte{0x01, 0x02, 0x03}},
			{data: wrapEthernet(0x8100, []uint16{0x8100, 0x8100, 0x8100, 0x8100}, []byte{0x45})},
			{data: wrapEthernet(0x0800, nil, []byte{0x4f, 0x00, 0x00, 0x14})},                       // bad IHL
			{data: wrapEthernet(0x0800, nil, []byte{0x45, 0x00, 0x00, 0x05, 0, 0, 0, 0, 0, 6})},   // totalLen < IHL
			{data: wrapEthernet(0x0800, nil, buildIPv4TCP("1.1.1.1", "2.2.2.2", 1, 443, 1, 0x18, []byte{22, 3, 1, 0, 200, 1}))},
			{data: wrapEthernet(0x0800, nil, buildIPv4TCP("1.1.1.1", "2.2.2.2", 2, 22, 1, 0x18, []byte("SSH-2.0-X\n\xff\xff\xff\xff")))},
			{data: wrapEthernet(0x86dd, nil, []byte{0x60, 0, 0, 0, 0, 4, 0, 64})}, // truncated IPv6
			{data: wrapEthernet(0x0800, nil, buildIPv4TCP("1.1.1.1", "2.2.2.2", 3, 443, 1, 0x18, tlsRecord(22, 0x0303, []byte{1, 0, 0, 50, 3, 3}))), origLen: 999},
		}),
	}
	for i, s := range seeds {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("seed %d panicked: %v", i, r)
				}
			}()
			_, _ = Analyze(bytes.NewReader(s), Options{MaxFileBytes: 1 << 20})
		}()
	}
}

func FuzzAnalyze(f *testing.F) {
	ch := buildClientHello("fuzz.test", []uint16{GroupX25519MLKEM768}, []uint16{GroupX25519MLKEM768}, nil, nil, []byte{1, 2})
	sh := buildServerHello(GroupX25519MLKEM768, false)
	f.Add(buildPCAP(binary.LittleEndian, false, LinkTypeEthernet, []pcapPacket{
		{data: wrapEthernet(0x0800, nil, buildIPv4TCP("10.0.0.1", "10.0.0.2", 55555, 443, 1, 0x18, ch))},
		{data: wrapEthernet(0x0800, nil, buildIPv4TCP("10.0.0.2", "10.0.0.1", 443, 55555, 1, 0x18, sh))},
	}))
	f.Add(buildPCAP(binary.BigEndian, true, LinkTypeRaw, []pcapPacket{
		{data: buildIPv6TCP("2001:db8::1", "2001:db8::2", 55556, 22, 1, 0x18, true, buildSSHKexInitStream("SSH-2.0-Fuzz", nil, []string{"mlkem768x25519-sha256"}, []string{"ssh-ed25519"}))},
	}))
	f.Add(magicLEUS[:])

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Analyze(bytes.NewReader(data), Options{
			MaxFileBytes:    1 << 16,
			MaxFlows:        64,
			MaxSnaplen:      4096,
			MaxBytesPerFlow: 4096,
		})
	})
}
