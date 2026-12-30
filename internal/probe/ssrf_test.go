package probe

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

type fakeResolver struct {
	ips []netip.Addr
	err error
}

func (f fakeResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	return f.ips, f.err
}

func TestIsBlockedIP(t *testing.T) {
	blocked := []string{
		"0.0.0.0",
		"0.1.2.3",
		"10.0.0.1",
		"100.64.0.1",
		"127.0.0.1",
		"169.254.169.254",
		"172.16.0.1",
		"192.0.0.1",
		"192.0.2.1",
		"192.168.1.1",
		"198.18.0.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.5",
		"::ffff:169.254.169.254",
		"::ffff:0.0.0.0",
		"64:ff9b::1",
		"64:ff9b:1::1",
		"2001::1",
		"2002:7f00:0001::1",
		"fc00::1",
		"fd12:3456::1",
		"fe80::1",
		"fe80::1%eth0",
		"ff02::1",
	}
	for _, s := range blocked {
		a := netip.MustParseAddr(s)
		if !IsBlockedIP(a) {
			t.Errorf("expected %s to be blocked", s)
		}
	}

	allowed := []string{
		"93.184.216.34",
		"1.1.1.1",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, s := range allowed {
		a := netip.MustParseAddr(s)
		if IsBlockedIP(a) {
			t.Errorf("expected %s to be allowed", s)
		}
	}
}

func TestResolveAndValidate_RejectsMappedLoopbackAndMixedDNS(t *testing.T) {
	ctx := context.Background()

	// Literal IPv4-mapped IPv6 loopback refused without allow_private.
	if _, _, _, err := ResolveAndValidate(ctx, nil, "::ffff:127.0.0.1", false, nil); !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP for ::ffff:127.0.0.1, got %v", err)
	}

	// Literal IPv4-mapped IPv6 loopback allowed with allow_private=true and unmapped.
	pinned, _, _, err := ResolveAndValidate(ctx, nil, "::ffff:127.0.0.1", true, nil)
	if err != nil {
		t.Fatalf("unexpected error with allow_private=true: %v", err)
	}
	if pinned.String() != "127.0.0.1" {
		t.Fatalf("expected unmapped 127.0.0.1, got %s", pinned)
	}

	// DNS returning one public + one private IP must reject the ENTIRE host.
	r := fakeResolver{ips: []netip.Addr{
		netip.MustParseAddr("93.184.216.34"),
		netip.MustParseAddr("127.0.0.1"),
	}}
	if _, _, _, err := ResolveAndValidate(ctx, r, "dual.example.com", false, nil); !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP when any returned IP is private, got %v", err)
	}

	// Public-IP drift detected.
	r2 := fakeResolver{ips: []netip.Addr{netip.MustParseAddr("93.184.216.35")}}
	_, _, drift, err := ResolveAndValidate(ctx, r2, "drift.example.com", false, []string{"93.184.216.34"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !drift {
		t.Fatal("expected ipDrift=true")
	}
}

func TestValidateHostOrSNI(t *testing.T) {
	for _, ok := range []string{"api.example.com", "localhost", "127.0.0.1", "::1", "xn--bcher-kva.example"} {
		if err := ValidateHostOrSNI(ok); err != nil {
			t.Errorf("expected %q valid, got %v", ok, err)
		}
	}
	for _, bad := range []string{"", "a'/><inject>", "bad host", "-bad.example", "bad-.example", "a\r\nb"} {
		if err := ValidateHostOrSNI(bad); err == nil {
			t.Errorf("expected %q invalid", bad)
		}
	}
}
