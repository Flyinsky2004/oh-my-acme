package domain

import "testing"

func TestNormalizePublicIPAccepts(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{name: "IPv4", raw: "8.8.8.8", want: "8.8.8.8"},
		{name: "IPv4 trimmed", raw: " 93.184.216.34 ", want: "93.184.216.34"},
		{name: "IPv4 other public", raw: "1.1.1.1", want: "1.1.1.1"},
		{name: "IPv6", raw: "2606:4700:4700::1111", want: "2606:4700:4700::1111"},
		{name: "IPv6 canonicalized", raw: "2606:4700:4700:0:0:0:0:1111", want: "2606:4700:4700::1111"},
		{name: "IPv6 Google", raw: "2001:4860:4860::8888", want: "2001:4860:4860::8888"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := NormalizePublicIP(c.raw)
			if err != nil {
				t.Fatalf("NormalizePublicIP(%q) error = %v", c.raw, err)
			}
			if got != c.want {
				t.Errorf("NormalizePublicIP(%q) = %q, want %q", c.raw, got, c.want)
			}
		})
	}
}

func TestNormalizePublicIPRejects(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: ""},
		{name: "whitespace", raw: "   "},
		{name: "port", raw: "8.8.8.8:443"},
		{name: "brackets", raw: "[2606:4700::1111]"},
		{name: "prefix", raw: "8.8.8.8/32"},
		{name: "IPv6 prefix", raw: "2606:4700::/32"},
		{name: "zone", raw: "fe80::1%eth0"},
		{name: "mapped", raw: "::ffff:8.8.8.8"},
		{name: "IPv4-compatible", raw: "::8.8.8.8"},
		{name: "private IPv4", raw: "10.0.0.1"},
		{name: "private IPv4 172", raw: "172.16.0.1"},
		{name: "private IPv4 192", raw: "192.168.1.1"},
		{name: "loopback IPv4", raw: "127.0.0.1"},
		{name: "loopback IPv6", raw: "::1"},
		{name: "unspecified IPv4", raw: "0.0.0.0"},
		{name: "unspecified IPv6", raw: "::"},
		{name: "link-local IPv4", raw: "169.254.1.1"},
		{name: "link-local IPv6", raw: "fe80::1"},
		{name: "multicast IPv4", raw: "224.0.0.1"},
		{name: "multicast IPv6", raw: "ff02::1"},
		{name: "CGNAT", raw: "100.64.0.1"},
		{name: "documentation 1", raw: "192.0.2.1"},
		{name: "documentation 2", raw: "198.51.100.1"},
		{name: "documentation 3", raw: "203.0.113.1"},
		{name: "documentation IPv6", raw: "2001:db8::1"},
		{name: "benchmarking IPv4", raw: "198.18.0.1"},
		{name: "benchmarking IPv6", raw: "2001:2::1"},
		{name: "IETF protocol assignments", raw: "192.0.0.9"},
		{name: "AS112-v4", raw: "192.31.196.1"},
		{name: "AMT", raw: "192.52.193.1"},
		{name: "direct delegation AS112", raw: "192.175.48.1"},
		{name: "6to4 relay", raw: "192.88.99.1"},
		{name: "reserved", raw: "240.0.0.1"},
		{name: "broadcast", raw: "255.255.255.255"},
		{name: "this network", raw: "0.1.2.3"},
		{name: "NAT64", raw: "64:ff9b::1"},
		{name: "local NAT64", raw: "64:ff9b:1::1"},
		{name: "discard-only", raw: "100::1"},
		{name: "6to4", raw: "2002::1"},
		{name: "AS112 IPv6", raw: "2620:4f:8000::1"},
		{name: "documentation 3fff", raw: "3fff::1"},
		{name: "SRv6 SIDs", raw: "5f00::1"},
		{name: "deprecated site-local", raw: "fec0::1"},
		{name: "unique local", raw: "fc00::1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got, err := NormalizePublicIP(c.raw); err == nil {
				t.Fatalf("NormalizePublicIP(%q) = %q, want error", c.raw, got)
			}
		})
	}
}
