package domain

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// rejectedPublicIPPrefixes lists special-purpose ranges that are never issued
// as public certificates for a host, even though netip may classify them as
// global unicast (IANA IPv4/IPv6 Special-Purpose Address Registries).
var rejectedPublicIPPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),         // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),     // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),      // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),      // TEST-NET-1
	netip.MustParsePrefix("192.31.196.0/24"),   // AS112-v4
	netip.MustParsePrefix("192.52.193.0/24"),   // AMT
	netip.MustParsePrefix("192.88.99.0/24"),    // 6to4 relay anycast (deprecated)
	netip.MustParsePrefix("192.175.48.0/24"),   // direct delegation AS112
	netip.MustParsePrefix("198.18.0.0/15"),     // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),   // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),    // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),       // reserved, includes limited broadcast
	netip.MustParsePrefix("::/96"),             // IPv4-compatible addresses
	netip.MustParsePrefix("64:ff9b::/96"),      // NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),    // local-use NAT64
	netip.MustParsePrefix("100::/64"),          // discard-only
	netip.MustParsePrefix("2001::/23"),         // IETF protocol assignments (Teredo, ORCHID, AMT, benchmarking, ...)
	netip.MustParsePrefix("2001:db8::/32"),     // documentation
	netip.MustParsePrefix("2002::/16"),         // 6to4
	netip.MustParsePrefix("2620:4f:8000::/48"), // direct delegation AS112
	netip.MustParsePrefix("3fff::/20"),         // documentation (RFC 9637)
	netip.MustParsePrefix("5f00::/16"),         // SRv6 SIDs (RFC 9602)
	netip.MustParsePrefix("fec0::/10"),         // deprecated site-local
}

// NormalizePublicIP validates raw as a globally routable-looking unicast IP
// address and returns its canonical form (dotted decimal for IPv4, compressed
// lowercase for IPv6). It trims surrounding whitespace and rejects zones,
// ports, brackets, prefixes, IPv4-mapped addresses, private ranges and
// special-purpose or reserved networks. It cannot prove that the address is
// actually reachable on the public Internet; the CA makes that decision.
func NormalizePublicIP(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("public IP is empty")
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid public IP address: %w", err)
	}
	if addr.Zone() != "" {
		return "", errors.New("public IP address must not include a zone")
	}
	if addr.Is4In6() {
		return "", errors.New("IPv4-mapped IPv6 addresses are not supported")
	}
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsPrivate() || !addr.IsGlobalUnicast() {
		return "", errors.New("IP address is not a public unicast address")
	}
	for _, prefix := range rejectedPublicIPPrefixes {
		if prefix.Contains(addr) {
			return "", fmt.Errorf("IP address is in the special-purpose range %s", prefix)
		}
	}
	return addr.String(), nil
}
