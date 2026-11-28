package main

import (
	"net"
)

// nat64PrefixLengths are the prefix lengths RFC 6052 allows, longest first since /96 is by far the most common.
var nat64PrefixLengths = []int{96, 64, 56, 48, 40, 32}

// wellKnownIPv4Addresses are the addresses ipv4only.arpa resolves to (RFC 7050 Section 2.2, RFC 8880).
var wellKnownIPv4Addresses = []net.IP{
	net.IPv4(192, 0, 0, 170).To4(),
	net.IPv4(192, 0, 0, 171).To4(),
}

// embeddedIPv4 returns the IPv4 address embedded in ip behind a prefix of prefixLen bits, skipping the reserved
// u-octet (bits 64-71) as RFC 6052 Section 2.2 describes.
func embeddedIPv4(ip net.IP, prefixLen int) net.IP {
	ipv4 := make(net.IP, 0, net.IPv4len)
	for i := prefixLen / 8; len(ipv4) < net.IPv4len; i++ {
		if i == 8 {
			continue
		}

		ipv4 = append(ipv4, ip[i])
	}

	return ipv4
}

// nat64PrefixFromSynthesized finds the NAT64 prefix in an address that DNS64 synthesized for ipv4only.arpa, by
// looking for a well-known IPv4 address at every position RFC 6052 allows (RFC 7050 Section 3).
func nat64PrefixFromSynthesized(ip net.IP) (*net.IPNet, bool) {
	ip = ip.To16()
	if ip == nil || ip.To4() != nil {
		return nil, false
	}

	for _, prefixLen := range nat64PrefixLengths {
		if prefixLen < 96 && ip[8] != 0 {
			continue
		}

		if !isWellKnownIPv4(embeddedIPv4(ip, prefixLen)) {
			continue
		}

		mask := net.CIDRMask(prefixLen, 8*net.IPv6len)
		return &net.IPNet{IP: ip.Mask(mask), Mask: mask}, true
	}

	return nil, false
}

func isWellKnownIPv4(ip net.IP) bool {
	for _, wellKnown := range wellKnownIPv4Addresses {
		if ip.Equal(wellKnown) {
			return true
		}
	}

	return false
}
