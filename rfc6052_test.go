package main

import (
	"net"
	"testing"
)

func TestNAT64PrefixFromSynthesized(t *testing.T) {
	tests := []struct {
		address string
		prefix  string
	}{
		{"64:ff9b::192.0.0.170", "64:ff9b::/96"},
		{"64:ff9b::192.0.0.171", "64:ff9b::/96"},
		{"2001:db8:122:344:c0:0:aa00:0", "2001:db8:122:344::/64"},
		{"2001:db8:122:3c0:0:aa::", "2001:db8:122:300::/56"},
		{"2001:db8:122:c000:0:aa00::", "2001:db8:122::/48"},
		{"2001:db8:1c0:0:aa::", "2001:db8:100::/40"},
		{"2001:db8:c000:aa::", "2001:db8::/32"},
	}

	for _, test := range tests {
		prefix, ok := nat64PrefixFromSynthesized(net.ParseIP(test.address))
		if !ok {
			t.Errorf("%s: no prefix found, want %s", test.address, test.prefix)
			continue
		}

		if prefix.String() != test.prefix {
			t.Errorf("%s: got prefix %s, want %s", test.address, prefix, test.prefix)
		}
	}
}

func TestNAT64PrefixFromSynthesizedRejectsOtherAddresses(t *testing.T) {
	for _, address := range []string{"64:ff9b::192.0.2.1", "2001:db8::1", "192.0.0.170"} {
		if prefix, ok := nat64PrefixFromSynthesized(net.ParseIP(address)); ok {
			t.Errorf("%s: got prefix %s, want none", address, prefix)
		}
	}
}
