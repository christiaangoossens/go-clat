package main

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/christiaangoossens/go-siit"
)

const remoteIPv4 = "8.8.8.8"
const remoteIPv6 = "64:ff9b::808:808"

type testSetup struct {
	translator *siit.Translator
	publicIPv6 net.IP
	tunnelIPv6 net.IP
}

// newTestSetup builds the translator the way app() does, with the Well-Known Prefix and a documentation prefix as
// the public network.
func newTestSetup(t *testing.T) testSetup {
	t.Helper()

	_, nat64Net, _ := net.ParseCIDR("64:ff9b::/96")
	_, publicNet, _ := net.ParseCIDR("2001:db8:1::/64")

	publicIPv6, err := generateIPv6Address(getIPv4TunAddress(), publicNet)
	if err != nil {
		t.Fatal(err)
	}

	_, tunnelIPv6 := getIPv6TunNet(getIPv4TunAddress())

	translator, err := newTranslator(nat64Net, publicIPv6, tunnelIPv6)
	if err != nil {
		t.Fatalf("newTranslator: %v", err)
	}

	return testSetup{translator: translator, publicIPv6: publicIPv6, tunnelIPv6: tunnelIPv6}
}

// runLoop runs translateLoop until the fake tun is empty and returns what was forwarded over IPv6.
func (s testSetup) runLoop(t *testing.T, tun *fakeTun) []siit.Packet {
	t.Helper()

	var forwarded []siit.Packet
	forward := func(packet siit.Packet) error {
		forwarded = append(forwarded, append(siit.Packet(nil), packet...))
		return nil
	}

	if err := translateLoop(s.translator, tun, forward, s.tunnelIPv6); !errors.Is(err, io.EOF) {
		t.Fatalf("loop ended with %v, want io.EOF", err)
	}

	return forwarded
}

func TestNewTranslatorAcceptsCLATConfig(t *testing.T) {
	newTestSetup(t)
}

func TestRoundTrip(t *testing.T) {
	setup := newTestSetup(t)

	// Outgoing: host -> tun -> forwarded over IPv6. Incoming: answer -> tun -> back into the tun as IPv4.
	tun := &fakeTun{incoming: [][]byte{
		ipv4UDPPacket(t, "192.0.0.1", remoteIPv4, 64),
		ipv6UDPPacket(t, remoteIPv6, setup.tunnelIPv6.String(), 64),
	}}
	forwarded := setup.runLoop(t, tun)

	if len(forwarded) != 1 || len(tun.written) != 1 {
		t.Fatalf("forwarded %d packets and wrote %d, want 1 and 1", len(forwarded), len(tun.written))
	}

	assertAddresses(t, forwarded[0], mustAddr(t, setup.tunnelIPv6), netip.MustParseAddr(remoteIPv6))
	assertAddresses(t, tun.written[0], netip.MustParseAddr(remoteIPv4), netip.MustParseAddr("192.0.0.1"))
}

func TestIPv4TimeExceededGoesBackToTun(t *testing.T) {
	setup := newTestSetup(t)

	tun := &fakeTun{incoming: [][]byte{ipv4UDPPacket(t, "192.0.0.1", remoteIPv4, 1)}}
	if forwarded := setup.runLoop(t, tun); len(forwarded) != 0 {
		t.Error("expired packet was forwarded")
	}

	if len(tun.written) != 1 {
		t.Fatalf("got %d replies on the tun, want 1", len(tun.written))
	}

	assertAddresses(t, tun.written[0], toAddr(getIPv4RouterAddress()), netip.MustParseAddr("192.0.0.1"))
}

func TestIPv6TimeExceededGoesBackToTun(t *testing.T) {
	setup := newTestSetup(t)

	tun := &fakeTun{incoming: [][]byte{ipv6UDPPacket(t, remoteIPv6, setup.tunnelIPv6.String(), 1)}}
	if forwarded := setup.runLoop(t, tun); len(forwarded) != 0 {
		t.Error("expired packet was forwarded")
	}

	if len(tun.written) != 1 {
		t.Fatalf("got %d replies on the tun, want 1", len(tun.written))
	}

	// The reply comes from the router address, which the EAM entry maps to the public IPv6 address.
	assertAddresses(t, tun.written[0], mustAddr(t, setup.publicIPv6), netip.MustParseAddr(remoteIPv6))
}

// The packets here are ones go-siit would translate, so only go-clat's own filters can stop them.
func TestLoopIgnoresForeignPackets(t *testing.T) {
	setup := newTestSetup(t)

	tun := &fakeTun{incoming: [][]byte{
		ipv4UDPPacket(t, "1.1.1.1", remoteIPv4, 64),
		ipv6UDPPacket(t, remoteIPv6, "64:ff9b::101:101", 64),
	}}
	if forwarded := setup.runLoop(t, tun); len(forwarded)+len(tun.written) != 0 {
		t.Error("a foreign packet on the tun produced output")
	}
}

func assertAddresses(t *testing.T, packet []byte, src, dst netip.Addr) {
	t.Helper()

	p := siit.Packet(packet)
	if p.Src() != src || p.Dst() != dst {
		t.Errorf("got %s -> %s, want %s -> %s", p.Src(), p.Dst(), src, dst)
	}
}
