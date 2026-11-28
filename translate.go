package main

import (
	"errors"
	"io"
	"log"
	"net"
	"os"
	"sync"

	"github.com/christiaangoossens/go-siit"
)

const (
	// Larger than the tun MTU, so a read never truncates a packet.
	readBufferSize = 2048

	// Packets waiting for each direction's translator, so a short stall does not block reading the other direction.
	translationQueueLength = 512
)

// newTranslator creates the CLAT translator. The router address gets an EAM entry to the public IPv6 address, because
// go-siit rejects a non-global router address inside the Well-Known Prefix without one.
func newTranslator(nat64Net *net.IPNet, publicIPv6, tunnelIPv6 net.IP) (*siit.Translator, error) {
	router, err := siit.ParseEAMEntry(getIPv4RouterAddress().String(), publicIPv6.String())
	if err != nil {
		return nil, err
	}

	host, err := siit.ParseEAMEntry(getIPv4TunAddress().String(), tunnelIPv6.String())
	if err != nil {
		return nil, err
	}

	return siit.NewTranslator(siit.Config{
		NAT64Prefix:       toPrefix(nat64Net),
		IPv4RouterAddress: toAddr(getIPv4RouterAddress()),
		EAMTable:          siit.EAMTable{router, host},
	})
}

// translateLoop translates the packets on the tun: IPv4 from the host is forwarded over IPv6, and IPv6 replies to the
// tunnel address are written back as IPv4. Each direction is translated in its own goroutine, so a TCP flow's data
// and acknowledgements are handled in parallel, while each direction keeps its order. It returns nil when the tun is
// closed, or the error when reading fails, after the queued packets are handled.
func translateLoop(translator *siit.Translator, tun io.ReadWriter, forward func(siit.Packet) error, tunnelIPv6 net.IP) error {
	hostAddr := toAddr(getIPv4TunAddress())
	tunnelAddr := toAddr(tunnelIPv6)
	buffers := sync.Pool{New: func() any { return new(packetBuffer) }}

	ipv4 := startTranslating(&buffers, func(packet siit.Packet) {
		result, err := translator.TranslateIPv4(packet)
		deliver(result, err, forward, tun)
	})

	ipv6 := startTranslating(&buffers, func(packet siit.Packet) {
		result, err := translator.TranslateIPv6(packet)
		deliver(result, err, writeTo(tun), tun)
	})

	defer ipv4.stop()
	defer ipv6.stop()

	for {
		buffer := buffers.Get().(*packetBuffer)

		n, err := tun.Read(buffer.data[:])
		if errors.Is(err, os.ErrClosed) {
			return nil
		}

		if err != nil {
			return err
		}

		buffer.length = n

		switch packet := buffer.packet(); {
		case packet.Version() == 4 && packet.Src() == hostAddr:
			ipv4.queue <- buffer

		case packet.Version() == 6 && packet.Dst() == tunnelAddr:
			ipv6.queue <- buffer

		default:
			buffers.Put(buffer)
		}
	}
}

// deliver forwards a translated packet, or writes the translator's ICMP error back to the tun.
func deliver(result siit.Packet, err error, forward func(siit.Packet) error, origin io.Writer) {
	var translationErr *siit.TranslationError

	switch {
	case errors.As(err, &translationErr):
		if _, err := origin.Write(translationErr.Reply); err != nil {
			log.Printf("Error writing ICMP reply: %v", err)
		}

	case err != nil:
		log.Printf("Dropping packet: %v", err)

	case len(result) > 0:
		if err := forward(result); err != nil {
			log.Printf("Error sending packet to %s: %v", result.Dst(), err)
		}
	}
}

func writeTo(w io.Writer) func(siit.Packet) error {
	return func(packet siit.Packet) error {
		_, err := w.Write(packet)
		return err
	}
}
