package main

import (
	"errors"
	"fmt"
	"net"
	"os"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	tunName = "clat0"

	// tunMTU is the usual MTU of the uplink, so the kernel can forward any packet from the internet into the tun. With
	// a smaller MTU it would answer Packet Too Big and drop the first large UDP reply.
	tunMTU = 1500

	// ipv4RouteMTU leaves room for the 20 bytes the IPv6 header adds and an 8-byte fragment header, so a translated
	// packet always fits the IPv6 minimum MTU of 1280. It is set on the IPv4 route rather than the device, because
	// IPv6 replies must fit the device.
	ipv4RouteMTU = 1252
)

// openTun creates the tun device called name, for raw IP packets without an extra header. It disappears when the file
// is closed. Closing the file also ends a blocked Read.
func openTun(name string) (*os.File, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("Failed to open /dev/net/tun: %w", err)
	}

	request, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)

		return nil, err
	}

	request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)

	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, request); err != nil {
		unix.Close(fd)

		return nil, fmt.Errorf("Failed to create tun device %s: %w", name, err)
	}

	// Non-blocking, so the Go runtime can wait for packets without a thread, and Close can interrupt it.
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)

		return nil, err
	}

	return os.NewFile(uintptr(fd), name), nil
}

// createTun creates go-clat's tun with the host's IPv4 address and the IPv6 tunnel network, and routes all IPv4
// traffic into it. It refuses an existing device with the same name: TUNSETIFF would attach to a persistent tun
// instead of failing.
func createTun(ipv4Addr, ipv6Addr net.IP) (*os.File, error) {
	if _, err := netlink.LinkByName(tunName); err == nil {
		return nil, fmt.Errorf("A network interface called %s already exists, is go-clat already running?", tunName)
	}

	tun, err := openTun(tunName)
	if err != nil {
		return nil, err
	}

	if err := configureTun(ipv4Addr, ipv6Addr); err != nil {
		tun.Close()

		return nil, err
	}

	return tun, nil
}

func configureTun(ipv4Addr, ipv6Addr net.IP) error {
	link, err := netlink.LinkByName(tunName)
	if err != nil {
		return errors.New("Failed to get link: " + err.Error())
	}

	for _, cidr := range []string{ipv4Addr.String() + "/32", ipv6Addr.String() + "/64"} {
		addr, err := netlink.ParseAddr(cidr)
		if err != nil {
			return fmt.Errorf("Failed to parse the tun address %s: %w", cidr, err)
		}

		if err := netlink.AddrAdd(link, addr); err != nil {
			return fmt.Errorf("Failed to add the tun address %s: %w", cidr, err)
		}
	}

	if err := netlink.LinkSetMTU(link, tunMTU); err != nil {
		return errors.New("Failed to set the MTU: " + err.Error())
	}

	if err := netlink.LinkSetMulticastOff(link); err != nil {
		return errors.New("Failed to set multicast off: " + err.Error())
	}

	if err := netlink.LinkSetUp(link); err != nil {
		return errors.New("Failed to set the link state as up: " + err.Error())
	}

	route := &netlink.Route{
		Dst:       nil,
		Gw:        ipv4Addr,
		LinkIndex: link.Attrs().Index,
		MTU:       ipv4RouteMTU,
	}

	if err := netlink.RouteAdd(route); err != nil {
		return errors.New("Failed to add default route: " + err.Error())
	}

	return nil
}
