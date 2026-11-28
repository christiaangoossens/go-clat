package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"slices"

	"github.com/vishvananda/netlink"
)

func isNetLinkAvailable() bool {
	// Check if the netlink library can list links
	_, err := netlink.LinkList()
	return err == nil
}

func getNAT64PrefixFromDNS() (*net.IPNet, error) {
	// Request ipv4only.arpa AAAA records to get the NAT64 prefix
	log.Printf("Discovering the NAT64 prefix from your DNS64 server...")
	ips, err := net.LookupIP("ipv4only.arpa")
	if err != nil {
		return nil, err
	}

	for _, ip := range ips {
		// Check if the IP address is IPv6
		if ip.To4() == nil { // Ensure it's an IPv6 address
			_, ipNet, err := net.ParseCIDR(ip.String() + "/96")
			if err != nil {
				return nil, err
			}

			log.Printf("Discovered NAT64 prefix %s", ipNet)
			return ipNet, nil
		}
	}

	return nil, fmt.Errorf(
		"No AAAA records found for ipv4only.arpa, do you have your DNS64 implementation configured correctly?",
	)
}

// getNAT64Prefix returns the configured prefix, or discovers it through DNS64 when none is configured.
func getNAT64Prefix(configured string) (*net.IPNet, error) {
	if configured != "" {
		_, prefix, err := net.ParseCIDR(configured)
		if err != nil {
			return nil, fmt.Errorf("Invalid NAT64 prefix: %w", err)
		}

		// Check here, before go-clat changes anything on the system, which prefixes RFC 6052 allows.
		length, _ := prefix.Mask.Size()
		if prefix.IP.To4() != nil || !slices.Contains([]int{32, 40, 48, 56, 64, 96}, length) {
			return nil, fmt.Errorf("Invalid NAT64 prefix %s: it must be IPv6 and /32, /40, /48, /56, /64 or /96", configured)
		}

		log.Printf("Using the configured NAT64 prefix %s", prefix)
		return prefix, nil
	}

	// Get the NAT64 prefix from the DNS64 server
	nat64Prefix, err := getNAT64PrefixFromDNS()
	if err != nil {
		log.Print(err)

		// Use the wellknown prefix of 64:ff9b::/96
		wellknownPrefix := "64:ff9b::/96"
		log.Printf("Falling back to the well-known NAT64 prefix %s", wellknownPrefix)
		_, nat64Prefix, err = net.ParseCIDR(wellknownPrefix)
		if err != nil {
			return nil, err
		}
	}

	return nat64Prefix, nil
}

// Register an IPv6 address on a given interface
func addIPv6Address(iface *net.Interface, addr net.IP) error {
	link, err := netlink.LinkByName(iface.Name)
	if err != nil {
		return errors.New("Failed to get link: " + err.Error())
	}

	ipNet := &net.IPNet{
		IP:   addr,
		Mask: net.CIDRMask(128, 128),
	}

	netlinkAddr := &netlink.Addr{
		IPNet: ipNet,
	}

	if err := netlink.AddrAdd(link, netlinkAddr); err != nil {
		return errors.New("Failed to add the IPv6 address: " + err.Error())
	}

	return nil
}

// Remove IPv6 address from a given interface
func removeIPv6Address(iface *net.Interface, addr net.IP) error {
	link, err := netlink.LinkByName(iface.Name)
	if err != nil {
		return errors.New("Failed to get link: " + err.Error())
	}

	ipNet := &net.IPNet{
		IP:   addr,
		Mask: net.CIDRMask(128, 128),
	}

	netlinkAddr := &netlink.Addr{
		IPNet: ipNet,
	}

	if err := netlink.AddrDel(link, netlinkAddr); err != nil {
		return errors.New("Failed to remove the IPv6 address: " + err.Error())
	}

	return nil
}
