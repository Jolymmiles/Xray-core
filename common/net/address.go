package net

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strings"

	"github.com/xtls/xray-core/common/errors"
)

var (
	// LocalHostIP is a constant value for localhost IP in IPv4.
	LocalHostIP = IPAddress([]byte{127, 0, 0, 1})

	// AnyIP is a constant value for any IP in IPv4.
	AnyIP = IPAddress([]byte{0, 0, 0, 0})

	// LocalHostDomain is a constant value for localhost domain.
	LocalHostDomain = DomainAddress("localhost")

	// LocalHostIPv6 is a constant value for localhost IP in IPv6.
	LocalHostIPv6 = IPAddress([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})

	// AnyIPv6 is a constant value for any IP in IPv6.
	AnyIPv6 = IPAddress([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
)

// AddressFamily is the type of address.
type AddressFamily byte

const (
	// AddressFamilyIPv4 represents address as IPv4
	AddressFamilyIPv4 = AddressFamily(0)

	// AddressFamilyIPv6 represents address as IPv6
	AddressFamilyIPv6 = AddressFamily(1)

	// AddressFamilyDomain represents address as Domain
	AddressFamilyDomain = AddressFamily(2)
)

// IsIPv4 returns true if current AddressFamily is IPv4.
func (af AddressFamily) IsIPv4() bool {
	return af == AddressFamilyIPv4
}

// IsIPv6 returns true if current AddressFamily is IPv6.
func (af AddressFamily) IsIPv6() bool {
	return af == AddressFamilyIPv6
}

// IsIP returns true if current AddressFamily is IPv6 or IPv4.
func (af AddressFamily) IsIP() bool {
	return af == AddressFamilyIPv4 || af == AddressFamilyIPv6
}

// IsDomain returns true if current AddressFamily is Domain.
func (af AddressFamily) IsDomain() bool {
	return af == AddressFamilyDomain
}

// Address represents a network address to be communicated with. It may be an IP address or domain
// address, not both. This interface doesn't resolve IP address for a given domain.
type Address interface {
	IP() net.IP     // IP of this Address
	Domain() string // Domain of this Address
	Family() AddressFamily

	String() string // String representation of this Address
}

func isAlphaNum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// ParseAddress parses a string into an Address. The return value will be an IPAddress when
// the string is in the form of IPv4 or IPv6 address, or a DomainAddress otherwise.
func ParseAddress(addr string) Address {
	// Handle IPv6 address in form as "[2001:4860:0:2001::68]"
	lenAddr := len(addr)
	if lenAddr > 0 && addr[0] == '[' && addr[lenAddr-1] == ']' {
		addr = addr[1 : lenAddr-1]
		lenAddr -= 2
	}

	if lenAddr > 0 && (!isAlphaNum(addr[0]) || !isAlphaNum(addr[len(addr)-1])) {
		addr = strings.TrimSpace(addr)
	}
	hasHexLetter := false
	hasColon := false
addressScan:
	for index := range len(addr) {
		value := addr[index]
		switch {
		case value == ':':
			hasColon = true
			break addressScan
		case (value >= '0' && value <= '9') || value == '.':
		case (value >= 'a' && value <= 'f') || (value >= 'A' && value <= 'F'):
			hasHexLetter = true
		default:
			return DomainAddress(addr)
		}
	}
	if hasHexLetter && !hasColon {
		return DomainAddress(addr)
	}

	ip, err := netip.ParseAddr(addr)
	if err == nil && ip.Zone() == "" {
		ip = ip.Unmap()
		if ip.Is4() {
			return IPv4Address(ip.As4())
		}
		return IPv6Address(ip.As16())
	}
	return DomainAddress(addr)
}

var bytes0 = []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0}

// IPAddress creates an Address with given IP.
func IPAddress(ip []byte) Address {
	switch len(ip) {
	case net.IPv4len:
		return IPv4Address([4]byte{ip[0], ip[1], ip[2], ip[3]})
	case net.IPv6len:
		if bytes.Equal(ip[:10], bytes0) && ip[10] == 0xff && ip[11] == 0xff {
			return IPAddress(ip[12:16])
		}
		return IPv6Address([16]byte{
			ip[0], ip[1], ip[2], ip[3],
			ip[4], ip[5], ip[6], ip[7],
			ip[8], ip[9], ip[10], ip[11],
			ip[12], ip[13], ip[14], ip[15],
		})
	default:
		errors.LogError(context.Background(), "invalid IP format: ", ip)
		return nil
	}
}

// IPv4Address creates an IPv4 address without converting through a byte slice.
func IPv4Address(ip [4]byte) Address {
	return ipv4Address(ip)
}

func isIPv4MappedIPv6(ip [16]byte) bool {
	return ip[0]|ip[1]|ip[2]|ip[3]|ip[4]|ip[5]|ip[6]|ip[7]|ip[8]|ip[9] == 0 &&
		ip[10] == 0xff && ip[11] == 0xff
}

// IPv6Address creates an IPv6 address without converting through a byte slice.
// IPv4-mapped IPv6 addresses are normalized to IPv4, matching IPAddress.
func IPv6Address(ip [16]byte) Address {
	if isIPv4MappedIPv6(ip) {
		return ipv4Address{ip[12], ip[13], ip[14], ip[15]}
	}
	return ipv6Address(ip)
}

// AddressToNetIPAddr returns an allocation-free value representation for the
// built-in IP address types.
func AddressToNetIPAddr(address Address) (netip.Addr, bool) {
	switch address := address.(type) {
	case ipv4Address:
		return netip.AddrFrom4([4]byte(address)), true
	case ipv6Address:
		return netip.AddrFrom16([16]byte(address)).Unmap(), true
	default:
		if provider, ok := address.(interface{ NetIPAddr() netip.Addr }); ok {
			ip := provider.NetIPAddr()
			if !ip.IsValid() {
				return netip.Addr{}, false
			}
			return ip.Unmap(), true
		}
		return netip.Addr{}, false
	}
}

// AddressEqual reports whether a and b are the same address, whatever types
// hold them. Packet buffers keep UDP addresses in their own types, which never
// compare equal with == to the values this package creates.
func AddressEqual(a, b Address) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if a.Family() != b.Family() {
		return false
	}
	if a.Family().IsDomain() {
		return a.Domain() == b.Domain()
	}
	if ipA, ok := AddressToNetIPAddr(a); ok {
		if ipB, ok := AddressToNetIPAddr(b); ok {
			return ipA == ipB
		}
	}
	return a.IP().Equal(b.IP())
}

// OwnedAddress returns an address equal to a that shares no memory with it.
// Packet buffers keep UDP addresses in pooled storage that the next packet
// reuses; a copy that outlives the packet needs its own. The values this
// package creates own their memory and are returned as they are.
func OwnedAddress(a Address) Address {
	switch a.(type) {
	case nil, ipv4Address, ipv6Address, domainAddress:
		return a
	}
	if a.Family().IsDomain() {
		return DomainAddress(strings.Clone(a.Domain()))
	}
	return IPAddress(a.IP())
}

// DomainAddress creates an Address with given domain.
// This is an internal function that forcibly converts a string to domain.
// It's mainly used in test files and mux.
// Unless you have a specific reason, use net.ParseAddress instead,
// as this function does not check whether the input is an IP address.
// Otherwise, you will get strange results like domain: 1.1.1.1
func DomainAddress(domain string) Address {
	return domainAddress(domain)
}

type ipv4Address [4]byte

func (a ipv4Address) IP() net.IP {
	return net.IP(a[:])
}

func (ipv4Address) Domain() string {
	panic("Calling Domain() on an IPv4Address.")
}

func (ipv4Address) Family() AddressFamily {
	return AddressFamilyIPv4
}

func (a ipv4Address) String() string {
	return a.IP().String()
}

type ipv6Address [16]byte

func (a ipv6Address) IP() net.IP {
	return net.IP(a[:])
}

func (ipv6Address) Domain() string {
	panic("Calling Domain() on an IPv6Address.")
}

func (ipv6Address) Family() AddressFamily {
	return AddressFamilyIPv6
}

func (a ipv6Address) String() string {
	return "[" + a.IP().String() + "]"
}

type domainAddress string

func (domainAddress) IP() net.IP {
	panic("Calling IP() on a DomainAddress.")
}

func (a domainAddress) Domain() string {
	return string(a)
}

func (domainAddress) Family() AddressFamily {
	return AddressFamilyDomain
}

func (a domainAddress) String() string {
	return a.Domain()
}

// AsAddress translates IPOrDomain to Address.
func (d *IPOrDomain) AsAddress() Address {
	if d == nil {
		return nil
	}
	switch addr := d.Address.(type) {
	case *IPOrDomain_Ip:
		return IPAddress(addr.Ip)
	case *IPOrDomain_Domain:
		return DomainAddress(addr.Domain)
	}
	panic("Common|Net: Invalid address.")
}

// NewIPOrDomain translates Address to IPOrDomain
func NewIPOrDomain(addr Address) *IPOrDomain {
	switch addr.Family() {
	case AddressFamilyDomain:
		return &IPOrDomain{
			Address: &IPOrDomain_Domain{
				Domain: addr.Domain(),
			},
		}
	case AddressFamilyIPv4, AddressFamilyIPv6:
		return &IPOrDomain{
			Address: &IPOrDomain_Ip{
				Ip: addr.IP(),
			},
		}
	default:
		panic("Unknown Address type.")
	}
}
