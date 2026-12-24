//go:build windows

package net

import (
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/windows"
)

// IsMessageTooLong reports whether err is the error with which a UDP socket
// refuses a datagram as too long for it. Windows reports WSAEMSGSIZE, which Go
// does not map to syscall.EMSGSIZE, and fails with it a read that cut a
// datagram short as well. syscall.EMSGSIZE counts too.
func IsMessageTooLong(err error) bool {
	return errors.Is(err, windows.WSAEMSGSIZE) || errors.Is(err, syscall.EMSGSIZE)
}

// IsTruncated reports whether the flags of a read of a UDP socket, as
// ReadMsgUDP returns them, mark a datagram that the read cut short because it
// was longer than the buffer (MSG_TRUNC). Windows fails such a read with
// WSAEMSGSIZE as well.
func IsTruncated(flags int) bool {
	return flags&windows.MSG_TRUNC != 0
}

// IsUndeliverable reports whether err is the error with which a UDP socket
// refuses the destination of one datagram: no route or neighbour, no address of
// its family, port 0, or a local firewall's or route's refusal. It
// says nothing about the socket's other destinations.
func IsUndeliverable(err error) bool {
	var addrErr *net.AddrError // Go's own, for an address of the other family
	return errors.As(err, &addrErr) ||
		errors.Is(err, windows.WSAENETUNREACH) || errors.Is(err, windows.WSAEHOSTUNREACH) || errors.Is(err, windows.WSAEADDRNOTAVAIL) ||
		errors.Is(err, windows.WSAEINVAL) || errors.Is(err, windows.WSAEACCES)
}
