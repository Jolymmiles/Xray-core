//go:build unix

package net_test

import (
	stdnet "net"
	"os"
	"syscall"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

// A read marks a datagram it cut short with MSG_TRUNC among its flags.
func TestIsTruncated(t *testing.T) {
	for _, c := range []struct {
		flags int
		want  bool
	}{
		{unix.MSG_TRUNC, true},
		{unix.MSG_TRUNC | unix.MSG_CTRUNC, true},
		{unix.MSG_CTRUNC, false},
		{0, false},
	} {
		if got := net.IsTruncated(c.flags); got != c.want {
			t.Errorf("IsTruncated(%#x) = %v, want %v", c.flags, got, c.want)
		}
	}
}

// The kernel and Go refuse these destinations; the socket goes on.
func TestIsUndeliverable(t *testing.T) {
	conn, err := stdnet.ListenUDP("udp4", &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for name, addr := range map[string]*stdnet.UDPAddr{
		"port 0":               {IP: stdnet.IPv4(127, 0, 0, 1)},
		"the other family":     {IP: stdnet.ParseIP("2001:db8::1"), Port: 9},
		"beyond the interface": {IP: stdnet.IPv4(192, 0, 2, 1), Port: 9}, // from a loopback address
	} {
		if _, err := conn.WriteTo([]byte("x"), addr); err == nil || !net.IsUndeliverable(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, errno := range []syscall.Errno{unix.ENETUNREACH, unix.EHOSTUNREACH, unix.EADDRNOTAVAIL, unix.EINVAL, unix.EACCES, unix.EPERM} {
		if err := (&stdnet.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendto", errno)}); !net.IsUndeliverable(err) {
			t.Error(err)
		}
	}
	for _, err := range []error{nil, stdnet.ErrClosed, unix.EIO, unix.EMSGSIZE, unix.ECONNREFUSED, unix.EBADF, unix.ENOBUFS} {
		if net.IsUndeliverable(err) {
			t.Error(err)
		}
	}
}
