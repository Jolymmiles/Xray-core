package salamander

import (
	"context"
	stdnet "net"
	"syscall"
	"testing"

	"github.com/xtls/xray-core/transport/internet"
)

// QUIC enlarges the socket's buffers and forbids fragmentation only on a conn
// that lets it reach the socket. Where packets may need fragments, or another
// mask changes what this one sees, it must not.
func TestMasksThatKeepTheUDPSocket(t *testing.T) {
	salamander := &Config{Password: "password"}
	gecko := func(size int32) *GeckoConfig {
		return &GeckoConfig{Password: "password", MinPacketSize: size / 2, MaxPacketSize: size}
	}
	for _, tt := range []struct {
		name  string
		masks []internet.UDPMask
		want  bool
	}{
		{"none", nil, false}, // the socket itself
		{"salamander", []internet.UDPMask{salamander}, true},
		{"gecko", []internet.UDPMask{gecko(0)}, true},
		{"gecko of 1232", []internet.UDPMask{gecko(1232)}, true},
		{"gecko of 1233", []internet.UDPMask{gecko(1233)}, false},
		{"salamander over gecko", []internet.UDPMask{salamander, gecko(0)}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conn, reached, err := internet.NewFinalMask(nil, tt.masks, nil).ListenUDPForQUIC(context.Background(), &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if reached != tt.want {
				t.Fatalf("reached: %v, want %v", reached, tt.want)
			}
			if len(tt.masks) == 0 {
				return
			}
			if _, ok := conn.(syscall.Conn); ok != tt.want {
				t.Errorf("SyscallConn: %v, want %v", ok, tt.want)
			}
			if c, ok := conn.(interface{ SetReadBuffer(int) error }); ok != tt.want || ok && c.SetReadBuffer(1<<16) != nil {
				t.Errorf("SetReadBuffer: %v, want %v", ok, tt.want)
			}
			if c, ok := conn.(interface{ SetWriteBuffer(int) error }); ok != tt.want || ok && c.SetWriteBuffer(1<<16) != nil {
				t.Errorf("SetWriteBuffer: %v, want %v", ok, tt.want)
			}
		})
	}
}
