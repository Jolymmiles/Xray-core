package xdns

import (
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestReadDeadlineWakesBlockedPacketRead(t *testing.T) {
	for _, side := range []string{"client", "server"} {
		t.Run(side, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ch := make(chan packet, 1)
				done := make(chan struct{})
				var c net.PacketConn
				if side == "client" {
					c = &xdnsClient{readCh: ch, closeCh: done}
				} else {
					c = &xdnsServer{readCh: ch, closeCh: done, PacketConn: newBlockingPacketConn()}
				}
				defer close(ch)
				defer c.Close()
				read := func() error {
					var p [8]byte
					n, _, err := c.ReadFrom(p[:])
					if err == nil && string(p[:n]) != "abc" {
						t.Errorf("unexpected packet %q", p[:n])
					}
					return err
				}
				result := make(chan error, 1)
				start := func() {
					t.Helper()
					go func() { result <- read() }()
					synctest.Wait()
					select {
					case err := <-result:
						t.Fatalf("read returned before deadline or close: %v", err)
					default:
					}
				}
				expect := func(want error) {
					t.Helper()
					select {
					case err := <-result:
						if err != want {
							t.Fatalf("got %v want %v", err, want)
						}
					case <-time.After(2 * time.Second):
						t.Fatal("read stuck")
					}
				}
				set := func(at time.Time) {
					t.Helper()
					if err := c.SetReadDeadline(at); err != nil {
						t.Fatal(err)
					}
				}
				start()
				set(time.Now().Add(10 * time.Second))
				set(time.Time{})
				set(time.Now().Add(time.Second))
				expect(os.ErrDeadlineExceeded)
				// An expired deadline takes precedence without consuming the packet.
				// With both ready a select picks either, so only repeated reads
				// catch a reader that lets the packet win: each would take it with
				// even odds, and all 64 miss it 1 time in 2^64.
				p := make([]byte, 4096)
				copy(p, "abc")
				ch <- packet{p: p[:3]}
				for i := range 64 {
					if err := read(); err != os.ErrDeadlineExceeded {
						t.Fatalf("expired read %d returned %v", i+1, err)
					}
				}
				if len(ch) != 1 {
					t.Fatal("an expired read consumed the queued packet")
				}
				set(time.Time{})
				go func() { result <- read() }()
				expect(nil)
				start()
				if err := c.Close(); err != nil {
					t.Fatal(err)
				}
				expect(io.ErrClosedPipe)
			})
		})
	}
}
