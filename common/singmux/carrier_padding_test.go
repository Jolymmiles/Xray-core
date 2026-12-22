package singmux

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	X "github.com/xtls/xray-core/common/net"
)

// paddingRecordingDialer dials carriers whose server end reads the carrier
// request, records the length of its padding and closes.
type paddingRecordingDialer struct {
	mu      sync.Mutex
	lengths []int
	peers   sync.WaitGroup
}

func (d *paddingRecordingDialer) DialContext(context.Context, X.Destination) (net.Conn, error) {
	clientConn, serverConn := net.Pipe()
	d.peers.Add(1)
	go func() {
		defer d.peers.Done()
		defer serverConn.Close()
		_ = serverConn.SetDeadline(time.Now().Add(5 * time.Second))
		request, err := readCarrierRequest(serverConn)
		if err != nil {
			return
		}
		d.mu.Lock()
		d.lengths = append(d.lengths, len(request.Padding))
		d.mu.Unlock()
	}()
	return clientConn, nil
}

// With padding on, the carrier request is the first record of the carrier
// inside TLS or REALITY. Constant padding would give every carrier the same
// first record length; its length is drawn as the frame padding's is, from
// 256 through 767 (SMB-10).
func TestCarrierRequestPaddingLengthIsRandom(t *testing.T) {
	for _, logicalHalfClose := range []string{"off", "require"} {
		dialer := &paddingRecordingDialer{}
		client, err := NewClient(Options{Dialer: dialer, Protocol: "smux", Padding: true, LogicalHalfClose: logicalHalfClose})
		if err != nil {
			t.Fatal(err)
		}
		client.carrierHandshakeTimeout = 5 * time.Second
		for range 32 {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			session, err := client.createSession(ctx)
			cancel()
			if err == nil {
				_ = session.Close()
			}
		}
		_ = client.Close()
		dialer.peers.Wait()

		distinct := map[int]bool{}
		for _, length := range dialer.lengths {
			if length < 256 || length > 767 {
				t.Fatalf("logicalHalfClose %s: carrier padding of %d bytes, want 256 through 767", logicalHalfClose, length)
			}
			distinct[length] = true
		}
		if len(dialer.lengths) != 32 || len(distinct) < 16 {
			t.Fatalf("logicalHalfClose %s: %d carrier requests with %d distinct padding lengths %v, want 32 with at least 16", logicalHalfClose, len(dialer.lengths), len(distinct), dialer.lengths)
		}
	}
}
