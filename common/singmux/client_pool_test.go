package singmux

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	X "github.com/xtls/xray-core/common/net"
)

// hangingDialer dials no carrier until release is closed or the dial's
// context ends; entered is closed when the first dial starts.
type hangingDialer struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (d *hangingDialer) DialContext(ctx context.Context, _ X.Destination) (net.Conn, error) {
	d.once.Do(func() { close(d.entered) })
	select {
	case <-d.release:
	case <-ctx.Done():
	}
	return nil, errors.New("the test released the dial")
}

// A carrier dial, its TLS or REALITY handshake included, may take seconds
// while a censor throttles new handshakes. Another open waits for it only as
// long as its own context allows, and closing the client does not wait for
// it at all (SMB-5).
func TestClientOpenDoesNotWaitPastItsContextForAnotherDial(t *testing.T) {
	dialer := &hangingDialer{entered: make(chan struct{}), release: make(chan struct{})}
	client, err := NewClient(Options{Dialer: dialer, Protocol: "smux"})
	if err != nil {
		t.Fatal(err)
	}
	var released sync.Once
	release := func() { released.Do(func() { close(dialer.release) }) }
	first := make(chan error, 1)
	t.Cleanup(func() {
		release()
		<-first
		_ = client.Close()
	})
	go func() {
		_, err := client.openStream(context.Background())
		first <- err
	}()
	<-dialer.entered

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	second := make(chan error, 1)
	go func() {
		_, err := client.openStream(ctx)
		second <- err
	}()
	select {
	case err := <-second:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("second open: %v, want its context's deadline", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("an open with a 100 ms context was still waiting 5 s later behind another open's carrier dial")
	}

	closed := make(chan error, 1)
	go func() { closed <- client.Close() }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close was still waiting 5 s later behind a carrier dial")
	}
}
