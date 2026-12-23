package singmux

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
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

// gatedDialer dials a working carrier once release is closed; its server end
// reads until the carrier closes and then closes peerDone.
type gatedDialer struct {
	entered  chan struct{}
	release  chan struct{}
	peerDone chan struct{}
}

func (d *gatedDialer) DialContext(ctx context.Context, _ X.Destination) (net.Conn, error) {
	close(d.entered)
	select {
	case <-d.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	clientConn, serverConn := net.Pipe()
	go func() {
		defer close(d.peerDone)
		_, _ = io.Copy(io.Discard, serverConn)
		_ = serverConn.Close()
	}()
	return clientConn, nil
}

// Close does not wait for a carrier dial. A carrier whose dial ends after
// Close is closed by the open that dialed it, which fails with
// net.ErrClosed, instead of joining a pool that nothing closes again.
func TestClientClosesACarrierDialedAfterClose(t *testing.T) {
	dialer := &gatedDialer{entered: make(chan struct{}), release: make(chan struct{}), peerDone: make(chan struct{})}
	client, err := NewClient(Options{Dialer: dialer, Protocol: "smux"})
	if err != nil {
		t.Fatal(err)
	}
	opened := make(chan error, 1)
	go func() {
		stream, err := client.openStream(context.Background())
		if stream != nil {
			_ = stream.Close()
		}
		opened <- err
	}()
	select {
	case <-dialer.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no carrier dial started within 5 s")
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	close(dialer.release)
	select {
	case err := <-opened:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("the open that dialed: %v, want net.ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the open that dialed did not return within 5 s of its dial")
	}
	select {
	case <-dialer.peerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the carrier dialed after Close was not closed within 5 s")
	}
}

// Close ends the opens that wait for another open's carrier dial: they fail
// with net.ErrClosed at once, however long that dial still takes.
func TestClientCloseReleasesAnOpenThatWaitsForADial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dialer := &gatedDialer{entered: make(chan struct{}), release: make(chan struct{}), peerDone: make(chan struct{})}
		client, err := NewClient(Options{Dialer: dialer, Protocol: "smux"})
		if err != nil {
			t.Fatal(err)
		}
		open := func() <-chan error {
			opened := make(chan error, 1)
			go func() {
				_, err := client.openStream(context.Background())
				opened <- err
			}()
			// Every goroutine of the bubble is blocked: the first open in
			// its dial, a later one behind it.
			synctest.Wait()
			return opened
		}
		dialed := open()
		waiting := open()
		if err := client.Close(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		select {
		case err := <-waiting:
			if !errors.Is(err, net.ErrClosed) {
				t.Errorf("the waiting open: %v, want net.ErrClosed", err)
			}
		default:
			t.Error("the waiting open is still blocked behind the dial after Close")
		}
		close(dialer.release)
		if err := <-dialed; !errors.Is(err, net.ErrClosed) {
			t.Errorf("the open that dialed: %v, want net.ErrClosed", err)
		}
		<-dialer.peerDone
	})
}
