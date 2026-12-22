package xmc

import (
	"bytes"
	"errors"
	stdnet "net"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// halfCloseRecorder records what was written and where the FIN fell.
type halfCloseRecorder struct {
	stdnet.Conn
	mu             sync.Mutex
	wire           bytes.Buffer
	fin            int
	writesAfterFIN int
	// deadlineAt is how many bytes were written when the last non-zero
	// write deadline was set, -1 before one.
	deadlineAt int
}

func (c *halfCloseRecorder) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fin >= 0 {
		c.writesAfterFIN++
		return 0, stdnet.ErrClosed
	}
	return c.wire.Write(p)
}

func (c *halfCloseRecorder) CloseWrite() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fin = c.wire.Len()
	return nil
}

func (c *halfCloseRecorder) SetWriteDeadline(deadline time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !deadline.IsZero() {
		c.deadlineAt = c.wire.Len()
	}
	return nil
}

// After login the mask queues proxy data for the next game tick. REALITY
// writes its last record and then half-closes: the FIN follows the queued
// bytes, and no tick, keep-alive or padding goes out after it
// (docs/FORK.md). Forwarding CloseWrite alone sent the FIN first.
func TestCloseWriteSendsTheQueuedDataBeforeTheFIN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		carrier := &halfCloseRecorder{fin: -1, deadlineAt: -1}
		stream := newTickStream(nil, carrier, false, latestProtocolVersion.configuration, DefaultDataChannel, DefaultPaddingChannel)
		defer stream.Stop()
		conn := &serverConn{c: carrier, state: serverStateProxy, writer: stream, packet: stream}
		reply := []byte("the last record")
		if n, err := conn.Write(reply); n != len(reply) || err != nil {
			t.Fatalf("Write() = %d, %v", n, err)
		}
		if err := conn.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * tickInterval)
		synctest.Wait()
		carrier.mu.Lock()
		defer carrier.mu.Unlock()
		if carrier.fin < 0 || !bytes.Contains(carrier.wire.Bytes()[:carrier.fin], reply) {
			t.Fatalf("%d bytes before the FIN, want the queued reply in them", carrier.fin)
		}
		// The drain holds the write lock: a write deadline set before it
		// bounds it on a peer that stopped reading.
		if carrier.deadlineAt < 0 || !bytes.Contains(carrier.wire.Bytes()[carrier.deadlineAt:carrier.fin], reply) {
			t.Fatalf("write deadline set at byte %d, want one before the queued reply", carrier.deadlineAt)
		}
		if carrier.writesAfterFIN != 0 {
			t.Fatalf("%d writes after the FIN, want none", carrier.writesAfterFIN)
		}
		if _, err := conn.Write(reply); err == nil {
			t.Fatal("Write after CloseWrite succeeded, want an error")
		}
	})
}

var errCarrierWrite = errors.New("carrier write failed")

// failingCarrier refuses every write.
type failingCarrier struct {
	stdnet.Conn
}

func (*failingCarrier) Write([]byte) (int, error)        { return 0, errCarrierWrite }
func (*failingCarrier) SetWriteDeadline(time.Time) error { return nil }
func (*failingCarrier) CloseWrite() error                { return nil }

// A half-close whose write of the queued data fails reports that failure
// instead of success.
func TestCloseWriteReportsAFailedDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		carrier := new(failingCarrier)
		stream := newTickStream(nil, carrier, false, latestProtocolVersion.configuration, DefaultDataChannel, DefaultPaddingChannel)
		defer stream.Stop()
		conn := &serverConn{c: carrier, state: serverStateProxy, writer: stream, packet: stream}
		if n, err := conn.Write([]byte("reply")); n != 5 || err != nil {
			t.Fatalf("Write() = %d, %v", n, err)
		}
		if err := conn.CloseWrite(); !errors.Is(err, errCarrierWrite) {
			t.Fatalf("CloseWrite() = %v after a failed write of the queued data, want the carrier's error", err)
		}
	})
}
