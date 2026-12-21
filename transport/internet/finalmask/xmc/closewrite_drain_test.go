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
	mu              sync.Mutex
	wire            bytes.Buffer
	fin             int
	writesAfterFIN  int
	deadlineApplied bool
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

func (c *halfCloseRecorder) SetWriteDeadline(time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadlineApplied = true
	return nil
}

// After login the mask queues proxy data for the next game tick. REALITY
// writes its last record and then half-closes: the FIN follows the queued
// bytes, and no tick, keep-alive or padding goes out after it
// (docs/FORK.md). Forwarding CloseWrite alone sent the FIN first.
func TestCloseWriteSendsTheQueuedDataBeforeTheFIN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		carrier := &halfCloseRecorder{fin: -1}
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
	fins int
}

func (*failingCarrier) Write([]byte) (int, error)        { return 0, errCarrierWrite }
func (*failingCarrier) SetWriteDeadline(time.Time) error { return nil }
func (c *failingCarrier) CloseWrite() error              { c.fins++; return nil }

// A tick that failed to write lost the data it took from the queue: the
// half-close reports that failure, as a failed drain does, instead of
// success (docs/FORK.md).
func TestCloseWriteReportsAFailedTick(t *testing.T) {
	for _, failedTick := range []bool{false, true} {
		name := "drain"
		if failedTick {
			name = "tick"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				carrier := new(failingCarrier)
				stream := newTickStream(nil, carrier, false, latestProtocolVersion.configuration, DefaultDataChannel, DefaultPaddingChannel)
				defer stream.Stop()
				conn := &serverConn{c: carrier, state: serverStateProxy, writer: stream, packet: stream}
				if n, err := conn.Write([]byte("reply")); n != 5 || err != nil {
					t.Fatalf("Write() = %d, %v", n, err)
				}
				if failedTick {
					<-stream.done // the tick failed and stopped the stream
				}
				if err := conn.CloseWrite(); !errors.Is(err, errCarrierWrite) {
					t.Fatalf("CloseWrite() = %v after a failed write of accepted data, want the carrier's error", err)
				}
			})
		})
	}
}
