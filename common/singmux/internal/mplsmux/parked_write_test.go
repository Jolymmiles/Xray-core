// SPDX-License-Identifier: MPL-2.0

package mplsmux

import (
	"errors"
	"io"
	"runtime"
	"testing"
	"time"
)

// result runs an operation and fails the test when it does not return.
func result(t *testing.T, name string, operation func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- operation() }()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		t.Fatalf("%s did not return while another write was parked", name)
		return nil
	}
}

// parkWrite starts a write on a stream of a session whose write queue is full
// and returns once it waits for a queue slot.
func parkWrite(t *testing.T, server *Session, stream *Stream, payload string) <-chan error {
	t.Helper()
	written := make(chan error, 1)
	go func() {
		_, err := stream.Write([]byte(payload))
		written <- err
	}()
	for deadline := time.Now().Add(2 * time.Second); server.submitMu.TryLock(); {
		server.submitMu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("the write did not wait for a queue slot")
		}
		runtime.Gosched()
	}
	return written
}

// A write that waits for a slot of the full write queue, as every stream of
// a slow downlink has one, holds up no other operation: an abort returns at
// once, and a write or a close ends at its own deadline. They used to wait
// for the lock the parked write held, for as long as the peer did not read:
// the reader and the server's accept loop stopped with the first abort.
func TestParkedWriteHoldsUpNoOtherOperation(t *testing.T) {
	expire := func(t *testing.T, stream *Stream, after time.Duration) {
		t.Helper()
		if err := stream.SetWriteDeadline(time.Now().Add(after)); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct {
		name       string
		operation  func(t *testing.T, victim *Stream) error
		want       error
		closeFrame bool
	}{
		{"Abort", func(_ *testing.T, victim *Stream) error { return victim.Abort() }, nil, true},
		{"Close past the deadline", func(t *testing.T, victim *Stream) error {
			expire(t, victim, -time.Second)
			return victim.Close()
		}, nil, true},
		{"Close with a deadline", func(t *testing.T, victim *Stream) error {
			expire(t, victim, 50*time.Millisecond)
			return victim.Close()
		}, nil, true},
		{"Write with a deadline", func(t *testing.T, victim *Stream) error {
			expire(t, victim, 50*time.Millisecond)
			_, err := victim.Write([]byte("x"))
			return err
		}, ErrTimeout, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, peer, gated, sibling, victim := blockedServer(t)
			written := parkWrite(t, server, sibling, "reply")
			if err := result(t, test.name, func() error { return test.operation(t, victim) }); !errors.Is(err, test.want) {
				t.Fatalf("%s = %v, want %v", test.name, err, test.want)
			}
			if server.IsClosed() {
				t.Fatalf("%s ended the session: %v", test.name, server.terminalError())
			}
			close(gated.release)
			if test.closeFrame {
				peer.waitFrame(frameClose, victim.ID())
			}
			if err := result(t, "the parked write", func() error { return <-written }); err != nil {
				t.Fatalf("the parked write = %v after the queue drained, want nil", err)
			}
		})
	}
}

// Close ends a write of its stream that waits for the carrier, as net.Conn
// requires, and does not wait for the carrier itself then. It used to wait
// for that write, so a server stream whose dispatch had ended lived until the
// peer read the carrier again.
func TestCloseEndsAParkedWrite(t *testing.T) {
	for _, queued := range []bool{false, true} {
		name := "waiting for a queue slot"
		if queued {
			name = "waiting for the carrier write"
		}
		t.Run(name, func(t *testing.T) {
			var server *Session
			var peer *rawPeer
			var gated *gatedWriteConn
			var sibling, victim *Stream
			var written <-chan error
			if queued {
				server, peer, gated, sibling, victim = serverWithTwoStreams(t)
			} else {
				server, peer, gated, sibling, victim = blockedServer(t)
			}
			peer.write(frameData, victim.ID(), []byte("unread"))
			// On net.Pipe this write returns only after the read loop queued
			// the data.
			peer.write(frameKeepalive, 0, nil)
			if queued {
				gated.hold.Store(true)
				ended := make(chan error, 1)
				go func() {
					_, err := victim.Write([]byte("reply"))
					ended <- err
				}()
				select {
				case <-gated.entered:
				case <-time.After(2 * time.Second):
					t.Fatal("the reply did not reach the carrier")
				}
				written = ended
			} else {
				written = parkWrite(t, server, victim, "reply")
			}
			// Close stops at the unread data it returns to the session, after
			// it woke the write: the write is gone when Close goes on, and
			// Close must still know that the carrier held it.
			closed := make(chan error, 1)
			err := func() error {
				server.receiveMu.Lock()
				defer server.receiveMu.Unlock()
				go func() { closed <- victim.Close() }()
				return result(t, "the parked write", func() error { return <-written })
			}()
			if !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("the write Close ended = %v, want io.ErrClosedPipe", err)
			}
			if err := result(t, "Close", func() error { return <-closed }); err != nil {
				t.Fatalf("Close = %v, want nil", err)
			}
			if server.IsClosed() {
				t.Fatalf("Close ended the session: %v", server.terminalError())
			}
			close(gated.release)
			peer.waitFrame(frameClose, victim.ID())
			// The writer still serves the other stream.
			if err := result(t, "a sibling's write", func() error {
				_, err := sibling.Write([]byte("sibling"))
				return err
			}); err != nil {
				t.Fatal(err)
			}
			peer.waitFrame(frameData, sibling.ID())
		})
	}
}

// Close also ends a directional close that waits for the carrier.
func TestCloseEndsAParkedCloseWrite(t *testing.T) {
	server, peer, gated, _, victim := blockedServer(t)
	server.config.LogicalHalfClose = true
	halfClosed := make(chan error, 1)
	go func() { halfClosed <- victim.CloseWrite() }()
	for deadline := time.Now().Add(2 * time.Second); server.submitMu.TryLock(); {
		server.submitMu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("CloseWrite did not wait for a queue slot")
		}
		runtime.Gosched()
	}
	if err := result(t, "Close", victim.Close); err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}
	if err := result(t, "CloseWrite", func() error { return <-halfClosed }); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("the CloseWrite that Close ended = %v, want io.ErrClosedPipe", err)
	}
	close(gated.release)
	peer.waitFrame(frameClose, victim.ID())
}

// An expired accept deadline fails an accept also while a stream waits, as
// the other deadlines do.
func TestExpiredAcceptDeadlineFailsAnAcceptWithAWaitingStream(t *testing.T) {
	client, server := testSessionPair(t, nil)
	for range 2 {
		if _, err := client.OpenStream(); err != nil {
			t.Fatal(err)
		}
	}
	// The read loop handles frames in order: once the second stream is there,
	// both were queued.
	if _, err := server.AcceptStream(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Second); len(server.accepts) == 0; runtime.Gosched() {
		if time.Now().After(deadline) {
			t.Fatal("the second stream did not arrive")
		}
	}
	if err := server.SetDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	for attempt := range 20 {
		if stream, err := server.AcceptStream(); !errors.Is(err, ErrTimeout) {
			t.Fatalf("accept %d past the deadline = (%v, %v), want ErrTimeout", attempt+1, stream, err)
		}
	}
	if err := server.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := server.AcceptStream(); err != nil {
		t.Fatalf("accept after clearing the deadline = %v, want the waiting stream", err)
	}
}
