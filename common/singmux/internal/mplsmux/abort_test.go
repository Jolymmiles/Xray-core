// SPDX-License-Identifier: MPL-2.0

package mplsmux

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gatedWriteConn passes writes through until hold is set; the first write
// after that signals entered and waits for release.
type gatedWriteConn struct {
	net.Conn
	hold      atomic.Bool
	entered   chan struct{}
	release   chan struct{}
	enterOnce sync.Once
}

func newGatedWriteConn(connection net.Conn) *gatedWriteConn {
	return &gatedWriteConn{Conn: connection, entered: make(chan struct{}), release: make(chan struct{})}
}

func (c *gatedWriteConn) Write(payload []byte) (int, error) {
	if c.hold.Load() {
		c.enterOnce.Do(func() { close(c.entered) })
		<-c.release
	}
	return c.Conn.Write(payload)
}

type rawPeer struct {
	t      *testing.T
	conn   net.Conn
	frames chan frameHeader
}

// newRawPeer reads every frame the session writes, so that its carrier
// writes complete, and reports each header on frames.
func newRawPeer(t *testing.T, connection net.Conn) *rawPeer {
	peer := &rawPeer{t: t, conn: connection, frames: make(chan frameHeader, 4096)}
	go func() {
		var header [frameHeaderSize]byte
		for {
			if _, err := io.ReadFull(connection, header[:]); err != nil {
				close(peer.frames)
				return
			}
			decoded, err := decodeFrameHeader(&header)
			if err != nil {
				close(peer.frames)
				return
			}
			if _, err := io.CopyN(io.Discard, connection, int64(decoded.length)); err != nil {
				close(peer.frames)
				return
			}
			peer.frames <- decoded
		}
	}()
	return peer
}

func (p *rawPeer) write(command frameCommand, streamID uint32, payload []byte) {
	p.t.Helper()
	var header [frameHeaderSize]byte
	encodeFrameHeader(&header, command, streamID, len(payload))
	_ = p.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := p.conn.Write(append(header[:], payload...)); err != nil {
		p.t.Fatal(err)
	}
}

// waitFrame returns once the session wrote a frame with this command and
// stream ID.
func (p *rawPeer) waitFrame(command frameCommand, streamID uint32) {
	p.t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case header, ok := <-p.frames:
			if !ok {
				p.t.Fatalf("carrier ended before frame %d for stream %d", command, streamID)
			}
			if header.command == command && header.streamID == streamID {
				return
			}
		case <-deadline:
			p.t.Fatalf("no frame %d for stream %d", command, streamID)
		}
	}
}

// serverWithTwoStreams returns a server session with the peer's streams 3 and
// 5 accepted.
func serverWithTwoStreams(t *testing.T) (*Session, *rawPeer, *gatedWriteConn, *Stream, *Stream) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	gated := newGatedWriteConn(serverConn)
	config := DefaultConfig()
	config.KeepAliveDisabled = true
	server, err := Server(gated, config)
	if err != nil {
		t.Fatal(err)
	}
	peer := newRawPeer(t, clientConn)
	t.Cleanup(func() {
		select {
		case <-gated.release:
		default:
			close(gated.release)
		}
		_ = server.Close()
		_ = clientConn.Close()
	})
	peer.write(frameOpen, 3, nil)
	peer.write(frameOpen, 5, nil)
	sibling, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	victim, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	return server, peer, gated, sibling, victim
}

// blockedServer is serverWithTwoStreams with its carrier writer parked in a
// write and its write queue full.
func blockedServer(t *testing.T) (*Session, *rawPeer, *gatedWriteConn, *Stream, *Stream) {
	t.Helper()
	server, peer, gated, sibling, victim := serverWithTwoStreams(t)
	gated.hold.Store(true)
	if !server.trySubmitControl(frameKeepalive, 0) {
		t.Fatal("the first control frame did not fit in an empty write queue")
	}
	select {
	case <-gated.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the carrier writer did not park")
	}
	for server.trySubmitControl(frameKeepalive, 0) {
	}
	if len(server.writeQueue) != writeBacklog {
		t.Fatalf("write queue holds %d frames, want %d", len(server.writeQueue), writeBacklog)
	}
	return server, peer, gated, sibling, victim
}

// Aborting a stream while the carrier's write queue is full, as a slow
// downlink with many writing streams leaves it, keeps the session and its
// other streams: the close frame waits for the writer and follows once it
// drains (SMA-1). The session used to fail with ErrControlQueueFull and end
// every stream on the carrier.
func TestAbortWithFullWriteQueueKeepsTheSession(t *testing.T) {
	server, peer, gated, sibling, victim := blockedServer(t)
	if err := victim.Abort(); err != nil {
		t.Fatalf("Abort with a full write queue = %v, want nil", err)
	}
	if server.IsClosed() {
		t.Fatalf("Abort with a full write queue ended the session: %v", server.terminalError())
	}
	close(gated.release)
	peer.waitFrame(frameClose, 5)
	peer.write(frameData, 3, []byte("ping"))
	_ = sibling.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, 4)
	if _, err := io.ReadFull(sibling, got); err != nil || string(got) != "ping" {
		t.Fatalf("sibling stream read (%q, %v) after the abort, want ping", got, err)
	}
}

// The close frames that wait for a full write queue are bounded: one more
// than pendingCloseLimit fails the session, which a peer reaches only by
// flooding streams while it stops reading the carrier.
func TestAbortBeyondThePendingCloseLimitFailsTheSession(t *testing.T) {
	server, _, _, _, victim := blockedServer(t)
	for id := range uint32(pendingCloseLimit) {
		if !server.queueClose(1000 + 2*id) {
			t.Fatalf("pending close %d of %d refused", id+1, pendingCloseLimit)
		}
	}
	if err := victim.Abort(); !errors.Is(err, ErrControlQueueFull) {
		t.Fatalf("Abort past the pending-close limit = %v, want ErrControlQueueFull", err)
	}
	if !server.IsClosed() {
		t.Fatal("the session stayed open past the pending-close limit")
	}
}

// Data the peer sends after its close frame is dropped, and the data it sent
// before stays readable before EOF (ENGINE_SPEC.md; xtaci/smux 52097c9). A
// late frame used to abort the stream and discard that data (SMA-2); clients
// whose close can overtake the frames of a large write reach it.
func TestDataAfterRemoteCloseKeepsTheDataBeforeIt(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	config := DefaultConfig()
	config.KeepAliveDisabled = true
	server, err := Server(serverConn, config)
	if err != nil {
		t.Fatal(err)
	}
	peer := newRawPeer(t, clientConn)
	t.Cleanup(func() {
		_ = server.Close()
		_ = clientConn.Close()
	})
	peer.write(frameOpen, 3, nil)
	stream, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	peer.write(frameData, 3, []byte("before close"))
	peer.write(frameClose, 3, nil)
	peer.write(frameData, 3, []byte("late"))
	// On net.Pipe this write returns only after the read loop finished the
	// late frame.
	peer.write(frameKeepalive, 0, nil)
	_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(stream)
	if string(got) != "before close" || err != nil {
		t.Fatalf("read (%q, %v) after a late frame, want (\"before close\", nil)", got, err)
	}
}
