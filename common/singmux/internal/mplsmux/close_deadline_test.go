// SPDX-License-Identifier: MPL-2.0

package mplsmux

import (
	"io"
	"testing"
	"time"
)

// Close tells the peer that the stream ended also when the write deadline
// has passed, as a timed-out stream request leaves it. The expired deadline
// used to drop the close frame, and the peer kept the stream until the
// carrier ended.
func TestCloseAfterAnExpiredWriteDeadlineReachesThePeer(t *testing.T) {
	client, server := testSessionPair(t, nil)
	clientStream, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientStream.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	serverStream, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := clientStream.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := clientStream.Close(); err != nil {
		t.Fatalf("Close past the write deadline = %v, want nil", err)
	}
	if err := serverStream.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(serverStream); string(got) != "hi" || err != nil {
		t.Fatalf("the peer read (%q, %v), want hi and EOF", got, err)
	}
}

// Close with a write deadline does not outwait it for a full write queue: the
// close frame joins the backlog Abort uses, and the peer gets it once the
// carrier writer moves. It used to be dropped.
func TestCloseWithADeadlineLeavesItsFrameToAFullWriteQueue(t *testing.T) {
	for name, deadline := range map[string]time.Duration{
		"expired":             -time.Second,
		"expires while waits": 50 * time.Millisecond,
	} {
		t.Run(name, func(t *testing.T) {
			server, peer, gated, _, victim := blockedServer(t)
			if err := victim.SetWriteDeadline(time.Now().Add(deadline)); err != nil {
				t.Fatal(err)
			}
			closed := make(chan error, 1)
			go func() { closed <- victim.Close() }()
			select {
			case err := <-closed:
				if err != nil {
					t.Fatalf("Close with a full write queue = %v, want nil", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Close outwaited its write deadline")
			}
			if server.IsClosed() {
				t.Fatalf("Close with a full write queue ended the session: %v", server.terminalError())
			}
			close(gated.release)
			peer.waitFrame(frameClose, 5)
		})
	}
}
