// SPDX-License-Identifier: MPL-2.0

package mplsmux

import (
	"errors"
	"io"
	"testing"
	"time"
)

// An expired read deadline fails a read also while data is buffered, as a
// net.Conn's does (SMA-5; xtaci/smux 1f71149). The stream used to return the
// buffered data until the buffer ran dry.
func TestExpiredReadDeadlineFailsAReadWithBufferedData(t *testing.T) {
	for _, name := range []string{"Read", "ReadMultiBuffer"} {
		t.Run(name, func(t *testing.T) {
			client, server := testSessionPair(t, nil)
			clientStream, err := client.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := clientStream.Write([]byte("data")); err != nil {
				t.Fatal(err)
			}
			serverStream, err := server.AcceptStream()
			if err != nil {
				t.Fatal(err)
			}
			// The read loop handles frames in order: once it accepted a
			// second stream, the first stream's data is buffered.
			if _, err := client.OpenStream(); err != nil {
				t.Fatal(err)
			}
			if _, err := server.AcceptStream(); err != nil {
				t.Fatal(err)
			}
			if err := serverStream.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
				t.Fatal(err)
			}
			if name == "Read" {
				n, err := serverStream.Read(make([]byte, 16))
				if !errors.Is(err, ErrTimeout) {
					t.Fatalf("Read past the deadline = (%d, %v), want ErrTimeout", n, err)
				}
			} else {
				mb, err := serverStream.ReadMultiBuffer()
				if !errors.Is(err, ErrTimeout) {
					t.Fatalf("ReadMultiBuffer past the deadline = (%d bytes, %v), want ErrTimeout", mb.Len(), err)
				}
			}
			if err := serverStream.SetReadDeadline(time.Time{}); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 16)
			n, err := serverStream.Read(got)
			if err != nil || string(got[:n]) != "data" {
				t.Fatalf("Read after clearing the deadline = (%q, %v), want data", got[:n], err)
			}
		})
	}
}

// An expired write deadline fails every write before it reaches the carrier
// queue (SMA-5). A write used to race the expired deadline against a free
// queue slot: it reported the timeout, but its frame was queued at random
// and reached the peer.
func TestExpiredWriteDeadlineFailsEveryWrite(t *testing.T) {
	client, server := testSessionPair(t, nil)
	clientStream, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	serverStream, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := clientStream.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	for attempt := range 20 {
		if n, err := clientStream.Write([]byte("x")); !errors.Is(err, ErrTimeout) || n != 0 {
			t.Fatalf("write %d past the deadline = (%d, %v), want (0, ErrTimeout)", attempt+1, n, err)
		}
	}
	if err := clientStream.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := clientStream.Write([]byte("end")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 3)
	if _, err := io.ReadFull(serverStream, got); err != nil || string(got) != "end" {
		t.Fatalf("the peer read (%q, %v) first, want end: a timed-out write reached it", got, err)
	}
}
