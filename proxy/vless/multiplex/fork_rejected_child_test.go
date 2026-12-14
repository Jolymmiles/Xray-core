package multiplex

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// A NEW that the dispatcher rejects ends only its own session: the server
// sends that session an END with the error option, and the connection with
// its other sessions stays up (AGENTS.md: a mux stream error must not
// terminate unrelated streams; docs/FORK.md). Upstream cancels the whole
// connection.
func TestRejectedChildEndsOnlyItsOwnSession(t *testing.T) {
	serverUplink, client := forkLinkPair()
	dispatched := make(chan net.Port, 4)
	w := NewServerWorker(context.Background(), func(ctx context.Context, dest net.Destination, link *buf.Link) error {
		dispatched <- dest.Port
		if dest.Port == 81 {
			return errors.New("child admission rejected")
		}
		return noopDispatch(ctx, dest, link)
	}, serverUplink)
	defer w.Close()

	frames := make(chan FrameMetadata, 8)
	go func() {
		reader := &buf.BufferedReader{Reader: client.Reader}
		for {
			var meta FrameMetadata
			if err := meta.Unmarshal(reader, false); err != nil {
				close(frames)
				return
			}
			if meta.Option.Has(OptionData) {
				var size [2]byte
				if _, err := io.ReadFull(reader, size[:]); err != nil {
					close(frames)
					return
				}
				if _, err := io.CopyN(io.Discard, reader, int64(binary.BigEndian.Uint16(size[:]))); err != nil {
					close(frames)
					return
				}
			}
			frames <- meta
		}
	}()
	open := func(id uint16, port net.Port) {
		t.Helper()
		frame := buf.New()
		if err := (FrameMetadata{SessionID: id, SessionStatus: SessionStatusNew, Target: net.TCPDestination(net.LocalHostIP, port)}).WriteTo(frame); err != nil {
			t.Fatal(err)
		}
		if err := client.Writer.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-dispatched:
			if got != port {
				t.Fatalf("dispatched port %d, want %d", got, port)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("session %d was not dispatched", id)
		}
	}

	open(1, 80)
	open(2, 81)
	select {
	case meta, ok := <-frames:
		if !ok {
			t.Fatalf("the connection ended after a rejected session: %v", w.Err())
		}
		if meta.SessionID != 2 || meta.SessionStatus != SessionStatusEnd || !meta.Option.Has(OptionError) {
			t.Fatalf("got frame %+v, want an END with the error option for session 2", meta)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the rejected session got no END")
	}
	// A later session still opens on the same connection.
	open(3, 80)
	if n := w.ActiveConnections(); n != 2 {
		t.Fatalf("%d sessions active after the rejection, want sessions 1 and 3", n)
	}
	select {
	case <-w.WaitClosed():
		t.Fatalf("the connection closed: %v", w.Err())
	default:
	}
}
