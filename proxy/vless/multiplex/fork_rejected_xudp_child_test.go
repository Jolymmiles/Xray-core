package multiplex

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// A fresh XUDP flow that the dispatcher rejects ends only its own session,
// as a plain one does (TestRejectedChildEndsOnlyItsOwnSession,
// docs/FORK.md). When the rejection removed the flow before bindXUDP took the
// manager lock again, bindXUDP returned an error, which ends the connection.
// The dispatch runs at once here, so the rejection always comes first.
func TestRejectedXUDPChildEndsOnlyItsOwnSession(t *testing.T) {
	start := startFlowDispatch
	startFlowDispatch = func(dispatch func()) { dispatch() }
	t.Cleanup(func() { startFlowDispatch = start })
	// Cleanups run in reverse: the worker finishes, a sweep ends the
	// sibling's flow, and the sibling's backend then stops reading.
	siblingDone := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-siblingDone:
		case <-time.After(5 * time.Second):
			t.Error("the sibling's backend still read its flow after the cleanup")
		}
	})
	t.Cleanup(func() { sweepXUDP(time.Now().Add(2 * time.Minute)) })
	siblingData := make(chan string, 4)

	serverUplink, client := forkLinkPair()
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		User: vlessUser("alice", "44444444-4444-4444-4444-444444444444"),
	})
	w := NewServerWorker(ctx, func(ctx context.Context, dest net.Destination, link *buf.Link) error {
		if dest.Port == 54 {
			return errors.New("xudp child admission rejected")
		}
		// The sibling's backend reports what it reads; startFlowDispatch
		// runs this at once, so it reads in a goroutine.
		go func() {
			defer close(siblingDone)
			for {
				mb, err := link.Reader.ReadMultiBuffer()
				if !mb.IsEmpty() {
					siblingData <- mb.String()
				}
				buf.ReleaseMulti(mb)
				if err != nil {
					return
				}
			}
		}()
		return nil
	}, serverUplink)
	t.Cleanup(func() {
		common.Close(client.Writer)
		w.Close()
		select {
		case <-w.WaitClosed():
		case <-time.After(5 * time.Second):
			t.Error("the worker did not finish")
		}
	})

	frames := make(chan FrameMetadata, 16)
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

	sibling := newGlobalID()
	siblingTarget := net.UDPDestination(net.LocalHostIP, 53)
	common.Must(client.Writer.WriteMultiBuffer(xudpOpening(1, sibling, siblingTarget, "ok")))
	waitXUDPBindings(t, sibling, "the sibling flow", openOn(w, 1))
	expectSiblingData(t, siblingData, "ok")
	siblingFlow := flowOf(t, sibling, w)

	common.Must(client.Writer.WriteMultiBuffer(xudpOpening(2, newGlobalID(), net.UDPDestination(net.LocalHostIP, 54), "reject-me")))
	select {
	case meta, ok := <-frames:
		if !ok {
			t.Fatalf("the connection closed after a rejected XUDP session: %v", w.Err())
		}
		if meta.SessionID != 2 || meta.SessionStatus != SessionStatusEnd || !meta.Option.Has(OptionError) {
			t.Fatalf("got frame %+v, want an END with the error option for session 2", meta)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the rejected session got no END (closed %v, %v)", w.Closed(), w.Err())
	}
	// The sibling keeps its flow and its binding on the live connection,
	// and its backend still gets its packets.
	waitXUDPBindings(t, sibling, "the sibling after the rejection", sameFlow(openOn(w, 1), siblingFlow))
	keep := buf.New()
	common.Must((FrameMetadata{SessionID: 1, SessionStatus: SessionStatusKeep, Option: OptionData, Target: siblingTarget}).WriteTo(keep))
	common.Must2(keep.Write([]byte{0, 4}))
	common.Must(client.Writer.WriteMultiBuffer(buf.MultiBuffer{keep, buf.FromBytes([]byte("next"))}))
	expectSiblingData(t, siblingData, "next")
	if w.Closed() {
		t.Fatalf("the connection closed: %v", w.Err())
	}
}

func expectSiblingData(t *testing.T, data chan string, want string) {
	t.Helper()
	select {
	case got := <-data:
		if got != want {
			t.Fatalf("the sibling's backend read %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the sibling's backend did not read %q", want)
	}
}
