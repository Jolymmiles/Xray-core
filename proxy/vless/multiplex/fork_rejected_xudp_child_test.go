package multiplex

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"sync"
	"sync/atomic"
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
// Spinning goroutines make that order likely; 999 rejections run each time,
// which catch it in most runs under -race.
func TestRejectedXUDPChildEndsOnlyItsOwnSession(t *testing.T) {
	var stopSpin atomic.Bool
	var spinWG sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		spinWG.Add(1)
		go func() {
			defer spinWG.Done()
			for !stopSpin.Load() {
				runtime.Gosched()
			}
		}()
	}
	t.Cleanup(func() {
		stopSpin.Store(true)
		spinWG.Wait()
	})

	serverUplink, client := forkLinkPair()
	dispatched := make(chan net.Port, 1024)
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		User: vlessUser("alice", "44444444-4444-4444-4444-444444444444"),
	})
	w := NewServerWorker(ctx, func(ctx context.Context, dest net.Destination, link *buf.Link) error {
		dispatched <- dest.Port
		if dest.Port == 54 {
			return errors.New("xudp child admission rejected")
		}
		return noopDispatch(ctx, dest, link)
	}, serverUplink)
	defer w.Close()

	frames := make(chan FrameMetadata, 256)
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

	// 1. Open valid XUDP flow 1 on port 53.
	gid1 := newGlobalID()
	common.Must(client.Writer.WriteMultiBuffer(xudpOpening(1, gid1, net.UDPDestination(net.LocalHostIP, 53), "ok")))
	select {
	case got := <-dispatched:
		if got != 53 {
			t.Fatalf("dispatched port %d, want 53", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("session 1 was not dispatched")
	}

	// 2. Send rejected XUDP openings on the same carrier while flow 1 is active.
	for id := uint16(2); id <= 1000; id++ {
		gid := newGlobalID()
		if err := client.Writer.WriteMultiBuffer(xudpOpening(id, gid, net.UDPDestination(net.LocalHostIP, 54), "reject-me")); err != nil {
			t.Fatalf("attempt %d write failed because carrier died: err=%v, active=%d", id, w.Err(), w.ActiveConnections())
		}
		select {
		case meta, ok := <-frames:
			if !ok {
				t.Fatalf("attempt %d: carrier closed after a rejected XUDP session: err=%v, active=%d", id, w.Err(), w.ActiveConnections())
			}
			if meta.SessionID != id || meta.SessionStatus != SessionStatusEnd || !meta.Option.Has(OptionError) {
				t.Fatalf("attempt %d: got frame %+v, want END|OptionError for XUDP session %d", id, meta, id)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("attempt %d: rejected XUDP session got no END (carrier closed=%v err=%v)", id, w.Closed(), w.Err())
		}
	}
}
