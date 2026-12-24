//go:build linux

package proxy

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/transport/internet/finalmask/header/custom"
)

// The copy of a download behind a header-custom mask leaves the target's part
// of the handshake to the mask. Reading the socket below it from the start, it
// took those bytes for the answer, and the handshake waited for them forever.
func TestRawCopyLeavesTheHandshakeToTheMask(t *testing.T) {
	for _, splice := range []int{1, 3} { // through splice, through the process
		target, socket := spliceTestTCPPair(t)
		writerConn, sink := spliceTestTCPPair(t)
		sequence := func(packet string) []*custom.TCPSequence {
			return []*custom.TCPSequence{{Sequence: []*custom.TCPItem{{Packet: []byte(packet)}}}}
		}
		masked, err := custom.NewConnClientTCP(&custom.TCPConfig{Clients: sequence("HELLO"), Servers: sequence("WORLD")}, socket)
		if err != nil {
			t.Fatal(err)
		}
		ctx := session.ContextWithInbound(t.Context(), &session.Inbound{CanSpliceCopy: splice})
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{CanSpliceCopy: 1}})
		timer := signal.CancelAfterInactivity(ctx, func() {}, time.Minute)
		copied := make(chan error, 1)
		go func() {
			err := CopyRawConnIfExist(ctx, masked, writerConn, buf.NewWriter(writerConn), timer, nil)
			copied <- errors.Join(err, writerConn.Close())
		}()

		// The target's half is there before the client's request starts the
		// handshake, with the answer right behind it.
		answer := bytes.Repeat([]byte("answer"), 100_000)
		sent := make(chan error, 1)
		go func() {
			_, err := target.Write(append([]byte("WORLD"), answer...))
			sent <- errors.Join(err, target.(*net.TCPConn).CloseWrite())
		}()
		early := make([]byte, 5)
		_ = sink.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, _ := sink.Read(early); n != 0 {
			t.Fatalf("splice %d: %q passed the mask before its handshake", splice, early[:n])
		}
		_ = sink.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := masked.Write([]byte("request")); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(sink)
		if err != nil || !bytes.Equal(got, answer) {
			t.Fatalf("splice %d: got %d of %d bytes: %v", splice, len(got), len(answer), err)
		}
		if err := errors.Join(<-sent, <-copied); err != nil {
			t.Fatal(err)
		}
		request := make([]byte, len("HELLOrequest"))
		if _, err := io.ReadFull(target, request); err != nil || string(request) != "HELLOrequest" {
			t.Fatalf("the target got %q: %v", request, err)
		}
		timer.SetTimeout(0)
	}
}
