package singmux

import (
	"bytes"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	X "github.com/xtls/xray-core/common/net"
	localsmux "github.com/xtls/xray-core/common/singmux/internal/mplsmux"
)

// A client sends the open frame of a stream when it opens it, ahead of the
// stream request, so a burst of new streams reaches the server as all of
// their open frames and then all of their requests. The server admits a
// stream into a handshake slot only once its request has started to
// arrive: 1024 opens in a row on one carrier, twice the per-carrier and the
// inbound handshake bounds, are all served, where the server refused every
// open past the 512th before its request came (SMB-14).
func TestServiceServesABurstOfOpensAheadOfTheirRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const burst = 1024
		dispatcher := &echoDispatcher{target: make(chan X.Destination, burst)}
		carrier := startAdmissionCarrier(t, NewService(dispatcher))

		streams := make([]*localsmux.Stream, burst)
		for i := range streams {
			streams[i] = carrier.openSilent(t)
		}
		destination := X.TCPDestination(X.DomainAddress("example.com"), 443)
		request := new(bytes.Buffer)
		if err := writeStreamRequest(request, 0, destination); err != nil {
			t.Fatal(err)
		}
		// The requests come 256 at a time, half the handshake bound, and each batch
		// waits until the handlers of the one before have returned their slots,
		// which they do after the response: the server refuses the 513th request
		// that finds every slot taken by design. The opens still all come first.
		refused := 0
		for batch := range slices.Chunk(streams, 256) {
			for _, stream := range batch {
				_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
				if _, err := stream.Write(request.Bytes()); err != nil {
					t.Fatalf("request: %v", err)
				}
			}
			for _, stream := range batch {
				if err := readStreamResponse(stream); err != nil {
					refused++
				}
			}
			synctest.Wait()
		}
		if refused != 0 {
			t.Fatalf("%d of %d streams opened ahead of their requests were refused, want none", refused, burst)
		}
	})
}
