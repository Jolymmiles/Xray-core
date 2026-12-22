package splithttp

import (
	"bytes"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// A request whose HEADERS carry END_STREAM has no body. Stock never sends a
// stream WINDOW_UPDATE once the peer has closed its side (noteBodyRead skips
// half-closed (remote) streams), so the governor must not grant upload credit
// to such a request either: every GET would otherwise answer with a frame
// stock never sends.
func TestFlowNoUploadCreditForEndedRequest(t *testing.T) {
	_, addr := startFlowServer(t, testUp, testDown, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte(http2.ClientPreface))
	fr := http2.NewFramer(c, c)
	fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 4 << 20})
	// Open the stream only once the server's SETTINGS, and with them the
	// window it really grants, have passed the governor.
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		if s, ok := f.(*http2.SettingsFrame); ok && !s.IsAck() {
			fr.WriteSettingsAck()
			break
		}
	}
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, f := range [][2]string{{":method", "GET"}, {":scheme", "http"}, {":authority", "x"}, {":path", "/"}} {
		enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
	}
	fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndStream: true, EndHeaders: true})
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		if wu, ok := f.(*http2.WindowUpdateFrame); ok && wu.StreamID == 1 {
			t.Fatalf("server granted %d bytes of upload credit on stream 1, whose request already ended", wu.Increment)
		}
		if f.Header().StreamID == 1 && f.Header().Flags.Has(http2.FlagDataEndStream) {
			return
		}
	}
}

// TestFlowGuardForgetsEndedDownload has the server end a download with the
// frame that uses the last of its window while the client's side stays open,
// as in stream-one: the frame arms the guard for the stream before it ends.
// The stream waits for nothing, so the guard sends no PING, gives it no
// credit, and leaves the connection's send window where it was.
func TestFlowGuardForgetsEndedDownload(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 4<<20, 1)
	t.Cleanup(func() { h.c.Close() })
	n := int(h.toServer.streams[1])
	h.fromServer(func(fr *http2.Framer) {
		writeDataSplit(fr, 1, n-1)
		fr.WriteData(1, true, []byte{0})
	})
	h.c.mu.Lock()
	if h.c.guard != nil {
		h.c.guard.Stop()
	}
	waiting := h.c.anyWaiting()
	out := h.c.unstick(time.Now().Add(time.Hour), nil)
	sendWindow := h.c.sendWindow
	h.c.mu.Unlock()
	if waiting || len(out) != 0 || sendWindow != flowServerSendWindow {
		t.Fatalf("after the download ended: waiting %v, guard wrote %d bytes, send window %d, want %d", waiting, len(out), sendWindow, flowServerSendWindow)
	}
	h.c.fireGuard()
	h.sync()
	if got := len(pings(t, h.conn.take())); got != 0 {
		t.Fatalf("guard sent %d PINGs for a download the server ended", got)
	}
}

// TestFlowGuardProbesOnlyWaitingStreams fires the guard with no stream
// waiting for credit any more, then with one that has only just begun to wait,
// as a slow reader's does with every credit, then with one that waited out the
// guard's delay: only the last may send a PING.
func TestFlowGuardProbesOnlyWaitingStreams(t *testing.T) {
	h := newFlowHarness(t)
	h.openStream(4 << 20)
	h.conn.take()
	h.pingsAnswered()
	h.c.mu.Lock()
	h.c.incremental = false
	h.c.mu.Unlock()

	h.c.fireGuard()
	h.sync()
	if got := len(pings(t, h.conn.take())); got != 0 || queuedBytes(h.c) != 0 {
		t.Fatalf("guard sent %d PINGs (%d bytes queued) with no stream waiting", got, queuedBytes(h.c))
	}

	h.c.mu.Lock()
	h.c.streams[1].down.waiting = time.Now()
	h.c.mu.Unlock()
	h.c.fireGuard()
	h.sync()
	if got := len(pings(t, h.conn.take())); got != 0 {
		t.Fatalf("guard sent %d PINGs for a stream that has just begun to wait", got)
	}
	h.waitedOut(1)
	h.c.fireGuard()
	h.sync()
	if got := len(pings(t, h.conn.take())); got != 1 {
		t.Fatalf("guard sent %d PINGs for a waiting stream, want 1", got)
	}
}

// waitedOut has stream id waiting for credit longer than the guard's delay.
func (h *flowHarness) waitedOut(id uint32) {
	h.c.mu.Lock()
	defer h.c.mu.Unlock()
	h.c.streams[id].down.waiting = time.Now().Add(-2 * h.c.guardDelay())
}
