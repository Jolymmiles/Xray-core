package splithttp

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// A Chromium reader credits a quiet stream in a small timed step and a bulk
// stream only once half of its 6 MiB window is read. A small credit
// anywhere on the connection used to switch the guard off for good: a
// download after it stopped at the governor's cap, about 200 KiB, waiting
// for credit the client gives at 3 MiB, and no probe came. The scenarios
// check the DATA forwarded through the real guard, PING and ACK path, not
// the governor's flags.

// receiveAndAck counts the DATA of stream id in b, what reached the client,
// and acknowledges its PINGs as a client does.
func receiveAndAck(t *testing.T, h *flowHarness, b []byte, id uint32) int {
	t.Helper()
	fr := http2.NewFramer(nil, bytes.NewReader(b))
	fr.SetMaxReadFrameSize(1 << 24)
	received := 0
	for {
		frame, err := fr.ReadFrame()
		if errors.Is(err, io.EOF) {
			return received
		}
		if err != nil {
			t.Fatalf("the client could not read the governor's output: %v", err)
		}
		switch f := frame.(type) {
		case *http2.DataFrame:
			if f.StreamID == id {
				received += len(f.Data())
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				data := f.Data
				h.fromClient(func(fr *http2.Framer) { fr.WritePing(true, data) })
			}
		case *http2.RSTStreamFrame:
			if f.StreamID == id {
				t.Fatalf("the download was reset: %v", f.ErrCode)
			}
		case *http2.GoAwayFrame:
			t.Fatalf("the connection was closed: %v", f.ErrCode)
		}
	}
}

func checkMixedCreditProgress(t *testing.T, scenario string) {
	const target = 1 << 20 // below Chromium's 3 MiB credit point
	h := newFlowHarnessWindow(t, flowServerSendWindow)
	t.Cleanup(func() { h.c.Close() })
	h.track()
	h.fromClient(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 6 << 20})
		fr.WriteWindowUpdate(0, 15<<20-h2InitWindow)
	})
	out := h.fromServer(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 6 << 20})
	})
	receiveAndAck(t, h, out, 0) // the startup PING
	h.openRequest(1)
	h.fromServer(func(fr *http2.Framer) {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte{0x88}, EndHeaders: true})
		writeDataSplit(fr, 1, 16<<10)
	})
	h.toServer.streams[1] -= 16 << 10
	if scenario != "control" {
		// the quiet stream's small timed credit
		h.fromClient(func(fr *http2.Framer) {
			fr.WriteWindowUpdate(0, 16<<10)
			fr.WriteWindowUpdate(1, 16<<10)
		})
	}
	if scenario == "other closed stream" {
		h.fromClient(func(fr *http2.Framer) { fr.WriteRSTStream(1, http2.ErrCodeCancel) })
	}
	id := uint32(3)
	if scenario == "same stream" {
		id = 1
	} else {
		h.openRequest(id)
		h.fromServer(func(fr *http2.Framer) {
			fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: []byte{0x88}, EndHeaders: true})
		})
	}
	received := 0
	for round := 0; round < 8 && received < target; round++ {
		if n := min(target-received, int(max(h.toServer.streams[id], 0))); n > 0 {
			h.toServer.streams[id] -= int64(n)
			got := receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) { writeDataSplit(fr, id, n) }), id)
			if got != n {
				t.Fatalf("%d of %d bytes of DATA reached the client", got, n)
			}
			received += got
		}
		if received == target {
			break
		}
		// Only a wait the governor started is moved on: a missing guard is
		// not made up.
		h.c.mu.Lock()
		if s := h.c.streams[id]; s != nil && !s.down.waiting.IsZero() {
			s.down.waiting = time.Now().Add(-h.c.guardDelay() - time.Second)
		}
		h.c.mu.Unlock()
		h.c.fireGuard()
		h.sync()
		receiveAndAck(t, h, h.conn.take(), id)
		if h.toServer.streams[id] <= 0 {
			t.Fatalf("h2Flow stall: %s forwarded %d of %d bytes; no stream credit after the guard, its PING and the ACK, while the client still has over 3 MiB of window", scenario, received, target)
		}
	}
	if received != target {
		t.Fatalf("the download did not finish in 8 rounds: %d of %d", received, target)
	}
}

func TestFlowMixedCreditFreesTheDownload(t *testing.T) {
	for _, scenario := range []string{"control", "other open stream", "other closed stream", "same stream"} {
		t.Run(scenario, func(t *testing.T) { checkMixedCreditProgress(t, scenario) })
	}
}
