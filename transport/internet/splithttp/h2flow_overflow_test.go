package splithttp

import (
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// A client that breaks flow control gets the stock server's answer. The stack
// does not see the windows the client has, so the governor finds the breach
// and has the stack raise the error, see appendResets: the answer is the
// stack's own frame, in its own place.

// overflowServers starts a stock and a governed server whose handler answers
// at once and then writes pieces of DATA until it cannot.
func overflowServers(t *testing.T, pieces int) (stock, governed string) {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		for range pieces {
			if _, err := w.Write(make([]byte, 16<<10)); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
		<-r.Context().Done()
	})
	_, stock = startFlowServer(t, flowLimit{}, flowLimit{}, false, handler)
	_, governed = startFlowServer(t, testUp, testDown, false, handler)
	return stock, governed
}

// overflowAnswer opens streams 1 and 3 with the given window, sends breach
// once stream 1 has DATA if after says so, and returns what the server says:
// resets, GOAWAY, and any frame of a stream after its reset. A PING after the
// breach ends it where the connection lives on.
func overflowAnswer(t *testing.T, addr string, window uint32, after bool, breach func(fr *http2.Framer)) string {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	end := [8]byte{'e', 'n', 'd'}
	send := func() {
		conn.Write(frames(func(fr *http2.Framer) {
			breach(fr)
			fr.WritePing(false, end)
		}))
	}
	conn.Write(append([]byte(h2Preface), frames(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: window})
		fr.WriteWindowUpdate(0, 16<<20)
		for id := uint32(1); id <= 3; id += 2 {
			fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: rawPostHeaders, EndHeaders: true})
		}
	})...))
	if !after {
		send()
	}
	fr := http2.NewFramer(nil, conn)
	var got []string
	reset := map[uint32]bool{}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return fmt.Sprint(got, err)
		}
		if id := f.Header().StreamID; id != 0 && reset[id] {
			return fmt.Sprintf("%v, %v after the reset", got, f.Header().Type)
		}
		switch f := f.(type) {
		case *http2.DataFrame:
			if after && f.StreamID == 1 {
				after = false
				send()
			}
		case *http2.RSTStreamFrame:
			got = append(got, fmt.Sprintf("RST_STREAM %d %v", f.StreamID, f.ErrCode))
			reset[f.StreamID] = true
		case *http2.GoAwayFrame:
			return fmt.Sprint(got, "GOAWAY ", f.ErrCode)
		case *http2.PingFrame:
			if f.IsAck() && f.Data == end {
				return fmt.Sprint(got)
			}
		}
	}
}

// TestFlowStreamErrorsAreTheStacksOwn: credit that takes a stream's window
// past 2^31-1 resets that stream alone. The governor passed on what it had
// room for, so the stack never saw it; and a reset of the governor's own came
// ahead of DATA the stack was writing, in 21 of 50 runs.
func TestFlowStreamErrorsAreTheStacksOwn(t *testing.T) {
	const want = "[RST_STREAM 1 FLOW_CONTROL_ERROR]"
	for _, tc := range []struct {
		name   string
		window uint32
		pieces int
		runs   int
		breach func(fr *http2.Framer)
	}{
		{"idle", h2InitWindow, 0, 1, func(fr *http2.Framer) {
			fr.WriteWindowUpdate(3, h2MaxWindow-h2InitWindow) // the most there is
			fr.WriteWindowUpdate(1, h2MaxWindow-h2InitWindow+1)
		}},
		{"while the server writes", 4 << 20, 100, 50, func(fr *http2.Framer) { fr.WriteWindowUpdate(1, h2MaxWindow) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stock, governed := overflowServers(t, tc.pieces)
			for range tc.runs {
				if got := overflowAnswer(t, stock, tc.window, tc.pieces > 0, tc.breach); got != want {
					t.Fatalf("stock server: %s", got)
				}
				if got := overflowAnswer(t, governed, tc.window, tc.pieces > 0, tc.breach); got != want {
					t.Fatalf("governed server: %s, stock: %s", got, want)
				}
			}
		})
	}
}

// TestFlowSettingsPastTheMostEndTheConnection: an initial window that takes a
// raised stream past 2^31-1 is the connection's error. The stack was shown a
// smaller one and went on. A stock server finds it at the next frame that
// looks at the stream's window, as here.
func TestFlowSettingsPastTheMostEndTheConnection(t *testing.T) {
	stock, governed := overflowServers(t, 0)
	breach := func(fr *http2.Framer) {
		fr.WriteWindowUpdate(1, 1)
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: h2MaxWindow})
		fr.WriteWindowUpdate(1, 1)
	}
	want := overflowAnswer(t, stock, h2InitWindow, false, breach)
	if want != "[]GOAWAY FLOW_CONTROL_ERROR" {
		t.Fatalf("stock server: %s", want)
	}
	if got := overflowAnswer(t, governed, h2InitWindow, false, breach); got != want {
		t.Fatalf("governed server: %s, stock: %s", got, want)
	}
	// The widest there is, on streams the client did not raise, is none.
	breach = func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: h2MaxWindow})
	}
	for _, addr := range []string{stock, governed} {
		if got := overflowAnswer(t, addr, h2InitWindow, false, breach); got != "[]" {
			t.Fatalf("an initial window of 2^31-1 got %s", got)
		}
	}
}

// TestFlowClientWindowNeverPassesTheMost: two credits of 2^31-1 had the
// governor count a window of 4 GiB, and a limit of 12 GiB from it.
func TestFlowClientWindowNeverPassesTheMost(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 4<<20, 1)
	h.manualGuard()
	creditOn(h, 1, h2MaxWindow-4<<20)
	h.locked(func(c *flowConn) {
		if c.streams[1] == nil || c.clientWindow() != h2MaxWindow {
			t.Fatalf("the widest window there is: %d", c.clientWindow())
		}
	})
	got := h.fromClient(func(fr *http2.Framer) { fr.WriteWindowUpdate(1, 1) })
	h.locked(func(c *flowConn) {
		if c.streams[1] != nil || c.clientWindow() != h2MaxWindow || len(c.resets) != 0 {
			t.Fatalf("one past it: stream kept %v, window %d, %d to reset", c.streams[1] != nil, c.clientWindow(), len(c.resets))
		}
	})
	if !overflows(t, got, 1) {
		t.Fatal("the stack was not made to reset the stream")
	}
}
