package splithttp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/stat"
)

// paddingRecorder reports each body write of a response.
type paddingRecorder struct {
	*httptest.ResponseRecorder
	writes chan int
}

func (r *paddingRecorder) Write(b []byte) (int, error) {
	select {
	case r.writes <- len(b):
	default: // the test has its answer and reads no more
	}
	return len(b), nil
}

// A stream-up response pads its downlink at once, not after the first
// interval of scStreamUpServerSecs (20 to 80 s by default): upstream's
// b56ffef3 left a quiet response silent that long (docs/FORK.md).
func TestStreamUpResponsePadsAtOnce(t *testing.T) {
	config := &Config{Path: "/sh", XPaddingBytes: &RangeConfig{From: 1, To: 1}}
	handler := &requestHandler{
		config:    config,
		path:      config.GetNormalizedPath(),
		sessionMu: new(sync.Mutex),
		ln: &Listener{
			ctx:     context.Background(),
			config:  config,
			addConn: func(context.Context, stat.Connection) {},
		},
	}

	body, bodyWriter := io.Pipe()
	defer bodyWriter.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request := httptest.NewRequest(http.MethodPost, "https://example.com/sh/session-1?x_padding=X", body).WithContext(ctx)
	request.Header.Set("Referer", "https://example.com/sh/session-1?x_padding=X")
	recorder := &paddingRecorder{ResponseRecorder: httptest.NewRecorder(), writes: make(chan int, 16)}

	served := make(chan struct{})
	go func() {
		handler.ServeHTTP(recorder, request)
		close(served)
	}()
	select {
	case n := <-recorder.writes:
		if n == 0 {
			t.Fatal("the first padding write was empty")
		}
	case <-time.After(5 * time.Second):
		cancel()
		select {
		case <-served:
			// The handler has returned: its status is safe to read.
			t.Fatalf("the stream-up response (status %d) wrote no padding within 5 s of its headers", recorder.Code)
		case <-time.After(5 * time.Second):
			t.Fatal("the stream-up response wrote no padding within 5 s, and ServeHTTP did not return")
		}
	}
	cancel()
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("ServeHTTP did not return after the request ended")
	}
	if recorder.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", recorder.Code)
	}
}
