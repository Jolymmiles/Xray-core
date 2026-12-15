package hysteria

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
)

// A stream of the connection reads the authentication that another
// stream's AuthHTTP writes under the handler's lock under that lock too
// (docs/FORK.md); -race reported the unsynchronized read.
func TestStreamDispatcherReadsTheAuthUnderTheLock(t *testing.T) {
	h := &httpHandler{config: &Config{Auth: "local"}, quicParams: &internet.QuicParams{Congestion: "reno"}}
	req := httptest.NewRequest(http.MethodPost, "https://"+URLHost+URLPath, nil)
	req.Header.Set(RequestHeaderAuth, "local")
	done := make(chan struct{})
	go func() {
		defer close(done)
		if !h.AuthHTTP(httptest.NewRecorder(), req) {
			t.Error("auth fixture not accepted")
		}
	}()
	// No happens-before across handlers of two independent QUIC streams.
	_, err := h.StreamDispatcher(0, nil, nil)
	if err != nil {
		t.Error(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("auth stalled")
	}
}
