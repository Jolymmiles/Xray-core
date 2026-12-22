package xdrive

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/splithttp"
)

// roundTripFunc answers a request without a network.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Sessions that start at once with "maxConcurrency" 1 each take a connection
// of their own: a session reserves the connection it picks before another
// session picks (8713d6a4, ported from the client_test.go upstream's XDRIVE
// rewrite removed).
func TestSessionsReserveTheirConnection(t *testing.T) {
	const sessions = 64
	answer := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header), Request: r}, nil
	})
	pool := newConnPool(&splithttp.XmuxConfig{MaxConcurrency: &splithttp.RangeConfig{From: 1, To: 1}}, 0, func(ctx context.Context) *http.Client {
		connCtx, cancel := context.WithCancel(ctx)
		plain := new(http.Transport)
		plain.RegisterProtocol("http", answer)
		return &http.Client{Transport: &serviceTransport{ctx: connCtx, cancel: cancel, plain: plain, h1Hosts: new(sync.Map), stall: time.Minute}}
	})
	defer pool.Close()

	transports := make([]*sessionTransport, sessions)
	for i := range transports {
		transports[i] = &sessionTransport{pool: pool}
	}
	defer func() {
		for _, session := range transports {
			session.Close()
		}
	}()

	start := make(chan struct{})
	errs := make(chan error, sessions)
	var wg sync.WaitGroup
	for _, session := range transports {
		wg.Go(func() {
			<-start
			req, err := http.NewRequest(http.MethodGet, "http://xdrive.invalid/", nil)
			if err != nil {
				errs <- err
				return
			}
			resp, err := session.RoundTrip(req)
			if err != nil {
				errs <- err
				return
			}
			_ = resp.Body.Close()
		})
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("RoundTrip: %v", err)
	}

	owners := make(map[*splithttp.XmuxClient]int)
	pool.mu.Lock()
	for _, session := range transports {
		owners[session.client]++
	}
	pool.mu.Unlock()
	for client, n := range owners {
		if client == nil {
			t.Errorf("%d sessions hold no connection", n)
		} else if n > 1 {
			t.Errorf("%d open sessions share a connection with maxConcurrency 1 (running %d)", n, client.Running.Load())
		}
	}
}
