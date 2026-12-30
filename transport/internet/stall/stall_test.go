package stall

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// http3Visitor is the server's side of an HTTP/3 request in a bubble: the visitor
// sends one byte, and takes what take allows a second.
type http3Visitor struct {
	header   http.Header
	take     int
	taken    int
	status   int
	sent     bool
	deadline struct{ read, write time.Time }
}

func (v *http3Visitor) Header() http.Header { return v.header }

func (v *http3Visitor) WriteHeader(s int) { v.status = s }

func (v *http3Visitor) SetReadDeadline(t time.Time) error {
	v.deadline.read = t
	return nil
}

func (v *http3Visitor) SetWriteDeadline(t time.Time) error {
	v.deadline.write = t
	return nil
}

func (v *http3Visitor) Read(p []byte) (int, error) {
	if !v.sent {
		v.sent = true
		return copy(p, "x"), nil
	}
	if v.deadline.read.IsZero() {
		time.Sleep(24 * time.Hour)
	}
	time.Sleep(time.Until(v.deadline.read))
	return 0, os.ErrDeadlineExceeded
}

func (v *http3Visitor) Close() error { return nil }

func (v *http3Visitor) Write(p []byte) (n int, err error) {
	for start := time.Now(); n < len(p); {
		if time.Since(start) > 24*time.Hour {
			return n, errors.New("nobody ends this write")
		}
		if !v.deadline.write.IsZero() && !time.Now().Before(v.deadline.write) {
			return n, os.ErrDeadlineExceeded
		}
		time.Sleep(time.Second)
		n += min(v.take, len(p)-n)
		v.taken += min(v.take, len(p)-n)
	}
	return n, nil
}

// Over HTTP/3 as well a visitor may be slow, but not stop. nginx and Caddy end
// such a stream after 60 s too.
func TestEndsStalledHTTP3Streams(t *testing.T) {
	const page = 100000
	for _, tc := range []struct {
		name   string
		method string
		take   int
		serve  http.HandlerFunc
		ended  bool // with a reset
		after  time.Duration
	}{
		{"stopped upload", http.MethodPost, page, func(w http.ResponseWriter, r *http.Request) {
			_, err := io.Copy(io.Discard, r.Body)
			assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
			w.WriteHeader(http.StatusBadGateway)
		}, true, Timeout},
		{"unread answer", http.MethodGet, 0, func(w http.ResponseWriter, _ *http.Request) {
			if _, err := w.Write(make([]byte, page)); err != nil {
				panic(http.ErrAbortHandler)
			}
		}, true, Timeout},
		{"slow reader", http.MethodGet, 100, func(w http.ResponseWriter, _ *http.Request) {
			n, err := w.Write(make([]byte, page))
			assert.NoError(t, err)
			assert.Equal(t, page, n)
		}, false, page / 100 * time.Second},
		{"slow site", http.MethodGet, page, func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte("a"))
			time.Sleep(time.Hour)
			_, err := w.Write([]byte("b"))
			assert.NoError(t, err)
		}, false, time.Hour + 2*time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				visitor := &http3Visitor{header: make(http.Header), take: tc.take}
				r := httptest.NewRequest(tc.method, "https://site.example/", nil)
				r.ProtoMajor = 3
				if tc.method == http.MethodPost {
					r.Body = visitor
				}
				start := time.Now()
				serve := func() { LimitHTTP3(tc.serve).ServeHTTP(visitor, r) }
				if tc.ended {
					require.PanicsWithValue(t, http.ErrAbortHandler, serve)
					require.Zero(t, visitor.status)
				} else {
					serve()
				}
				require.Equal(t, tc.after, time.Since(start))
			})
		})
	}
}

// What is read after an upload was given up ends at once: the site's client may
// begin another read only then.
func TestAbortedUploadStaysAborted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		visitor := &http3Visitor{sent: true}
		body := &Body{ReadCloser: visitor, conn: http.NewResponseController(visitor)}
		body.abort()
		start := time.Now()
		_, err := body.Read(make([]byte, 1))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Zero(t, time.Since(start))
	})
}

// The limit does not hide the panic of a broken site.
func TestLimitHTTP3KeepsPanics(t *testing.T) {
	handler := LimitHTTP3(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.(*http3Answer).stalled.Store(true)
		panic("broken")
	}))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.ProtoMajor = 3
	require.PanicsWithValue(t, "broken", func() { handler.ServeHTTP(httptest.NewRecorder(), r) })
}
