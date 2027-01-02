package xdrive

import (
	"context"
	gotls "crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/transport/internet"
)

// oneConnListener hands out one connection.
type oneConnListener chan net.Conn

func (l oneConnListener) Accept() (net.Conn, error) {
	if conn, ok := <-l; ok {
		return conn, nil
	}
	return nil, net.ErrClosed
}
func (l oneConnListener) Close() error   { return nil }
func (l oneConnListener) Addr() net.Addr { return placeholderAddr }

// h2Conn is a plain connection that a transport takes for one with TLS and h2.
type h2Conn struct{ net.Conn }

func (h2Conn) ConnectionState() gotls.ConnectionState {
	return gotls.ConnectionState{HandshakeComplete: true, NegotiatedProtocol: "h2"}
}

// A connection can die without a sign. Its unanswered PING ends it seconds
// later, and the requests on it must go out again: a WAL reader ends the whole
// session with the first error of its storage.
func TestS3RepeatsARequestOfASilentlyLostConnection(t *testing.T) {
	captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		storage, err := newS3Storage(nil, &Config{
			Endpoint: "https://service.invalid/bucket", Secrets: []string{"key", "secret"},
		})
		if err != nil {
			t.Fatal(err)
		}
		served := make(oneConnListener, 1)
		server := &http.Server{Protocols: new(http.Protocols), Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "data")
		})}
		server.Protocols.SetUnencryptedHTTP2(true)
		var background sync.WaitGroup
		background.Go(func() { _ = server.Serve(served) })

		transport := storage.client.Transport.(*serviceTransport)
		transport.stall = time.Hour // The PING must find the dead connection, not the request's own watchdog.
		dials := 0
		transport.secure.(*browserH2).h2.DialTLSContext = func(context.Context, string, string, *gotls.Config) (net.Conn, error) {
			client, peer := net.Pipe()
			if dials++; dials == 1 {
				background.Go(func() { _, _ = io.Copy(io.Discard, peer) }) // It takes everything and never answers.
			} else {
				served <- peer
			}
			return h2Conn{client}, nil
		}

		start := time.Now()
		if data, err := storage.Get(t.Context(), "streams/s/c2s/000000000.seg"); err != nil || string(data) != "data" {
			t.Errorf("Get returned %q, %v", data, err)
		}
		if took, limit := time.Since(start), 4*time.Second+driveInitialBackoff; took > limit {
			t.Errorf("Get took %v, want at most %v", took, limit)
		}
		transport.CloseIdleConnections()
		_ = storage.Close()
		close(served)
		_ = server.Close()
		background.Wait()
	})
}

func TestS3Transport(t *testing.T) {
	endpoint := os.Getenv("XRAY_XDRIVE_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("set XRAY_XDRIVE_S3_ENDPOINT to a disposable bucket URL")
	}
	config := &Config{
		Service: "s3", Endpoint: endpoint, S3: &S3Config{Region: os.Getenv("XRAY_XDRIVE_S3_REGION"), Prefix: newSessionID()},
		Secrets:      []string{os.Getenv("XRAY_XDRIVE_S3_ACCESS_KEY"), os.Getenv("XRAY_XDRIVE_S3_SECRET_KEY")},
		SegmentBytes: 32768, PollIntervalMs: 10, MaxPollIntervalMs: 50,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	settings := &internet.MemoryStreamConfig{ProtocolSettings: config}
	store, err := newS3Storage(settings, config)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, dir := range []string{sessionsDir, streamsDir} {
			entries, err := store.List(ctx, dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if err := store.Delete(ctx, dir+"/"+entry.Name); err != nil {
					t.Fatal(err)
				}
			}
		}
	}()
	checkTransport(t, ctx, settings)
	checkWALCursor(t, store)
}

func TestS3Cursor(t *testing.T) {
	var probes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		prefix := q.Get("prefix")
		if prefix == "xdrive/bad/" {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, "<Error><Code>InvalidArgument</Code></Error>")
			return
		}
		if q.Has("start-after") {
			if q.Get("start-after") != prefix+"000000002" || q.Has("continuation-token") {
				t.Errorf("unexpected cursor: %v", q)
			}
			switch prefix {
			case "xdrive/denied/":
				w.WriteHeader(http.StatusForbidden)
				return
			case "xdrive/reject/":
				probes.Add(1)
				w.WriteHeader(http.StatusNotImplemented)
				return
			}
		}
		// Simulate a service ignoring StartAfter, with a second page.
		fmt.Fprint(w, "<ListBucketResult>")
		if !q.Has("continuation-token") {
			fmt.Fprintf(w, "<Contents><Key>%s000000001.seg</Key></Contents>", prefix)
			fmt.Fprint(w, "<IsTruncated>true</IsTruncated><NextContinuationToken>more</NextContinuationToken>")
		} else {
			fmt.Fprintf(w, "<Contents><Key>%s000000002.end</Key></Contents>", prefix)
		}
		fmt.Fprint(w, "</ListBucketResult>")
	}))
	defer server.Close()
	s, err := newS3Storage(&internet.MemoryStreamConfig{}, &Config{Endpoint: server.URL, Secrets: []string{"a", "b"}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.listWAL(t.Context(), "denied", 2); err == nil {
		t.Fatal("masked access denial")
	}
	if _, err := s.listWAL(t.Context(), "bad", 2); err == nil || s.noStartAfter.Load() {
		t.Fatal("failed fallback disabled cursor")
	}
	for _, prefix := range []string{"ignore", "reject", "reject"} {
		got, err := s.listWAL(t.Context(), prefix, 2)
		if err != nil || len(got) != 1 || got[0].Name != "000000002.end" {
			t.Fatalf("%s: %v, %v", prefix, got, err)
		}
	}
	if probes.Load() != 1 {
		t.Fatalf("unsupported cursor probed %d times", probes.Load())
	}
}
