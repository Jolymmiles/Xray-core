package internet_test

import (
	"errors"
	"io"
	stdnet "net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/fragment"
	"github.com/xtls/xray-core/transport/internet/finalmask/proxyprotocol"
)

// probeAnswer is what a prober sees of a port: the bytes it gets, how the
// connection ends, and after how long.
type probeAnswer struct {
	bytes int64
	end   string
	after time.Duration
}

// probe sends payload to addr, half-closes after it if closeWrite is set, and
// reads until the server ends the connection.
func probe(t *testing.T, addr string, payload string, closeWrite bool) probeAnswer {
	t.Helper()
	var client *stdnet.TCPConn
	if payload == "" {
		client = dialAndSend(t, addr)
	} else {
		client = dialAndSend(t, addr, payload)
	}
	defer client.Close()
	if closeWrite {
		_ = client.CloseWrite()
	}
	start := time.Now()
	_ = client.SetDeadline(start.Add(20 * time.Second))
	n, err := io.Copy(io.Discard, client)
	end := "FIN"
	switch {
	case errors.Is(err, syscall.ECONNRESET):
		end = "RST"
	case err != nil:
		end = err.Error()
	}
	return probeAnswer{bytes: n, end: end, after: time.Since(start)}
}

// A filter above a PROXY header waits for the header on each connection of
// its own (TestFilterAboveProxyHeaderServesPastASilentConnection). To a
// prober past the reverse proxy, whose probes the filter lets through or
// refuses for their header, the port answers as the same port without the
// filter, where the transport's first read meets the header's error: the same
// bytes, none, and the same end at the same time, FIN or RST, at once or
// after the header's 10 s.
func TestFilterAboveProxyHeaderAnswersProbesAsWithoutIt(t *testing.T) {
	probes := []struct {
		name       string
		payload    string
		closeWrite bool
	}{
		{"garbage", strings.Repeat("G", 3000), false},
		{"bad header with data", "NOT-A-PROXY-HEADER\r\n" + strings.Repeat("x", 3000), false},
		{"v1 header without a port", "PROXY TCP4 198.51.100.7 203.0.113.1 1234\r\n", false},
		{"nothing then FIN", "", true},
		{"silent", "", false},
	}
	filters := proxiedFilters(allowSources(t, "127.0.0.0/8", "198.51.100.0/24"))
	header := &proxyprotocol.Config{}
	without := map[string]internet.FinalMask{
		"sockopt":          internet.NewFinalMask(nil, nil, &internet.SocketConfig{AcceptProxyProtocol: true}),
		"mask":             internet.NewFinalMask([]internet.TCPMask{header}, nil, nil),
		"below other mask": internet.NewFinalMask([]internet.TCPMask{&fragment.Config{}, header}, nil, nil),
	}
	for stack, filtered := range filters {
		t.Run(stack, func(t *testing.T) {
			t.Parallel()
			filteredAddr, plainAddr := serveFirstRead(t, filtered), serveFirstRead(t, without[stack])
			for _, p := range probes {
				t.Run(p.name, func(t *testing.T) {
					if p.name == "silent" && testing.Short() {
						t.Skip("waits for the header's 10 s deadline")
					}
					t.Parallel()
					answers := make(chan probeAnswer, 1)
					go func() { answers <- probe(t, plainAddr, p.payload, p.closeWrite) }()
					got := probe(t, filteredAddr, p.payload, p.closeWrite)
					want := <-answers
					if got.bytes != want.bytes || got.end != want.end || (got.after-want.after).Abs() > time.Second {
						t.Errorf("with the filter %d bytes and %s after %v, without it %d bytes and %s after %v",
							got.bytes, got.end, got.after.Round(100*time.Millisecond), want.bytes, want.end, want.after.Round(100*time.Millisecond))
					}
				})
			}
		})
	}
}

// serveFirstRead listens behind fm and serves each connection as a
// transport does: it reads, and closes the connection when the read fails.
func serveFirstRead(t *testing.T, fm internet.FinalMask) string {
	t.Helper()
	addr, accepted := acceptFrom(t, fm)
	go func() {
		for conn := range accepted {
			go func() {
				_, _ = conn.Read(make([]byte, 1))
				_ = conn.Close()
			}()
		}
	}()
	return addr
}
