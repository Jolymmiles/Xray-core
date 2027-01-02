package dns

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"
)

// Queries that find no connection at the same time open one. Each opened its
// own, the last one was kept, and the others stayed open, with a socket and
// goroutines each, until they had been idle for 30 seconds.
func TestQUICQueriesShareOneConnection(t *testing.T) {
	address, roots := localDoQServer(t)
	server, err := NewQUICNameServer(address, false, false, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	server.tlsRootCAs = roots
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	for range 2 { // the second time the connection has ended
		const queries = 24
		conns := make(chan *quic.Conn, queries)
		var started, ended sync.WaitGroup
		started.Add(queries)
		server.Lock() // so that all of them look at once
		for range queries {
			ended.Go(func() {
				started.Done()
				conn, err := server.getConnection(ctx)
				if err != nil {
					t.Error(err)
					return
				}
				conns <- conn
			})
		}
		started.Wait()
		server.Unlock()
		ended.Wait()
		close(conns)
		distinct := make(map[*quic.Conn]bool)
		for conn := range conns {
			distinct[conn] = true
		}
		if len(distinct) != 1 {
			t.Errorf("%d queries got %d connections, want 1", queries, len(distinct))
		}
		for conn := range distinct {
			_ = conn.CloseWithError(0, "")
		}
	}
}
