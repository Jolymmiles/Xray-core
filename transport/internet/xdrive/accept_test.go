package xdrive

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func localSettings(folder string) *internet.MemoryStreamConfig {
	return &internet.MemoryStreamConfig{
		ProtocolName: protocolName,
		ProtocolSettings: &Config{
			RemoteFolder:      folder,
			Service:           "local",
			FlushIntervalMs:   5,
			PollIntervalMs:    5,
			MaxPollIntervalMs: 20,
			SessionTtlSeconds: 5,
		},
	}
}

// The inbound worker serves a connection inline: its handler returns when the
// session ends (docs/FORK.md). The listener must not wait for it, or a server
// serves one session at a time and stops reading announcements meanwhile.
func TestListenerAcceptsWhileAnEarlierSessionIsServed(t *testing.T) {
	streamSettings := localSettings(t.TempDir())
	accepted := make(chan stat.Connection, 2)
	served := make(chan struct{})
	var sessions sync.WaitGroup
	listener, err := Serve(context.Background(), net.LocalHostIP, net.Port(0), streamSettings, func(_ context.Context, conn stat.Connection) {
		sessions.Add(1) // Before the test learns of the session, and so before it waits.
		defer sessions.Done()
		accepted <- conn
		<-served
		_ = conn.Close()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		close(served)
		_ = listener.Close() // It starts no session after this.
		sessions.Wait()      // Closing a session writes to the directory.
	})

	for session := 1; session <= 2; session++ {
		client, err := Dial(context.Background(), net.Destination{}, streamSettings)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
		select {
		case <-accepted:
		case <-time.After(3 * time.Second):
			t.Fatalf("session %d was not accepted while session 1 was served", session)
		}
	}
}
