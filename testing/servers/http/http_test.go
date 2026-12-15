package tcp

import (
	stdnet "net"
	"testing"

	"github.com/xtls/xray-core/common/net"
)

// Start returns with the server listening: a connection right after it is
// accepted, not refused.
func TestStartListensBeforeItReturns(t *testing.T) {
	probe, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := net.Port(probe.Addr().(*stdnet.TCPAddr).Port)
	probe.Close()
	s := &Server{Port: port}
	if _, err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	conn, err := stdnet.Dial("tcp", "127.0.0.1:"+port.String())
	if err != nil {
		t.Fatalf("a connection right after Start: %v", err)
	}
	conn.Close()
}
