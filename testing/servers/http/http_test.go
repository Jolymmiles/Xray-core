package tcp

import (
	"io"
	stdnet "net"
	"net/http"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

// Start binds before it returns: a port another socket holds is an error
// from Start itself, not a server that silently never listens.
func TestStartReportsAnOccupiedPort(t *testing.T) {
	holder, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	s := &Server{Port: net.Port(holder.Addr().(*stdnet.TCPAddr).Port)}
	if _, err := s.Start(); err == nil {
		s.Close()
		t.Fatal("Start on an occupied port succeeded, want the bind error")
	}
}

// With Port 0, Start takes a free port, stores it in Port and serves on it
// as soon as it returns: a request right after it gets the answer.
func TestStartServesRightAfterItReturns(t *testing.T) {
	s := &Server{}
	dest, err := s.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Port == 0 || dest.Port != s.Port {
		t.Fatalf("Start() = %v with Port %v, want the port it listens on", dest, s.Port)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + s.Port.String() + "/")
	if err != nil {
		t.Fatalf("a request right after Start: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "Home" {
		t.Fatalf("a request right after Start got %d %q (%v), want 200 Home", resp.StatusCode, body, err)
	}
}
