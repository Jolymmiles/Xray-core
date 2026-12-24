package custom

import (
	"net"
	"testing"
	"time"
)

// A connection closed before anything was written has no handshake to wait for.
func TestTCPClientCloseEndsAWaitingRead(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	conn, err := NewConnClientTCP(&TCPConfig{}, local)
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		read <- err
	}()
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		if err == nil {
			t.Fatal("a closed connection was read")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the read outlived the connection")
	}
	if _, err := conn.Write([]byte("late")); err == nil {
		t.Fatal("a closed connection was written to")
	}
}
