package custom

import (
	"io"
	"net"
	"testing"
	"time"
)

// serverHello makes a Read wait for the handshake.
var serverHello = []*TCPSequence{{Sequence: []*TCPItem{{Packet: []byte("hello")}}}}

// A connection closed before anything was written has no handshake to wait for.
func TestTCPClientCloseEndsAWaitingRead(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	conn, err := NewConnClientTCP(&TCPConfig{Servers: serverHello}, local)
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

// Closing does not wait for a handshake that sleeps through its delay.
func TestTCPClientCloseDoesNotWaitForADelay(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	const delay = 3000 // ms
	conn, err := NewConnClientTCP(&TCPConfig{Clients: []*TCPSequence{{Sequence: []*TCPItem{
		{Packet: []byte("a")}, {Packet: []byte("b"), DelayMin: delay, DelayMax: delay},
	}}}, Servers: serverHello}, local)
	if err != nil {
		t.Fatal(err)
	}
	written, read := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("request"))
		written <- err
	}()
	go func() {
		_, err := conn.Read(make([]byte, 1))
		read <- err
	}()
	// The first packet is out: the handshake holds the connection.
	if _, err := remote.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-read; err == nil {
		t.Fatal("a closed connection was read")
	}
	if elapsed := time.Since(start); elapsed > delay*time.Millisecond/2 {
		t.Fatalf("closing and the read took %v", elapsed)
	}
	if err := <-written; err == nil {
		t.Fatal("a closed connection was written to")
	}
}

// A mask that expects nothing from the server has nothing to wait for: a server
// that speaks first, or just closes, is heard before the client writes.
func TestTCPClientReadsAheadOfAOneSidedHandshake(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	conn, err := NewConnClientTCP(&TCPConfig{Clients: []*TCPSequence{{Sequence: []*TCPItem{{Packet: []byte("a")}}}}}, local)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = remote.Write([]byte("banner"))
		_ = remote.Close()
	}()
	read := make(chan string, 1)
	go func() {
		got, err := io.ReadAll(conn)
		if err != nil {
			got = []byte(err.Error())
		}
		read <- string(got)
	}()
	select {
	case got := <-read:
		if got != "banner" {
			t.Fatalf("got %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the read waited for a write")
	}
}

// noWrites is a connection whose write side is broken.
type noWrites struct{ net.Conn }

func (noWrites) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// A handshake that failed fails the reads after it, also with a mask that
// expects nothing from the server.
func TestTCPClientReadFailsAfterAFailedOneSidedHandshake(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	conn, err := NewConnClientTCP(&TCPConfig{Clients: []*TCPSequence{{Sequence: []*TCPItem{{Packet: []byte("a")}}}}}, noWrites{local})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("request")); err == nil {
		t.Fatal("the handshake did not fail")
	}
	go func() { _, _ = remote.Write([]byte("data")) }()
	_ = local.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := conn.Read(make([]byte, 4)); n != 0 || err == nil {
		t.Fatalf("read %d bytes, %v", n, err)
	}
}
