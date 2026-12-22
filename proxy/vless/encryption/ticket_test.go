package encryption

import (
	"crypto/ecdh"
	"crypto/rand"
	"net"
	"strings"
	"testing"
	"time"
)

// A device can suspend while the server ages its tickets by wall time.
// Check the actual timestamps including the monotonic component, which
// Time.Equal would ignore when comparing against Round(0).
func TestTicketExpiryUsesWallClock(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const padding = "100-35-35"
	var server ServerInstance
	if err := server.Init([][]byte{key.Bytes()}, 0, 60, 60, padding); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	var client ClientInstance
	if err := client.Init(server.NfsPKeysBytes, 0, 60, padding); err != nil {
		t.Fatal(err)
	}

	// Both sides write their padding before reading all of the peer's.
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	deadline := time.Now().Add(5 * time.Second)
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	local, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Until(deadline))
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	peer, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	for _, conn := range []net.Conn{local, peer} {
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() {
		_, err := server.Handshake(peer, nil)
		done <- err
	}()
	start := time.Now()
	if _, err := client.Handshake(local); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if client.Expire.Before(start.Add(time.Minute)) || client.Expire.After(time.Now().Add(time.Minute)) {
		t.Fatalf("expected a one-minute ticket, got expiry %v", client.Expire)
	}
	if client.Expire != client.Expire.Round(0) {
		t.Error("issued ticket retains a monotonic expiry")
	}

	// An invalid first response to a resumed connection invalidates the ticket.
	resume, reject := net.Pipe()
	defer resume.Close()
	defer reject.Close()
	if err := resume.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	conn, err := client.Handshake(resume)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, err := reject.Write(make([]byte, 16+5)) // server random and invalid header
		done <- err
	}()
	if _, err := conn.Read(make([]byte, 1)); err == nil || !strings.Contains(err.Error(), "new handshake needed") {
		t.Fatalf("expected rejected ticket, got %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if client.Expire.After(time.Now()) || client.Expire != client.Expire.Round(0) {
		t.Error("rejected ticket lacks an expired wall-only timestamp")
	}
}
