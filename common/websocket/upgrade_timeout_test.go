package websocket

import (
	"bufio"
	"net"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"
)

type hijackedResponse struct {
	*httptest.ResponseRecorder
	conn net.Conn
}

func (r *hijackedResponse) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return r.conn, bufio.NewReadWriter(bufio.NewReader(r.conn), bufio.NewWriter(r.conn)), nil
}

// net/http drops its deadlines with Hijack, so a client that takes no answer to
// its handshake held the connection and its goroutine for good.
func TestUpgradeGivesUpOnAClientThatTakesNoAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		req := httptest.NewRequest("GET", "http://example.test/ws", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		ended := make(chan error, 1)
		go func() {
			_, err := Upgrade(&hijackedResponse{httptest.NewRecorder(), server}, req, "")
			ended <- err
		}()
		select {
		case err := <-ended:
			if err == nil {
				t.Error("the handshake ended well without a reader")
			}
		case <-time.After(time.Minute):
			t.Error("the handshake still waits for the client after a minute")
		}
	})
}

// The deadline of the handshake must not outlive it.
func TestUpgradeLeavesNoDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		req := httptest.NewRequest("GET", "http://example.test/ws", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		go func() {
			buf := make([]byte, 1024)
			for {
				if _, err := client.Read(buf); err != nil {
					return
				}
			}
		}()
		conn, err := Upgrade(&hijackedResponse{httptest.NewRecorder(), server}, req, "")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		time.Sleep(time.Hour)
		if _, err := conn.Write([]byte("late")); err != nil {
			t.Error("a write an hour later: ", err)
		}
	})
}
