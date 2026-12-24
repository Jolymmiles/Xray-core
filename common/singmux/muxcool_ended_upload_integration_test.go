//go:build integration

package singmux_test

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// TestMuxCoolEndedUploadProcess runs an Xray client whose Mux.Cool
// connections carry one session each (maxReuseTimes 1) against an Xray VLESS
// server. The application writes and closes at once, so the client closes
// the connection right behind the session's END. The target must still get
// every byte and then the end of the upload, also when it starts to read
// after the connection has closed.
func TestMuxCoolEndedUploadProcess(t *testing.T) {
	if testing.Short() {
		t.Skip("process-level Mux.Cool uploads that end with their connection")
	}
	workDir := t.TempDir()
	xrayRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	xray := buildE2EBinary(t, "XRAY_E2E_BIN", filepath.Join(workDir, "xray"), xrayRoot, "./main")
	certificate, privateKey := generateCertificate(t, workDir)
	tcpEcho := startTCPEcho(t).(*net.TCPAddr)

	for _, security := range []string{"tls", "reality"} {
		realityTarget := ""
		if security == "reality" {
			realityTarget = startRealityCoverServer(t, certificate, privateKey)
		}
		serverPort, socksPort := freeTCPPort(t), freeTCPPort(t)
		serverPath := filepath.Join(workDir, "server-"+security+".json")
		writeConfig(t, serverPath, xrayVLESSTCPConfig(t, true, serverPort, 0, security, "", certificate, privateKey, realityTarget))
		server := startE2EProcess(t, xray, "run", "-config", serverPath)
		waitTCP(t, server, serverPort)
		clientPath := filepath.Join(workDir, "client-"+security+".json")
		writeConfig(t, clientPath, xrayMuxCoolTCPClientConfig(t, serverPort, socksPort, security, certificate, 1))
		client := startReadyE2EClient(t, "xray", xray, []string{"run", "-config", clientPath}, socksPort)
		t.Cleanup(func() {
			if t.Failed() {
				t.Logf("%s server logs:\n%s\nclient logs:\n%s", security, server.logs.String(), client.logs.String())
			}
		})
		if err := runSOCKSTCP(socksPort, tcpEcho); err != nil {
			t.Fatalf("%s: the path is not ready: %v", security, err)
		}

		for _, target := range []struct {
			name  string
			size  int
			delay time.Duration
		}{
			{"reads at once", 100_000, 0},
			{"reads late", 1 << 20, 300 * time.Millisecond},
		} {
			t.Run(security+"/"+target.name, func(t *testing.T) {
				for i := range 12 {
					payload := bytes.Repeat([]byte{byte('a' + i)}, target.size)
					if err := uploadAndClose(t, socksPort, payload, target.delay); err != nil {
						t.Errorf("upload %d: %v", i+1, err)
					}
				}
			})
		}
	}
}

// uploadAndClose sends payload through the SOCKS port to a target of its own
// and closes the connection at once. The target accepts at once and reads
// after delay.
func uploadAndClose(t *testing.T, socksPort int, payload []byte, delay time.Duration) error {
	t.Helper()
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := listener.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	type received struct {
		data []byte
		err  error
	}
	result := make(chan received, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			result <- received{err: fmt.Errorf("the server did not connect to the target: %w", err)}
			return
		}
		defer connection.Close()
		time.Sleep(delay)
		_ = connection.SetReadDeadline(time.Now().Add(10 * time.Second))
		data, err := io.ReadAll(connection)
		result <- received{data, err}
	}()

	target := listener.Addr().(*net.TCPAddr)
	application := dialSOCKSTCP(t, socksPort, target.IP.String(), target.Port)
	_, writeErr := application.Write(payload)
	if err := application.Close(); writeErr != nil || err != nil {
		return fmt.Errorf("write %v, close %v", writeErr, err)
	}
	got := <-result
	if got.err != nil {
		return fmt.Errorf("the target read %d of %d bytes: %w", len(got.data), len(payload), got.err)
	}
	if !bytes.Equal(got.data, payload) {
		return fmt.Errorf("the target read %d of %d bytes", len(got.data), len(payload))
	}
	return nil
}
