//go:build integration

package singmux_test

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/testing/interop"
	"golang.org/x/net/http2"
)

// floodCarrier is an authenticated carrier whose streams never send their
// stream request.
type floodCarrier struct {
	refused atomic.Int64
	ended   chan struct{}
	err     error // set before ended closes
}

func (c *floodCarrier) end(err error) {
	c.err = err
	close(c.ended)
}

// vlessResponseConn drops the two-byte VLESS response header.
type vlessResponseConn struct {
	net.Conn
	stripped bool
}

func (c *vlessResponseConn) Read(payload []byte) (int, error) {
	if !c.stripped {
		var header [2]byte
		if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
			return 0, err
		}
		c.stripped = true
	}
	return c.Conn.Read(payload)
}

func dialFloodCarrier(t *testing.T, port int, protocol byte) net.Conn {
	t.Helper()
	connection, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	id, err := uuid.ParseString(testUUID)
	if err != nil {
		t.Fatal(err)
	}
	const domain = "sp.mux.sing-box.arpa"
	request := append([]byte{0}, id.Bytes()...)
	request = append(request, 0, 1) // no addons, TCP
	request = binary.BigEndian.AppendUint16(request, 444)
	request = append(request, 2, byte(len(domain)))
	request = append(request, domain...)
	request = append(request, 0, protocol) // carrier version 0
	if _, err := connection.Write(request); err != nil {
		t.Fatal(err)
	}
	return &vlessResponseConn{Conn: connection}
}

// floodSMUX sends the open frames of all streams at once and counts the close
// frames that refuse them.
func floodSMUX(t *testing.T, port, streams int) *floodCarrier {
	t.Helper()
	connection := dialFloodCarrier(t, port, 0)
	carrier := &floodCarrier{ended: make(chan struct{})}
	go func() {
		for {
			var header [8]byte
			if _, err := io.ReadFull(connection, header[:]); err != nil {
				carrier.end(err)
				return
			}
			if header[0] != 1 || header[1] != 1 || binary.LittleEndian.Uint16(header[2:4]) != 0 {
				carrier.end(fmt.Errorf("unexpected SMUX frame %x", header))
				return
			}
			carrier.refused.Add(1)
		}
	}()
	frames := make([]byte, 0, 8*streams)
	for index := range streams {
		frames = append(frames, 1, 0, 0, 0)
		frames = binary.LittleEndian.AppendUint32(frames, uint32(3+2*index))
	}
	if _, err := connection.Write(frames); err != nil {
		t.Fatal(err)
	}
	return carrier
}

// floodH2MUX opens every stream with a CONNECT whose body stays silent and
// counts the 503 answers.
func floodH2MUX(t *testing.T, port, streams int) *floodCarrier {
	t.Helper()
	client, err := (&http2.Transport{}).NewClientConn(dialFloodCarrier(t, port, 2))
	if err != nil {
		t.Fatal(err)
	}
	// The answer follows the server's SETTINGS, which allow 250 streams; before
	// them the client opens at most 100.
	if err := client.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	carrier := &floodCarrier{ended: make(chan struct{})}
	var ended atomic.Bool
	for range streams {
		body, silent := io.Pipe()
		t.Cleanup(func() { _ = silent.Close() })
		go func() {
			response, err := client.RoundTrip(&http.Request{
				Method: http.MethodConnect,
				URL:    &url.URL{Scheme: "https", Host: "localhost"},
				Host:   "localhost",
				Header: make(http.Header),
				Body:   body,
			})
			switch {
			case err != nil:
				if ended.CompareAndSwap(false, true) {
					carrier.end(err)
				}
			case response.StatusCode == http.StatusServiceUnavailable:
				carrier.refused.Add(1)
			}
		}()
	}
	return carrier
}

// Streams that never send their stream request hold their server's admission
// until the stream handshake deadline. However many an authenticated client
// opens, another user's new streams are served, the flooding carriers stay
// open, and each stream past the bounds is refused at once: a carrier holds
// 512 such streams, and an inbound 512 besides 8 per carrier (ENGINE_SPEC.md).
func TestSilentStreamFloodProcess(t *testing.T) {
	workDir := t.TempDir()
	xrayRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	xray := buildE2EBinary(t, "XRAY_E2E_BIN", filepath.Join(workDir, "xray"), xrayRoot, "./main")
	singBox := buildPeerE2EBinary(t, interop.SingBox, filepath.Join(workDir, "sing-box"), xrayRoot, "./cmd/sing-box", "-tags=with_utls,with_quic")
	echo := startTCPEcho(t).(*net.TCPAddr)

	for _, test := range []struct {
		protocol           string
		carriers, streams  int
		wantRefusedStreams int64
	}{
		{"smux", 1, 600, 600 - 512},
		{"smux", 4, 600, 4*600 - (512 + 4*8)},
		{"smux", 1, 2000, 2000 - 512},
		{"h2mux", 4, 200, 4*200 - (512 + 4*8)},
	} {
		name := fmt.Sprintf("%s/%dx%d", test.protocol, test.carriers, test.streams)
		t.Run(name, func(t *testing.T) {
			directory := filepath.Join(workDir, strings.ReplaceAll(name, "/", "-"))
			serverPort, socksPort := freeTCPPort(t), freeTCPUDPPort(t)
			serverPath, clientPath := directory+"-server.json", directory+"-client.json"
			writeConfig(t, serverPath, xrayConfig(t, true, "vless", serverPort, 0, test.protocol, false, "", ""))
			writeConfig(t, clientPath, singBoxClientConfig(t, "vless", serverPort, socksPort, test.protocol, false))
			server := startReadyE2EServer(t, xray, []string{"run", "-config", serverPath}, serverPort, "")
			client := startReadyE2EClient(t, "sing-box", singBox, []string{"run", "-c", clientPath}, socksPort)
			t.Cleanup(func() {
				if t.Failed() {
					t.Logf("server logs:\n%s", server.logs.String())
					t.Logf("client logs:\n%s", client.logs.String())
				}
			})

			flood := floodSMUX
			if test.protocol == "h2mux" {
				flood = floodH2MUX
			}
			started := time.Now()
			var carriers []*floodCarrier
			for range test.carriers {
				carriers = append(carriers, flood(t, serverPort, test.streams))
			}
			refused := func() (total int64) {
				for _, carrier := range carriers {
					total += carrier.refused.Load()
				}
				return total
			}
			// The refusals show that the server has met the whole flood.
			for deadline := time.Now().Add(3 * time.Second); refused() < test.wantRefusedStreams && time.Now().Before(deadline); {
				time.Sleep(5 * time.Millisecond)
			}
			if got := refused(); got != test.wantRefusedStreams {
				t.Errorf("streams refused = %d, want %d", got, test.wantRefusedStreams)
			}
			served := 0
			for attempt := range 5 {
				if err := runSOCKSTCP(socksPort, echo); err != nil {
					t.Errorf("connection %d of the other user: %v", attempt+1, err)
					continue
				}
				served++
			}
			elapsed := time.Since(started)
			for index, carrier := range carriers {
				select {
				case <-carrier.ended:
					t.Errorf("flooding carrier %d ended: %v", index+1, carrier.err)
				default:
				}
			}
			t.Logf("other user served %d of 5, %d streams refused, %v after the flood began", served, refused(), elapsed.Round(time.Millisecond))
			if elapsed > 9*time.Second {
				t.Error("the flood outlived the stream handshake deadline before the check ended")
			}
		})
	}
}
