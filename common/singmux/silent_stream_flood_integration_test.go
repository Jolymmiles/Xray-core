//go:build integration

package singmux_test

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/uuid"
	"golang.org/x/net/http2"
)

// floodCarrier is an authenticated carrier whose streams never finish their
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
// frames that refuse them. Unless silent is set, each open is followed by the
// first byte of its stream request: the server accepts a stream on its first
// data (ENGINE_SPEC.md), so the stream then holds a handshake slot until its
// deadline.
func floodSMUX(t *testing.T, port, streams int, silent bool) *floodCarrier {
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
	frames := make([]byte, 0, 17*streams)
	for index := range streams {
		id := uint32(3 + 2*index)
		frames = append(frames, 1, 0, 0, 0)
		frames = binary.LittleEndian.AppendUint32(frames, id)
		if !silent {
			// A data frame with the first byte of a TCP request (flags 0).
			frames = append(frames, 1, 2, 1, 0)
			frames = binary.LittleEndian.AppendUint32(frames, id)
			frames = append(frames, 0)
		}
	}
	if _, err := connection.Write(frames); err != nil {
		t.Fatal(err)
	}
	return carrier
}

// floodH2MUX opens every stream with a CONNECT whose body sends the first
// byte of its stream request and no more, and counts the streams the server
// ends: the server takes a slot at a stream's first data and closes a stream
// past the slots before its status. A server that admits at the headers
// answers 503 instead, which counts as well.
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
	var once sync.Once
	end := func(err error) { once.Do(func() { carrier.end(err) }) }
	for range streams {
		body, request := io.Pipe()
		t.Cleanup(func() { _ = request.Close() })
		go func() {
			// A TCP request starts with flags 0.
			_, _ = request.Write([]byte{0})
		}()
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
				end(err)
			case response.StatusCode == http.StatusServiceUnavailable:
				carrier.refused.Add(1)
			default:
				// Admitted streams hold their slot past the check; the server
				// ends only a refused one before then.
				_, err := response.Body.Read(make([]byte, 1))
				if errors.Is(err, io.EOF) {
					carrier.refused.Add(1)
				} else if err != nil {
					end(fmt.Errorf("response body: %w", err))
				}
			}
		}()
	}
	return carrier
}

// Streams that begin their stream request and never finish it hold their
// server's admission until the stream handshake deadline. However many an
// authenticated client opens, another user's new streams are served, the
// flooding carriers stay open, and each stream past the bounds is refused at
// once: a carrier holds 512 such streams, and an inbound 512 besides 8 per
// carrier (ENGINE_SPEC.md). An SMUX open that sends no data takes no slot: a
// carrier keeps 4096 of them waiting until the deadline and refuses the rest
// at once.
func TestSilentStreamFloodProcess(t *testing.T) {
	workDir := t.TempDir()
	binaries := buildE2EBinaries(t, workDir)
	echo := startTCPEcho(t).(*net.TCPAddr)

	for _, test := range []struct {
		protocol           string
		silent             bool
		carriers, streams  int
		wantRefusedStreams int64
	}{
		{"smux", false, 1, 600, 600 - 512},
		{"smux", false, 4, 600, 4*600 - (512 + 4*8)},
		{"smux", false, 1, 2000, 2000 - 512},
		{"smux", true, 1, 5000, 5000 - 4096},
		{"h2mux", false, 4, 200, 4*200 - (512 + 4*8)},
	} {
		name := fmt.Sprintf("%s/%dx%d", test.protocol, test.carriers, test.streams)
		if test.silent {
			name += "/silent"
		}
		t.Run(name, func(t *testing.T) {
			directory := filepath.Join(workDir, strings.ReplaceAll(name, "/", "-"))
			serverPort, socksPort := freeTCPPort(t), freeTCPUDPPort(t)
			serverPath, clientPath := directory+"-server.json", directory+"-client.json"
			writeConfig(t, serverPath, xrayConfig(t, true, "vless", serverPort, 0, test.protocol, false, "", ""))
			writeConfig(t, clientPath, singBoxClientConfig(t, "vless", serverPort, socksPort, test.protocol, false))
			server := startReadyE2EServer(t, binaries.xray, []string{"run", "-config", serverPath}, serverPort, "")
			client := startReadyE2EClient(t, "sing-box", binaries.singBox, []string{"run", "-c", clientPath}, socksPort)
			t.Cleanup(func() {
				if t.Failed() {
					t.Logf("server logs:\n%s", server.logs.String())
					t.Logf("client logs:\n%s", client.logs.String())
				}
			})

			flood := func(t *testing.T, port, streams int) *floodCarrier {
				return floodSMUX(t, port, streams, test.silent)
			}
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
