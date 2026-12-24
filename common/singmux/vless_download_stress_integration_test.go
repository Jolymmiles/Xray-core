//go:build integration && stress

package singmux_test

import (
	cryptotls "crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	vlessDownloadStreams = 64
	vlessDownloadBytes   = 4 << 20
	// vlessDownloadCutStreams downloads are running when their client dies.
	vlessDownloadCutStreams = 16
	vlessDownloadDeadline   = 2 * time.Minute
)

// serverAtRest is what a server without connections has open: its listener, and
// the pipes that this harness reads its log from.
var serverAtRest = descriptors{sockets: 1, pipes: 2}

type vlessDownloadMode struct{ name, security, flow string }

// vlessDownloadModes are the raw TCP carriers of a download. The server
// splices those with Vision once it has turned to direct copy.
var vlessDownloadModes = []vlessDownloadMode{
	{"tls/no-flow", "tls", ""},
	{"tls/vision", "tls", "xtls-rprx-vision"},
	{"reality/no-flow", "reality", ""},
	{"reality/vision", "reality", "xtls-rprx-vision"},
}

// TestVLESSDownloadStressAndReconnect runs whole, paced, half-closed and
// broken downloads side by side through one Xray server, kills the client in
// the middle of others and connects anew, for XRAY_SMUX_STRESS_CYCLES cycles.
// Every download has to end the way its ends asked for, and the server has to
// let go of every socket. The payload is TLS 1.3, so a byte that is lost,
// doubled or out of place fails the record it is in.
func TestVLESSDownloadStressAndReconnect(t *testing.T) {
	if testing.Short() {
		t.Skip("VLESS download stress suite")
	}
	workDir := t.TempDir()
	xrayRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	xray := buildE2EBinary(t, "XRAY_E2E_BIN", filepath.Join(workDir, "xray"), xrayRoot, "./main")
	certificate, privateKey := generateCertificate(t, workDir)
	target := startDownloadTarget(t, certificate, privateKey)
	cycles := configuredStressCycles(t)

	for _, mode := range vlessDownloadModes {
		t.Run(mode.name, func(t *testing.T) {
			topology := startVLESSDownloadTopology(t, workDir, xray, xray, certificate, privateKey, mode, target)
			server := topology.server.command.Process.Pid
			waitServerAtRest(t, server)
			resources := make([]processResourceSnapshot, 0, cycles)
			mostPipes := 0
			for cycle := range cycles {
				pipes, err := stressDownloads(topology, target)
				if err != nil {
					quitStressTopology(t, topology)
					t.Fatalf("cycle %d: %v", cycle+1, err)
				}
				mostPipes = max(mostPipes, pipes)

				running := startDownloads(t, topology, target, vlessDownloadCutStreams)
				stopE2EProcess(t, topology.client)
				for _, connection := range running {
					connection.Close()
				}
				clear(running) // the cleanup would hold them until the mode is done
				after := waitServerAtRest(t, server)
				resources = append(resources, captureProcessResources(t, server))
				t.Logf("cycle %d: server %+v, sockets and pipes %+v", cycle+1, resources[cycle], after)

				topology.client = startReadyE2EClient(t, "xray", topology.client.command.Path, topology.client.command.Args[1:], topology.socksPort)
				if err := runDownload(topology.socksPort, target, wholeDownload); err != nil {
					t.Fatalf("cycle %d: download after the reconnect: %v", cycle+1, err)
				}
			}
			assertNoLinearResourceGrowth(t, resources, cycles)
			if runtime.GOOS == "linux" {
				// Go keeps the pipes of finished splices for the next ones.
				if limit := serverAtRest.pipes + 2*(vlessDownloadStreams+vlessDownloadCutStreams); mostPipes > limit {
					t.Errorf("server held %d pipe descriptors, more than one pipe per download (%d)", mostPipes, limit)
				}
				if mode.flow != "" && mostPipes <= serverAtRest.pipes {
					t.Error("server never held a pipe: no download was spliced")
				}
			}

			running := startDownloads(t, topology, target, vlessDownloadCutStreams)
			stopE2EProcess(t, topology.server)
			for _, connection := range running {
				if _, err := io.Copy(io.Discard, connection); isTimeout(err) {
					t.Errorf("a download through a dead server hangs: %v", err)
				}
				connection.Close()
			}
			topology.server = startReadyE2EServer(t, topology.serverBinary, topology.serverArgs, topology.serverPort, "")
			if err := runDownload(topology.socksPort, target, wholeDownload); err != nil {
				t.Fatalf("download after the server restart: %v", err)
			}
		})
	}
}

func startVLESSDownloadTopology(t *testing.T, workDir, serverBinary, clientBinary, certificate, privateKey string, mode vlessDownloadMode, target *net.TCPAddr) *stressTopology {
	t.Helper()
	serverPort := freeTCPPort(t)
	socksPort := freeTCPPort(t)
	scenarioDir, err := os.MkdirTemp(workDir, "download-"+strings.ReplaceAll(mode.name, "/", "-")+"-")
	if err != nil {
		t.Fatal(err)
	}
	realityTarget := ""
	if mode.security == "reality" {
		realityTarget = startRealityCoverServer(t, certificate, privateKey)
	}
	quiet := func(config []byte) []byte {
		return []byte(strings.Replace(string(config), `"loglevel": "warning"`, `"loglevel": "warning", "access": "none"`, 1))
	}
	serverPath := filepath.Join(scenarioDir, "server.json")
	clientPath := filepath.Join(scenarioDir, "client.json")
	writeConfig(t, serverPath, quiet(xrayVLESSTCPConfig(t, true, serverPort, 0, mode.security, mode.flow, certificate, privateKey, realityTarget)))
	writeConfig(t, clientPath, quiet(xrayVLESSTCPConfig(t, false, serverPort, socksPort, mode.security, mode.flow, certificate, "", "")))
	topology := &stressTopology{
		serverBinary: serverBinary,
		serverArgs:   []string{"run", "-config", serverPath},
		serverPort:   serverPort,
		socksPort:    socksPort,
	}
	topology.server = startReadyE2EServer(t, serverBinary, topology.serverArgs, serverPort, "")
	topology.client = startReadyE2EClient(t, "xray", clientBinary, []string{"run", "-config", clientPath}, socksPort)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("server logs:\n%s", topology.server.logs.String())
			t.Logf("client logs:\n%s", topology.client.logs.String())
		}
	})
	if err := runDownload(socksPort, target, wholeDownload); err != nil {
		t.Fatalf("SOCKS-to-server-to-target path is not ready: %v", err)
	}
	return topology
}

// downloadRequest is what a client asks of the download target.
type downloadRequest struct {
	size  int64         // bytes to send, or to echo if negative
	pause time.Duration // after each 16 KiB, a full TLS record
	reset bool          // end with a TCP reset
}

func startDownloadTarget(t testing.TB, certificate, privateKey string) *net.TCPAddr {
	t.Helper()
	pair, err := cryptotls.LoadX509KeyPair(certificate, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := cryptotls.Listen("tcp4", "127.0.0.1:0", &cryptotls.Config{
		Certificates:                []cryptotls.Certificate{pair},
		MinVersion:                  cryptotls.VersionTLS13,
		DynamicRecordSizingDisabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go serveDownload(connection.(*cryptotls.Conn))
		}
	}()
	return listener.Addr().(*net.TCPAddr)
}

// serveDownload answers a greeting before it takes the request. The answer is
// a record that comes alone, and Vision turns to direct copy at a read that
// ends with a whole record.
func serveDownload(connection *cryptotls.Conn) {
	defer connection.Close()
	var greeting [1]byte
	if _, err := io.ReadFull(connection, greeting[:]); err != nil {
		return
	}
	if _, err := connection.Write(greeting[:]); err != nil {
		return
	}
	var encoded [17]byte
	if _, err := io.ReadFull(connection, encoded[:]); err != nil {
		return
	}
	size := int64(binary.BigEndian.Uint64(encoded[:]))
	pause := time.Duration(binary.BigEndian.Uint64(encoded[8:]))
	if size < 0 {
		_, _ = io.Copy(connection, connection)
		return
	}
	block := make([]byte, 16<<10)
	for size > 0 {
		n, err := connection.Write(block[:min(size, int64(len(block)))])
		if err != nil {
			return
		}
		size -= int64(n)
		if pause > 0 {
			time.Sleep(pause)
		}
	}
	if encoded[16] != 0 {
		_ = connection.NetConn().(*net.TCPConn).SetLinger(0)
		_ = connection.NetConn().Close()
	}
}

func openDownload(socksPort int, target *net.TCPAddr, request downloadRequest) (*cryptotls.Conn, error) {
	raw, err := dialSOCKSTCPAttempt(socksPort, target.IP.String(), target.Port)
	if err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(time.Now().Add(vlessDownloadDeadline))
	connection := cryptotls.Client(raw, &cryptotls.Config{InsecureSkipVerify: true}) // #nosec G402 -- isolated test certificate
	greeting := []byte{1}
	if _, err := connection.Write(greeting); err != nil {
		raw.Close()
		return nil, err
	}
	if _, err := io.ReadFull(connection, greeting); err != nil {
		raw.Close()
		return nil, err
	}
	encoded := binary.BigEndian.AppendUint64(nil, uint64(request.size))
	encoded = binary.BigEndian.AppendUint64(encoded, uint64(request.pause))
	if request.reset {
		encoded = append(encoded, 1)
	} else {
		encoded = append(encoded, 0)
	}
	if _, err := connection.Write(encoded); err != nil {
		raw.Close()
		return nil, err
	}
	return connection, nil
}

type downloadKind int

const (
	wholeDownload downloadKind = iota
	pacedDownload
	halfClosedDownload // the client sends its FIN after the request
	resetDownload      // the target resets the connection after its last byte
	leftDownload       // the client resets the connection in the middle
	downloadKinds
)

// runDownload runs one download and returns an error unless it ended the way
// kind asks for.
func runDownload(socksPort int, target *net.TCPAddr, kind downloadKind) error {
	request := downloadRequest{size: vlessDownloadBytes, reset: kind == resetDownload}
	switch kind {
	case pacedDownload:
		request.pause = 2 * time.Millisecond
	case halfClosedDownload:
		// Three seconds in all. The timeout after a half-close, downlinkOnly, is
		// one second, so the download lives only if its traffic counts.
		request.pause = 12 * time.Millisecond
	}
	connection, err := openDownload(socksPort, target, request)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer connection.Close()
	switch kind {
	case halfClosedDownload:
		if err := connection.NetConn().(*net.TCPConn).CloseWrite(); err != nil {
			return err
		}
	case leftDownload:
		if _, err := io.CopyN(io.Discard, connection, vlessDownloadBytes/2); err != nil {
			return fmt.Errorf("before the client left: %w", err)
		}
		_ = connection.NetConn().(*net.TCPConn).SetLinger(0)
		return connection.NetConn().Close()
	}
	n, err := io.Copy(io.Discard, connection)
	if kind == resetDownload {
		// The reset may overtake bytes, and between two records it reads like an
		// end. The download only must not hang or grow.
		if isTimeout(err) || n > vlessDownloadBytes {
			return fmt.Errorf("a reset download ended with %v after %d bytes", err, n)
		}
		return nil
	}
	if err != nil || n != vlessDownloadBytes {
		return fmt.Errorf("got %d of %d bytes: %v", n, vlessDownloadBytes, err)
	}
	return nil
}

func isTimeout(err error) bool {
	var timeout net.Error
	return errors.As(err, &timeout) && timeout.Timeout()
}

// stressDownloads runs vlessDownloadStreams downloads of all kinds at once. It
// returns the most pipe descriptors that the server was seen with.
func stressDownloads(topology *stressTopology, target *net.TCPAddr) (int, error) {
	results := make(chan error, vlessDownloadStreams)
	for stream := range vlessDownloadStreams {
		kind := downloadKind(stream) % downloadKinds
		go func() {
			err := runDownload(topology.socksPort, target, kind)
			if err != nil {
				err = fmt.Errorf("download %d of kind %d: %w", stream, kind, err)
			}
			results <- err
		}()
	}
	mostPipes := 0
	sample := time.NewTicker(5 * time.Millisecond)
	defer sample.Stop()
	var failures []error
	for finished := 0; finished < vlessDownloadStreams; {
		select {
		case err := <-results:
			finished++
			if err != nil {
				failures = append(failures, err)
			}
		case <-sample.C:
			held, err := openDescriptors(topology.server.command.Process.Pid)
			if err != nil {
				sample.Stop()
				failures = append(failures, fmt.Errorf("descriptors of the server: %w", err))
			}
			mostPipes = max(mostPipes, held.pipes)
		}
	}
	return mostPipes, errors.Join(failures...)
}

// startDownloads starts downloads without an end and returns once each has
// delivered its first MiB.
func startDownloads(t *testing.T, topology *stressTopology, target *net.TCPAddr, count int) []*cryptotls.Conn {
	t.Helper()
	connections := openDownloads(t, topology.socksPort, target, count, downloadRequest{size: math.MaxInt64})
	for _, connection := range connections {
		if _, err := io.CopyN(io.Discard, connection, 1<<20); err != nil {
			t.Fatalf("start downloads: %v", err)
		}
	}
	return connections
}

// openDownloads opens count downloads at once. What the caller leaves open is
// closed when the test ends.
func openDownloads(t *testing.T, socksPort int, target *net.TCPAddr, count int, request downloadRequest) []*cryptotls.Conn {
	t.Helper()
	connections := make([]*cryptotls.Conn, count)
	failures := make([]error, count)
	var wait sync.WaitGroup
	for index := range connections {
		wait.Go(func() { connections[index], failures[index] = openDownload(socksPort, target, request) })
	}
	wait.Wait()
	t.Cleanup(func() {
		for _, connection := range connections {
			if connection != nil {
				_ = connection.Close()
			}
		}
	})
	if err := errors.Join(failures...); err != nil {
		t.Fatalf("open %d downloads: %v", count, err)
	}
	return connections
}

type descriptors struct{ sockets, pipes int }

// openDescriptors counts the sockets and pipe ends a process has open. Only
// Linux tells; elsewhere it finds none, without an error.
func openDescriptors(pid int) (descriptors, error) {
	var count descriptors
	if runtime.GOOS != "linux" {
		return count, nil
	}
	directory := fmt.Sprintf("/proc/%d/fd", pid)
	entries, err := os.ReadDir(directory)
	if err != nil {
		return count, err
	}
	for _, entry := range entries {
		link, err := os.Readlink(filepath.Join(directory, entry.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue // closed since
		}
		if err != nil {
			return count, err
		}
		switch {
		case strings.HasPrefix(link, "socket:"):
			count.sockets++
		case strings.HasPrefix(link, "pipe:"):
			count.pipes++
		}
	}
	return count, nil
}

// A server that cannot be looked into does not pass for one at rest.
func TestOpenDescriptorsOfNoProcess(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("counts descriptors on Linux only")
	}
	if count, err := openDescriptors(0); err == nil {
		t.Errorf("no process has %+v", count)
	}
	if count, err := openDescriptors(os.Getpid()); err != nil || count == (descriptors{}) {
		t.Errorf("this process has %+v, %v", count, err)
	}
}

// waitServerAtRest waits until the server has let go of all connections. The
// pipes that Go keeps for the next splice may stay.
func waitServerAtRest(t *testing.T, pid int) descriptors {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		current, err := openDescriptors(pid)
		if err != nil {
			t.Fatal(err)
		}
		if current.sockets <= serverAtRest.sockets {
			return current
		}
		if time.Now().After(deadline) {
			t.Fatalf("server still has %d sockets, at rest it has %d", current.sockets, serverAtRest.sockets)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
