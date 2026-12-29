//go:build integration && stress && performance

package singmux_test

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	// silentConnectionsRevision is the server before ReadVReader waited
	// without buffers; XRAY_SILENT_BASELINE overrides it.
	silentConnectionsRevision = "7e7afd3da6072f7ad300325e0c6482ded04b4faa"
	silentConnections         = 1000
	silentDownload            = 1000 << 10
	silentRounds              = 5
	// silentTimeout ends a connection of a round, which takes some 12 s.
	silentTimeout = 2 * time.Minute
)

// TestSilentConnectionsMemoryAgainstBaseline reports the RSS of a baseline and
// a candidate server, side by side, with connections open that are silent after
// a download, through a Mihomo client. It is a diagnostic without a limit; its
// results are in common/buf/BASELINE.md.
func TestSilentConnectionsMemoryAgainstBaseline(t *testing.T) {
	workDir := t.TempDir()
	binaries := buildE2EBinaries(t, workDir)
	revision := silentConnectionsRevision
	if override := os.Getenv("XRAY_SILENT_BASELINE"); override != "" {
		revision = override
	}
	servers := []struct{ name, binary string }{
		{"baseline", buildXrayRevision(t, workDir, "silent-baseline", revision)},
		{"candidate", binaries.xray},
	}
	certificate, privateKey := generateCertificate(t, workDir)
	source := startSilentSource(t)

	for _, protocol := range []string{"hysteria", "vless", "trojan"} {
		t.Run(protocol, func(t *testing.T) {
			rss := make([][]uint64, len(servers))
			for round := range silentRounds {
				processes := make([]*e2eProcess, len(servers))
				clients := make([]*e2eProcess, len(servers))
				socksPorts := make([]int, len(servers))
				for i, server := range servers {
					scenarioDir := filepath.Join(workDir, strings.ReplaceAll(t.Name(), "/", "-"), server.name+string(rune('0'+round)))
					if err := os.MkdirAll(scenarioDir, 0o700); err != nil {
						t.Fatal(err)
					}
					processes[i], clients[i], socksPorts[i] = startSilentTopology(t, scenarioDir, protocol, server.binary, binaries, certificate, privateKey)
				}

				connections := make([][]net.Conn, len(servers))
				failures := make([]error, len(servers))
				var downloads sync.WaitGroup
				for i := range servers {
					downloads.Go(func() { connections[i], failures[i] = openSilentConnections(socksPorts[i], source) })
				}
				downloads.Wait()
				t.Cleanup(func() { closeSilentConnections(connections) })
				if err := errors.Join(failures...); err != nil {
					t.Fatal(err)
				}
				time.Sleep(2 * time.Second) // the servers have been silent as long
				for i, process := range processes {
					rss[i] = append(rss[i], captureProcessResources(t, process.command.Process.Pid).rssKiB)
				}
				for i, server := range servers { // a server that has let go of them needs less
					if err := echoOverSilentConnections(connections[i]); err != nil {
						t.Fatalf("%s: a connection was gone when the memory was read: %v", server.name, err)
					}
				}
				closeSilentConnections(connections)
				for _, process := range append(clients, processes...) {
					stopE2EProcess(t, process)
				}
			}
			for i, server := range servers {
				slices.Sort(rss[i])
				t.Logf("%s, %s: median %d MB of %d rounds, %d to %d", protocol, server.name, rss[i][len(rss[i])/2]>>10, len(rss[i]), rss[i][0]>>10, rss[i][len(rss[i])-1]>>10)
			}
		})
	}
}

func startSilentTopology(t *testing.T, dir, protocol, serverBinary string, binaries e2eBinaries, certificate, privateKey string) (server, client *e2eProcess, socksPort int) {
	t.Helper()
	certificate = copyScenarioFile(t, certificate, filepath.Join(dir, "server.crt"))
	privateKey = copyScenarioFile(t, privateKey, filepath.Join(dir, "server.key"))
	socksPort = freeTCPUDPPort(t)
	var serverConfig, clientConfig []byte
	var clientBinary string
	var clientArgs []string
	switch protocol {
	case "hysteria":
		serverPort := freeUDPPort(t)
		serverConfig = xrayHysteriaServerConfig(t, serverPort, certificate, privateKey, false)
		clientBinary, clientArgs, clientConfig = hysteriaClientConfig(t, binaries, "mihomo", serverPort, socksPort, certificate, false)
	case "trojan":
		serverPort := freeTCPPort(t)
		serverConfig = largeDatagramServerConfig(t, "trojan", serverPort, certificate, privateKey)
		clientBinary, clientArgs, clientConfig = binaries.mihomo, []string{"-d", ".", "-f", "client.yaml"}, largeDatagramMihomoConfig("trojan", false, serverPort, socksPort)
	default:
		serverPort := freeTCPPort(t)
		serverConfig = xrayVLESSTCPConfig(t, true, serverPort, 0, "tls", "", certificate, privateKey, "")
		clientBinary, clientArgs, clientConfig = vlessTCPClientConfig(t, binaries, "mihomo", serverPort, socksPort, "tls", "", certificate)
	}
	serverPath := filepath.Join(dir, "server.json")
	writeConfig(t, serverPath, serverConfig)
	server = startE2EProcess(t, serverBinary, "run", "-config", serverPath)
	clientPath := filepath.Join(dir, "client"+configExtension("mihomo", false))
	clientArgs = replaceConfigPath(clientArgs, clientPath)
	writeConfig(t, clientPath, clientConfig)
	client = startReadyE2EClient(t, "mihomo", clientBinary, clientArgs, socksPort)
	waitSOCKSTCPForwarding(t, client, socksPort, startTCPEcho(t).(*net.TCPAddr))
	return server, client, socksPort
}

// startSilentSource serves connections that give silentDownload bytes and then
// only what they get.
func startSilentSource(t *testing.T) *net.TCPAddr {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var serving sync.WaitGroup
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(func() {
		stop()
		_ = listener.Close()
		serving.Wait()
	})
	serving.Go(func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			serving.Go(func() {
				defer connection.Close()
				defer context.AfterFunc(ctx, func() { connection.Close() })()
				if err := connection.SetDeadline(time.Now().Add(silentTimeout)); err != nil {
					return
				}
				if _, err := connection.Write(make([]byte, silentDownload)); err == nil {
					_, _ = io.Copy(connection, connection)
				}
			})
		}
	})
	return listener.Addr().(*net.TCPAddr)
}

// openSilentConnections opens the connections, 32 at a time, and takes the
// download of each.
func openSilentConnections(socksPort int, source *net.TCPAddr) ([]net.Conn, error) {
	var mu sync.Mutex
	var open []net.Conn
	var failure error
	var group sync.WaitGroup
	slots := make(chan struct{}, 32)
	for range silentConnections {
		group.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			connection, err := dialSOCKSTCPAttempt(socksPort, source.IP.String(), source.Port)
			if err == nil {
				err = connection.SetDeadline(time.Now().Add(silentTimeout))
			}
			if err == nil {
				_, err = io.CopyN(io.Discard, connection, silentDownload)
			}
			mu.Lock()
			defer mu.Unlock()
			if connection != nil {
				open = append(open, connection)
			}
			if err != nil {
				failure = err
			}
		})
	}
	group.Wait()
	return open, failure
}

// echoOverSilentConnections sends a byte over each connection and takes it back,
// 32 at a time.
func echoOverSilentConnections(connections []net.Conn) error {
	failures := make([]error, len(connections))
	var group sync.WaitGroup
	slots := make(chan struct{}, 32)
	for i, connection := range connections {
		group.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			sent, got := [1]byte{byte(i)}, [1]byte{}
			if _, failures[i] = connection.Write(sent[:]); failures[i] != nil {
				return
			}
			if _, failures[i] = io.ReadFull(connection, got[:]); failures[i] == nil && got != sent {
				failures[i] = errors.New("the echo is another byte")
			}
		})
	}
	group.Wait()
	return cmp.Or(failures...)
}

func closeSilentConnections(servers [][]net.Conn) {
	for _, connections := range servers {
		for _, connection := range connections {
			_ = connection.Close()
		}
	}
}
