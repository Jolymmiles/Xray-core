//go:build integration && stress && performance

package singmux_test

import (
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

	for _, protocol := range []string{"hysteria", "vless"} {
		t.Run(protocol, func(t *testing.T) {
			rss := make([][]uint64, len(servers))
			for round := range silentRounds {
				var ready, measured sync.WaitGroup
				var processes []*e2eProcess
				ready.Add(len(servers))
				for i, server := range servers {
					scenarioDir := filepath.Join(workDir, strings.ReplaceAll(t.Name(), "/", "-"), server.name+string(rune('0'+round)))
					if err := os.MkdirAll(scenarioDir, 0o700); err != nil {
						t.Fatal(err)
					}
					process, client, socksPort := startSilentTopology(t, scenarioDir, protocol, server.binary, binaries, certificate, privateKey)
					processes = append(processes, client, process)
					measured.Go(func() {
						connections, err := openSilentConnections(socksPort, source)
						defer func() {
							for _, connection := range connections {
								connection.Close()
							}
						}()
						ready.Done()
						if err != nil {
							t.Errorf("%s: %v", server.name, err)
							return
						}
						ready.Wait()
						time.Sleep(2 * time.Second) // the servers have been silent as long
						rss[i] = append(rss[i], captureProcessResources(t, process.command.Process.Pid).rssKiB)
					})
				}
				measured.Wait()
				for _, process := range processes {
					stopE2EProcess(t, process)
				}
				if t.Failed() {
					return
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
	if protocol == "hysteria" {
		serverPort := freeUDPPort(t)
		serverConfig = xrayHysteriaServerConfig(t, serverPort, certificate, privateKey, false)
		clientBinary, clientArgs, clientConfig = hysteriaClientConfig(t, binaries, "mihomo", serverPort, socksPort, certificate, false)
	} else {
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
// nothing.
func startSilentSource(t *testing.T) *net.TCPAddr {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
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
			go func() {
				defer connection.Close()
				if _, err := connection.Write(make([]byte, silentDownload)); err == nil {
					_, _ = io.Copy(io.Discard, connection)
				}
			}()
		}
	}()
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
