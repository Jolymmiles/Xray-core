//go:build integration

package singmux_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// hysteriaPortRange is how many ports the inbound of the test listens on.
const hysteriaPortRange = 10

// TestHysteriaPortRangeProcessMatrix has clients that change the server port
// every 5 s, the shortest interval they take, on an inbound with a range of
// ports: a connection that is open and new ones must work through the changes.
func TestHysteriaPortRangeProcessMatrix(t *testing.T) {
	if testing.Short() {
		t.Skip("process-level Hysteria port range matrix")
	}
	if runtime.GOOS != "linux" {
		t.Skip("one listener for several ports needs Linux")
	}
	workDir := t.TempDir()
	binaries := buildE2EBinaries(t, workDir)
	certificate, privateKey := generateCertificate(t, workDir)
	tcpEcho := startTCPEcho(t).(*net.TCPAddr)

	// Every scenario has ports of its own: they run at the same time.
	next := freePortBlock(t, 6*(hysteriaPortRange+1))
	for _, obfs := range []string{"plain", "gecko"} {
		for _, peer := range []string{"xray", "sing-box", "mihomo"} {
			first, socksPort := next, next+hysteriaPortRange
			next = socksPort + 1
			t.Run(obfs+"/"+peer, func(t *testing.T) {
				t.Parallel() // most of it is waiting for the changes
				scenarioDir := filepath.Join(workDir, strings.ReplaceAll(t.Name(), "/", "-"))
				if err := os.MkdirAll(scenarioDir, 0o700); err != nil {
					t.Fatal(err)
				}
				certificate := copyScenarioFile(t, certificate, filepath.Join(scenarioDir, "server.crt"))
				privateKey := copyScenarioFile(t, privateKey, filepath.Join(scenarioDir, "server.key"))
				serverPath := filepath.Join(scenarioDir, "server.json")
				writeConfig(t, serverPath, editConfig(t, xrayHysteriaServerConfig(t, first, certificate, privateKey, obfs == "gecko"), func(config map[string]any) {
					config["inbounds"].([]any)[0].(map[string]any)["port"] = fmt.Sprintf("%d-%d", first, first+hysteriaPortRange-1)
				}))
				server := startE2EProcess(t, binaries.xray, "run", "-config", serverPath)
				clientBinary, clientArgs, clientConfig := hysteriaClientConfig(t, binaries, peer, first, socksPort, certificate, obfs == "gecko")
				clientPath := filepath.Join(scenarioDir, "client"+configExtension(peer, peer == "xray"))
				clientArgs = replaceConfigPath(clientArgs, clientPath)
				writeConfig(t, clientPath, hopHysteriaPorts(t, peer, clientConfig, first))
				client := startReadyE2EClient(t, peer, clientBinary, clientArgs, socksPort)
				t.Cleanup(func() {
					if t.Failed() {
						t.Logf("server logs:\n%s", server.logs.String())
						t.Logf("client logs:\n%s", client.logs.String())
					}
				})
				waitSOCKSTCPForwarding(t, client, socksPort, tcpEcho)

				kept := dialSOCKSTCP(t, socksPort, "127.0.0.1", tcpEcho.Port)
				defer kept.Close()
				for start := time.Now(); time.Since(start) < 17*time.Second; time.Sleep(500 * time.Millisecond) {
					if err := echoOnce(kept); err != nil {
						t.Fatalf("the open connection after %v: %v", time.Since(start), err)
					}
					fresh, err := dialSOCKSTCPAttempt(socksPort, "127.0.0.1", tcpEcho.Port)
					if err != nil {
						t.Fatalf("a new connection after %v: %v", time.Since(start), err)
					}
					err = echoOnce(fresh)
					fresh.Close()
					if err != nil {
						t.Fatalf("a new connection after %v: %v", time.Since(start), err)
					}
				}
			})
		}
	}
}

func echoOnce(connection net.Conn) error {
	if err := connection.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	sent := []byte(time.Now().Format(time.RFC3339Nano))
	if _, err := connection.Write(sent); err != nil {
		return err
	}
	got := make([]byte, len(sent))
	if _, err := io.ReadFull(connection, got); err != nil {
		return err
	}
	if !bytes.Equal(got, sent) {
		return fmt.Errorf("the echo of %q is %q", sent, got)
	}
	return nil
}

// freePortBlock returns the first of count adjacent ports of 127.0.0.1 that
// were free just now for TCP and UDP.
func freePortBlock(t *testing.T, count int) int {
	t.Helper()
	for range 100 {
		first := freeTCPUDPPort(t)
		var held []io.Closer
		for port := first; port < first+count && port < 65536; port++ {
			address := fmt.Sprintf("127.0.0.1:%d", port)
			packets, err := net.ListenPacket("udp4", address)
			if err != nil {
				break
			}
			held = append(held, packets)
			listener, err := net.Listen("tcp4", address)
			if err != nil {
				break
			}
			held = append(held, listener)
		}
		for _, socket := range held {
			_ = socket.Close()
		}
		if len(held) == 2*count {
			return first
		}
	}
	t.Fatalf("no %d adjacent free ports", count)
	return 0
}

func editConfig(t *testing.T, encoded []byte, edit func(map[string]any)) []byte {
	t.Helper()
	var config map[string]any
	if err := json.Unmarshal(encoded, &config); err != nil {
		t.Fatal(err)
	}
	edit(config)
	encoded, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// hopHysteriaPorts makes a client change its server port every 5 s.
func hopHysteriaPorts(t *testing.T, peer string, config []byte, first int) []byte {
	t.Helper()
	last := first + hysteriaPortRange - 1
	switch peer {
	case "xray":
		return editConfig(t, config, func(config map[string]any) {
			finalmask := config["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)["finalmask"].(map[string]any)
			masks, _ := finalmask["udp"].([]any)
			finalmask["udp"] = append(masks, map[string]any{"type": "udphop", "settings": map[string]any{
				"mode": "intervalLocal,intervalRemote", "interval": 5, "remotePorts": fmt.Sprintf("%d-%d", first, last),
			}})
		})
	case "sing-box":
		return editConfig(t, config, func(config map[string]any) {
			outbound := config["outbounds"].([]any)[0].(map[string]any)
			delete(outbound, "server_port")
			outbound["server_ports"] = []string{fmt.Sprintf("%d:%d", first, last)}
			outbound["hop_interval"] = "5s"
		})
	default:
		port := fmt.Sprintf("    port: %d\n", first)
		if !strings.Contains(string(config), port) {
			t.Fatalf("no port in the Mihomo configuration:\n%s", config)
		}
		return []byte(strings.Replace(string(config), port, fmt.Sprintf("%s    ports: %d-%d\n    hop-interval: 5\n", port, first, last), 1))
	}
}
