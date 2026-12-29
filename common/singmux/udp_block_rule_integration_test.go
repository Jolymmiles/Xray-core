//go:build integration

package singmux_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestUDPBlockRuleProcessMatrix sends a UDP session to an allowed port first
// and then to one a routing rule blocks: the datagram must not arrive, and the
// session goes on.
func TestUDPBlockRuleProcessMatrix(t *testing.T) {
	if testing.Short() {
		t.Skip("process-level UDP block rule matrix")
	}
	workDir := t.TempDir()
	binaries := buildE2EBinaries(t, workDir)
	certificate, privateKey := generateCertificate(t, workDir)
	tcpEcho := startTCPEcho(t).(*net.TCPAddr)
	allowed := startUDPEcho(t).(*net.UDPAddr)

	for _, protocol := range []string{"hysteria", "vless"} {
		for _, peer := range []string{"xray", "sing-box", "mihomo"} {
			t.Run(protocol+"/"+peer, func(t *testing.T) {
				blocked, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer blocked.Close()
				blockedAddr := blocked.LocalAddr().(*net.UDPAddr)

				scenarioDir := filepath.Join(workDir, strings.ReplaceAll(t.Name(), "/", "-"))
				if err := os.MkdirAll(scenarioDir, 0o700); err != nil {
					t.Fatal(err)
				}
				certificate := copyScenarioFile(t, certificate, filepath.Join(scenarioDir, "server.crt"))
				privateKey := copyScenarioFile(t, privateKey, filepath.Join(scenarioDir, "server.key"))
				socksPort := freeTCPUDPPort(t)
				var serverConfig, clientConfig []byte
				var clientBinary string
				var clientArgs []string
				if protocol == "hysteria" {
					serverPort := freeUDPPort(t)
					serverConfig = xrayHysteriaServerConfig(t, serverPort, certificate, privateKey, false)
					clientBinary, clientArgs, clientConfig = hysteriaClientConfig(t, binaries, peer, serverPort, socksPort, certificate, false)
				} else {
					serverPort := freeTCPPort(t)
					serverConfig = xrayVLESSTCPConfig(t, true, serverPort, 0, "tls", "", certificate, privateKey, "")
					clientBinary, clientArgs, clientConfig = vlessTCPClientConfig(t, binaries, peer, serverPort, socksPort, "tls", "", certificate)
					clientConfig = []byte(strings.NewReplacer(
						`"udp": false`, `"udp": true`,
						"    network: tcp\n", "    network: tcp\n    udp: true\n    packet-encoding: xudp\n",
					).Replace(string(clientConfig)))
				}
				serverPath := filepath.Join(scenarioDir, "server.json")
				writeConfig(t, serverPath, blockUDPPort(t, serverConfig, blockedAddr.Port))
				server := startE2EProcess(t, binaries.xray, "run", "-config", serverPath)
				clientPath := filepath.Join(scenarioDir, "client"+configExtension(peer, peer == "xray"))
				clientArgs = replaceConfigPath(clientArgs, clientPath)
				writeConfig(t, clientPath, clientConfig)
				client := startReadyE2EClient(t, peer, clientBinary, clientArgs, socksPort)
				t.Cleanup(func() {
					if t.Failed() {
						t.Logf("server logs:\n%s", server.logs.String())
						t.Logf("client logs:\n%s", client.logs.String())
					}
				})
				waitSOCKSTCPForwarding(t, client, socksPort, tcpEcho)

				association := openSOCKSUDPAssociation(t, socksPort)
				if err := association.exchange(allowed, []byte("first")); err != nil {
					t.Fatal(err)
				}
				packet := append(appendSOCKSUDPAddress([]byte{0, 0, 0}, blockedAddr), "blocked"...)
				if _, err := association.udp.WriteToUDP(packet, association.relay); err != nil {
					t.Fatal(err)
				}
				// The server says so when it drops the first one.
				buffer := make([]byte, 64)
				for deadline := time.Now().Add(5 * time.Second); !strings.Contains(server.logs.String(), "dropping the datagrams of this UDP session"); {
					if time.Now().After(deadline) {
						t.Fatal("the server did not drop the datagram")
					}
					if err := blocked.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
						t.Fatal(err)
					}
					if n, _, err := blocked.ReadFromUDP(buffer); err == nil {
						t.Fatalf("%q reached the blocked port", buffer[:n])
					} else if !errors.Is(err, os.ErrDeadlineExceeded) {
						t.Fatal(err)
					}
				}
				// The session goes on.
				if err := association.exchange(allowed, []byte("last")); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

// blockUDPPort adds a rule to the configuration of a server that blocks port.
func blockUDPPort(t *testing.T, encoded []byte, port int) []byte {
	t.Helper()
	var config map[string]any
	if err := json.Unmarshal(encoded, &config); err != nil {
		t.Fatal(err)
	}
	config["outbounds"] = append(config["outbounds"].([]any), map[string]any{"tag": "block", "protocol": "blackhole"})
	config["log"] = map[string]any{"loglevel": "info"}
	config["routing"] = map[string]any{"rules": []any{
		map[string]any{"type": "field", "network": "udp", "port": fmt.Sprint(port), "outboundTag": "block"},
	}}
	encoded, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
