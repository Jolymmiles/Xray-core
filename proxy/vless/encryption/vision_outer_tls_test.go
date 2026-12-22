package encryption_test

import (
	gotls "crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	stdnet "net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/testing/servers/tcp"
)

const (
	visionUser       = "27848739-7e62-4138-9fd3-098a63964b6b"
	visionEncryption = "mlkem768x25519plus.native.0rtt.XKbaq1BuzJKKKPxZbwgRpn-gYQbnhrYketgezASCL1I"
	visionDecryption = "mlkem768x25519plus.native.600s.UKfUEMDdjlEnycTMBP0a08acky8vRRKSrM1MRnaYk3s"
)

type object = map[string]any

func startVisionInstance(t *testing.T, config object) *core.Instance {
	t.Helper()
	config["log"] = object{"loglevel": "none"}
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := serial.DecodeJSONConfig(strings.NewReader(string(encoded)))
	if err != nil {
		t.Fatal(err)
	}
	built, err := parsed.Build()
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(built)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	return instance
}

// dialVision opens a connection to target through a Vision client of the
// server at port, whose certificate is pinned.
func dialVision(t *testing.T, port int, fingerprint, encryption string, certificate [32]byte, target net.Destination) stdnet.Conn {
	t.Helper()
	client := startVisionInstance(t, object{"outbounds": []any{object{
		"protocol": "vless",
		"settings": object{"address": "127.0.0.1", "port": port, "id": visionUser, "flow": "xtls-rprx-vision", "encryption": encryption},
		"streamSettings": object{"network": "raw", "security": "tls", "tlsSettings": object{
			"serverName": "localhost", "fingerprint": fingerprint, "pinnedPeerCertSha256": hex.EncodeToString(certificate[:]),
		}},
	}}})
	conn, err := core.Dial(t.Context(), client, target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

// Vision asks for TLS 1.3 outside only where TLS is what it copies directly:
// with VLESS encryption the encrypted layer inside carries it, and the outer
// TLS may be 1.2 (docs/FORK.md). Without encryption the client refuses TLS
// 1.2 before it sends anything to the server.
func TestVisionOverOuterTLS12(t *testing.T) {
	generated, pin := cert.MustGenerate(nil, cert.CommonName("localhost"), cert.DNSNames("localhost"))
	certificatePEM, keyPEM := generated.ToPEM()
	echo := tcp.Server{MsgProcessor: func(payload []byte) []byte { return payload }}
	target, err := echo.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()

	for _, fingerprint := range []string{"unsafe", "chrome"} {
		t.Run("encrypted/"+fingerprint, func(t *testing.T) {
			port := int(tcp.PickPort())
			startVisionInstance(t, object{
				"inbounds": []any{object{
					"listen": "127.0.0.1", "port": port, "protocol": "vless",
					"settings": object{"clients": []any{object{"id": visionUser, "flow": "xtls-rprx-vision"}}, "decryption": visionDecryption},
					"streamSettings": object{"network": "raw", "security": "tls", "tlsSettings": object{
						"minVersion": "1.2", "maxVersion": "1.2",
						"certificates": []any{object{"certificate": strings.Split(string(certificatePEM), "\n"), "key": strings.Split(string(keyPEM), "\n")}},
					}},
				}},
				"outbounds": []any{object{"protocol": "freedom", "settings": object{"firewall": []any{object{"action": "allow"}}}}},
			})
			conn := dialVision(t, port, fingerprint, visionEncryption, pin, target)
			for i := range 3 {
				sent := fmt.Sprintf("payload %d", i)
				if _, err := conn.Write([]byte(sent)); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(sent))
				if _, err := io.ReadFull(conn, got); err != nil || string(got) != sent {
					t.Fatalf("echo %q, %v, want %q", got, err, sent)
				}
			}
		})
		t.Run("plain/"+fingerprint, func(t *testing.T) {
			pair, err := gotls.X509KeyPair(certificatePEM, keyPEM)
			if err != nil {
				t.Fatal(err)
			}
			listener, err := gotls.Listen("tcp", "127.0.0.1:0", &gotls.Config{
				Certificates: []gotls.Certificate{pair}, MinVersion: gotls.VersionTLS12, MaxVersion: gotls.VersionTLS12,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			type result struct {
				version uint16
				sent    int
			}
			accepted := make(chan result, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				sent, _ := io.Copy(io.Discard, conn)
				accepted <- result{conn.(*gotls.Conn).ConnectionState().Version, int(sent)}
			}()
			conn := dialVision(t, listener.Addr().(*stdnet.TCPAddr).Port, fingerprint, "none", pin, target)
			_, _ = conn.Write([]byte("payload"))
			if _, err := conn.Read(make([]byte, 1)); err == nil {
				t.Fatal("the client accepted TLS 1.2 outside")
			}
			if got := <-accepted; got != (result{version: gotls.VersionTLS12}) {
				t.Fatalf("the server got %d bytes over TLS version %#x, want none over TLS 1.2", got.sent, got.version)
			}
		})
	}
}
