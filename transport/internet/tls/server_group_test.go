package tls_test

import (
	gotls "crypto/tls"
	stdnet "net"
	"slices"
	"testing"
	"time"

	xraytls "github.com/xtls/xray-core/transport/internet/tls"
)

// A TLS inbound without curvePreferences takes a key share the fingerprint
// sent, X25519MLKEM768 or else X25519, without a HelloRetryRequest. Go 1.27.5
// ranks P-384 above X25519; that must not reach these clients, because the
// extra round trip and the group are visible on every connection.
func TestDefaultServerTakesTheKeyShareOfAFingerprint(t *testing.T) {
	for name, fingerprint := range healthFingerprints(t) {
		t.Run(name, func(t *testing.T) {
			address, result := startGroupServer(t, nil)
			rawConn, err := stdnet.Dial("tcp", address)
			if err != nil {
				t.Fatal(err)
			}
			defer rawConn.Close()
			_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
			conn, err := xraytls.UClient(rawConn, &gotls.Config{ServerName: "localhost", InsecureSkipVerify: true}, fingerprint)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(conn.HandshakeState.Hello.SupportedVersions, gotls.VersionTLS13) {
				t.Skip("offers no TLS 1.3")
			}
			if err := conn.Handshake(); err != nil {
				t.Fatal(err)
			}
			server := <-result
			if server.err != nil {
				t.Fatal(server.err)
			}
			if server.retried || (server.group != gotls.X25519MLKEM768 && server.group != gotls.X25519) {
				t.Fatalf("server took %v, HelloRetryRequest %v; want X25519MLKEM768 or X25519 without one", server.group, server.retried)
			}
		})
	}
}
