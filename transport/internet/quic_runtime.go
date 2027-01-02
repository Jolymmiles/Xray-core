package internet

import (
	"crypto/tls"
	stdnet "net"
	"sync"
	"time"

	quic "github.com/apernet/quic-go"
)

// PrepareQUICClient applies Xray's QUIC client defaults without mutating a TLS
// configuration that may be shared by concurrent dials.
func PrepareQUICClient(conn stdnet.PacketConn, config *quic.Config, tlsConfig *tls.Config, params *QuicParams) (*quic.Transport, *tls.Config) {
	if params == nil {
		params = &QuicParams{}
	}
	config.ChromeParrot = !params.DisableChromeParrot
	transport := &quic.Transport{Conn: conn, DisableGSO: params.DisableGSO}
	clientTLS := tlsConfig.Clone()
	if config.ChromeParrot {
		transport.ConnectionIDGenerator = quic.ZeroLengthConnectionIDGenerator{}
		clientTLS.GetCertificate = nil
	}
	return transport, clientTLS
}

// NewQUICTransport creates a server transport with config-controlled GSO.
func NewQUICTransport(conn stdnet.PacketConn, params *QuicParams) *quic.Transport {
	if params == nil {
		params = &QuicParams{}
	}
	return &quic.Transport{Conn: conn, DisableGSO: params.DisableGSO}
}

// quicCloseTimeout is how long a listener that closes may take to tell its clients.
const quicCloseTimeout = time.Second

// LimitQUICClose is for a listener that begins to close and leaves the socket
// for last. QUIC waits until each connection is told, one in its handshake too,
// and the noise mask may hold that back for minutes. So the socket closes after
// a second, which ends the writes, or when the returned function is called.
func LimitQUICClose(socket stdnet.PacketConn) func() error {
	closeSocket := sync.OnceValue(socket.Close)
	tooLong := time.AfterFunc(quicCloseTimeout, func() { _ = closeSocket() })
	return func() error {
		tooLong.Stop()
		return closeSocket()
	}
}
