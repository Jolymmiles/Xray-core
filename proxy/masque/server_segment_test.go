package masque

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	proxyman "github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/testing/servers/udp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/masque"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// synPort is the port of the last SYN, as every one is to open a connection of its own
var synPort atomic.Uint32

// synAnswer writes a SYN and returns the largest segment that the answer asks for
func synAnswer(t *testing.T, conn io.ReadWriter, src, dst string) int {
	t.Helper()
	packet, pseudo := ipPacket(src, dst), uint32(6+24)
	header := len(packet)
	if packet[0]>>4 == 4 {
		header = 20
		packet = append(packet[:20], make([]byte, 24)...)
		packet[9] = 6
		binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
		binary.BigEndian.PutUint16(packet[10:], 0)
		binary.BigEndian.PutUint16(packet[10:], ^sum(packet[:20], 0))
		pseudo = uint32(sum(packet[12:20], pseudo))
	} else {
		header = 40
		packet = append(packet[:40], make([]byte, 24)...)
		packet[6] = 6
		binary.BigEndian.PutUint16(packet[4:], 24)
		pseudo = uint32(sum(packet[8:40], pseudo))
	}
	segment := packet[header:]
	binary.BigEndian.PutUint16(segment, uint16(synPort.Add(1)))
	binary.BigEndian.PutUint16(segment[2:], 443)
	segment[12], segment[13] = 6<<4, 2
	binary.BigEndian.PutUint16(segment[14:], 65535)
	copy(segment[20:], []byte{2, 4, 1440 >> 8, 1440 & 0xff})
	binary.BigEndian.PutUint16(segment[16:], ^sum(segment, pseudo))

	type result struct {
		b   []byte
		err error
	}
	answer := make(chan result, 1)
	go func() {
		b := make([]byte, 2000)
		n, err := conn.Read(b)
		answer <- result{b[:n], err}
	}()
	_, err := conn.Write(packet)
	require.NoError(t, err)
	select {
	case r := <-answer:
		require.NoError(t, r.err)
		b := r.b
		require.GreaterOrEqual(t, len(b), header+24)
		require.Equal(t, byte(2|16), b[header+13], "not a SYN-ACK")
		require.Equal(t, []byte{2, 4}, b[header+20:header+22])
		return int(binary.BigEndian.Uint16(b[header+22:]))
	case <-time.After(5 * time.Second):
		t.Fatal("no answer to the SYN")
		return 0
	}
}

func sum(b []byte, s uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

// device is the end of the stack of a server that its tunnels are on
type device struct{ *Server }

func (d device) Read(b []byte) (int, error) {
	sizes := []int{0}
	_, err := d.dev.Read([][]byte{b}, sizes, 0)
	return sizes[0], err
}

func (d device) Write(b []byte) (int, error) { return d.dev.Write([][]byte{b}, 0) }

func newMTUServer(t *testing.T, stream *internet.MemoryStreamConfig, mtu uint32) *Server {
	t.Helper()
	ctx := runtime.ContextWithInstance(t.Context(), &runtime.Instance{})
	ctx = proxyman.ContextWithHandler(ctx, &proxyman.AlwaysOnInboundHandler{StreamSettings: stream})
	s, err := NewServer(ctx, &ServerConfig{
		Mtu:     mtu,
		Address: []string{"10.13.0.1/24", "fd00::1/64"},
		Users:   []*protocol.User{{Email: "u@example.com", Account: serial.ToTypedMessage(&Account{Password: "p"})}},
	})
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })
	return s
}

// A QUIC connection starts with packets of 1200 bytes at least and finds out later whether larger ones arrive. Until
// then the client drops what does not fit, so the segments of its first request have to
func TestServerAsksForSegmentsThatFitTheFirstPackets(t *testing.T) {
	// one byte of flags, an ID of 20 bytes, four of the number and 16 of the seal, and the head of the datagram
	const fits = 1200 - 1 - 20 - 4 - 16 - 3 - 2
	require.LessOrEqual(t, firstPacketSize, fits)
	for mtu, most := range map[uint32]int{0: 1280, 1280: 1280, 1400: 1400} {
		s := newMTUServer(t, &internet.MemoryStreamConfig{ProtocolSettings: &masque.Config{}, SecuritySettings: &tls.Config{}}, mtu)
		tunnel := newServerTunnel(newFakeTunnelConn(), nil)
		tunnel.addrs = []netip.Addr{netip.MustParseAddr("10.13.0.2"), netip.MustParseAddr("fd00::2")}
		require.True(t, s.register(tunnel))
		asked := func(most int) {
			t.Helper()
			require.Equal(t, most-40, synAnswer(t, device{s}, "10.13.0.2", "1.1.1.1"))
			require.Equal(t, most-60, synAnswer(t, device{s}, "fd00::2", "2606:4700:4700::1111"))
		}
		asked(firstPacketSize)
		// packets that come together are one beat of the tunnel
		for range tunnelBeats - 1 {
			tunnel.heard()
			tunnel.heard()
			asked(firstPacketSize)
			tunnel.beatAt = tunnel.beatAt.Add(-tunnel.beat())
		}
		tunnel.heard()
		asked(most)
		own, err := s.dev.MTU()
		require.NoError(t, err)
		require.Equal(t, most, own)
	}
}

// A client needs 18 round trips to find out what arrives when its first try is lost, and small segments cost an upload
// speed, so neither less than that nor much more is waited for
func TestTunnelBeatFollowsRoundTrip(t *testing.T) {
	tunnel := newServerTunnel(newFakeTunnelConn(), nil)
	require.Equal(t, time.Second, tunnel.beat(), "a round trip that is not known")
	var roundTrip time.Duration
	tunnel.roundTrip = func() time.Duration { return roundTrip }
	require.Equal(t, time.Second, tunnel.beat(), "a round trip that is not known yet")
	for _, roundTrip = range []time.Duration{time.Millisecond, 10 * time.Millisecond, 40 * time.Millisecond, 300 * time.Millisecond, time.Second} {
		all := (tunnelBeats - 1) * tunnel.beat()
		// what the client measures can be longer by what the server waits with an acknowledgement
		needs := 18 * (roundTrip + 25*time.Millisecond)
		require.GreaterOrEqual(t, all, needs)
		require.LessOrEqual(t, all, 2*needs)
	}
}

// Over HTTP/2 a packet of any size arrives from the start
func TestServerAsksForSmallSegmentsOverHTTP3Only(t *testing.T) {
	certificate, hash := cert.MustGenerate(nil, cert.CommonName("localhost"), cert.DNSNames("localhost"))
	for _, test := range []struct {
		alpn  string
		most  int
		beats int32
	}{{"h3", firstPacketSize, 1}, {"h2", 1280, tunnelBeats}} {
		alpn := test.alpn
		t.Run(alpn, func(t *testing.T) {
			settings := func(config *tls.Config, headers map[string]string) *internet.MemoryStreamConfig {
				config.NextProtocol = []string{alpn}
				return &internet.MemoryStreamConfig{
					ProtocolName: "masque", ProtocolSettings: &masque.Config{Path: masque.DefaultPath, Headers: headers},
					SecurityType: "tls", SecuritySettings: config,
				}
			}
			server := settings(&tls.Config{Certificate: []*tls.Certificate{tls.ParseCertificate(certificate)}}, nil)
			s := newMTUServer(t, server, 0)
			require.NoError(t, s.Start())
			ended := make(chan struct{})
			port := udp.PickPort()
			if alpn == "h2" {
				port = tcp.PickPort()
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			t.Cleanup(cancel)
			listener, err := masque.Listen(ctx, net.LocalHostIP, port, server, func(ctx context.Context, conn stat.Connection) {
				if err := s.Process(session.ContextWithInbound(ctx, &session.Inbound{}), net.Network_TCP, conn, nil); err != nil {
					t.Log("the tunnel ended: ", err)
				}
				close(ended)
			})
			require.NoError(t, err)
			t.Cleanup(func() {
				listener.Close()
				select {
				case <-ended:
				case <-time.After(5 * time.Second):
					t.Error("the tunnel did not end")
				}
			})
			login := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("u@example.com:p"))}
			conn, err := masque.Dial(ctx, net.TCPDestination(net.LocalHostIP, port), settings(&tls.Config{ServerName: "localhost", PinnedPeerCertSha256: [][]byte{hash[:]}}, login))
			require.NoError(t, err)
			t.Cleanup(func() { conn.Close() })
			require.Equal(t, test.most-40, synAnswer(t, conn, "10.13.0.2", "1.1.1.1"))
			// the SYN was the first that came
			tunnel := s.lookup(netip.MustParseAddr("10.13.0.2"))
			require.Equal(t, test.beats, tunnel.beats.Load())
			if alpn == "h3" {
				require.Less(t, tunnel.beat(), time.Second, "the round trip of the connection is not known")
			}
		})
	}
}
