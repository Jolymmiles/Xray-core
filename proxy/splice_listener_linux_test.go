//go:build linux

package proxy_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	gotls "crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/singmux"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/header/custom"
	"github.com/xtls/xray-core/transport/internet/finalmask/proxyprotocol"
	"github.com/xtls/xray-core/transport/internet/raw"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	xproxy "golang.org/x/net/proxy"
)

const (
	spliceUser   = "11111111-1111-1111-1111-111111111111"
	spliceEmail  = "splice@example.test"
	spliceHeader = "PROXY TCP4 198.51.100.7 203.0.113.1 12345 443\r\n"
	spliceMask   = "MASK"
)

// The raw listener wraps an accepted connection in carriers of its peer, below
// TLS and masks as well. The raw copy has to reach the socket under all of
// them, and the peer has to stay readable on the connection itself.
func TestUnwrapRawConnReachesTheAcceptedSocket(t *testing.T) {
	generated, _ := cert.MustGenerate(nil, cert.CommonName("example.test"), cert.DNSNames("example.test"))
	certificate := tls.ParseCertificate(generated)
	for _, test := range []struct {
		name    string
		masks   []internet.TCPMask // the last one is the closest to the socket
		sockopt bool               // acceptProxyProtocol
		secured bool
		unix    bool
	}{
		{name: "plain"},
		{name: "tls", secured: true},
		{name: "sockopt PROXY header", sockopt: true},
		{name: "tls over a sockopt PROXY header", sockopt: true, secured: true},
		{name: "proxy-protocol mask", masks: []internet.TCPMask{&proxyprotocol.Config{}}},
		{name: "custom mask over a PROXY header", masks: []internet.TCPMask{&custom.TCPConfig{}, &proxyprotocol.Config{}}},
		{name: "tls over a custom mask over a PROXY header", masks: []internet.TCPMask{&custom.TCPConfig{}, &proxyprotocol.Config{}}, secured: true},
		{name: "unix", unix: true},
		{name: "tls over unix", unix: true, secured: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			settings := &internet.MemoryStreamConfig{ProtocolName: "tcp", ProtocolSettings: &raw.Config{}}
			settings.SocketSettings = &internet.SocketConfig{AcceptProxyProtocol: test.sockopt}
			settings.FinalMask = internet.NewFinalMask(test.masks, nil, settings.SocketSettings)
			if test.secured {
				settings.SecurityType = "tls"
				settings.SecuritySettings = &tls.Config{Certificate: []*tls.Certificate{certificate}}
			}
			proxied := test.sockopt || settings.FinalMask.AcceptsProxyProtocol()
			network, address, port, wantPeer := "tcp", net.Address(net.LocalHostIP), net.Port(0), "127.0.0.1"
			if test.unix {
				network, address, wantPeer = "unix", net.DomainAddress(filepath.Join(t.TempDir(), "s")), "0.0.0.0"
			} else {
				port = net.Port(freeSpliceTestPorts(t, 1)[0])
			}
			accepted := make(chan stat.Connection, 1)
			listener, err := raw.ListenTCP(t.Context(), address, port, settings, func(_ context.Context, conn stat.Connection) { accepted <- conn })
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			dial := stdnet.JoinHostPort("127.0.0.1", port.String())
			if test.unix {
				dial = address.Domain()
			}
			client, err := stdnet.Dial(network, dial)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if proxied {
				if _, err := io.WriteString(client, spliceHeader); err != nil {
					t.Fatal(err)
				}
			}

			var conn stat.Connection
			select {
			case conn = <-accepted:
			case <-time.After(5 * time.Second):
				t.Fatal("nothing accepted")
			}
			defer conn.Close()
			// As the inbound worker does with traffic statistics on.
			counted := &stat.CounterConnection{Connection: conn}
			socket, _, _ := proxy.UnwrapRawConn(counted)
			_, isTCP := socket.(*stdnet.TCPConn)
			_, isUnix := socket.(*stdnet.UnixConn)
			if isTCP == test.unix || isUnix != test.unix {
				t.Fatalf("UnwrapRawConn() = %T, want the %s socket", socket, network)
			}
			if socket.LocalAddr().String() != client.RemoteAddr().String() {
				t.Fatalf("UnwrapRawConn() is on %v, want %v", socket.LocalAddr(), client.RemoteAddr())
			}
			if got, want := proxy.IsRAWTransportWithoutSecurity(counted), !test.secured; got != want {
				t.Fatalf("IsRAWTransportWithoutSecurity() = %t, want %t", got, want)
			}
			peer, ok := net.PhysicalPeer(conn)
			if !ok || peer.(*net.TCPAddr).IP.String() != wantPeer {
				t.Fatalf("PhysicalPeer() = %v, %t, want %s", peer, ok, wantPeer)
			}
			if source, ok := net.AcceptedProxyPeer(conn); ok != proxied || ok && source.String() != "198.51.100.7" {
				t.Fatalf("AcceptedProxyPeer() = %v, %t", source, ok)
			}
		})
	}
}

// spliceLog counts the copies that CopyRawConnIfExist hands to splice(2).
type spliceLog struct{ splices atomic.Int64 }

func (l *spliceLog) Handle(msg log.Message) {
	if strings.Contains(msg.String(), "CopyRawConn splice") {
		l.splices.Add(1)
	}
}

type discardLog struct{}

func (discardLog) Handle(log.Message) {}

type spliceServer struct {
	*core.Instance
	log   *spliceLog
	ports map[string]int
	tls   *gotls.Config
}

func freeSpliceTestPorts(t *testing.T, count int) []int {
	t.Helper()
	ports := make([]int, count)
	for i := range ports {
		listener, err := stdnet.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close() // all held until every port is chosen
		ports[i] = listener.Addr().(*stdnet.TCPAddr).Port
	}
	return ports
}

// startSpliceServer runs one Xray instance with real listeners. Its "vision"
// port is a SOCKS inbound of a VLESS client that reaches the instance's own
// VLESS Vision inbound over TLS. The "idle" ports use a connIdle of a second.
func startSpliceServer(t *testing.T) *spliceServer {
	t.Helper()
	names := []string{
		"socks", "slow", "deep", "proxied", "vision", "idle", "vision-idle", "vless", "vless-idle", "vmess", "ss2022",
		"masked", "guarded-by-header", "guarded-by-mask",
		"secured-socks", "secured-forward", "forward-target", "chained-socks", "vision-chained", "smux", "smux-server",
	}
	ports := make(map[string]int, len(names))
	for i, port := range freeSpliceTestPorts(t, len(names)) {
		ports[names[i]] = port
	}
	certificate, _ := cert.MustGenerate(nil, cert.CommonName("example.test"), cert.DNSNames("example.test"))
	certificatePEM, keyPEM := certificate.ToPEM()
	keyPair, err := gotls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(certificate.Certificate)

	type m = map[string]any
	inbound := func(name, protocol string, settings, stream m) m {
		return m{"listen": "127.0.0.1", "port": ports[name], "tag": name, "protocol": protocol, "settings": settings, "streamSettings": stream}
	}
	serverTLS := m{"security": "tls", "tlsSettings": m{"certificates": []any{m{
		"certificate": strings.Split(string(certificatePEM), "\n"), "key": strings.Split(string(keyPEM), "\n"),
	}}}}
	vless := m{"decryption": "none", "clients": []any{m{"id": spliceUser, "email": spliceEmail, "flow": "xtls-rprx-vision"}}}
	clientTLS := func() m {
		return m{"security": "tls", "tlsSettings": m{"serverName": "example.test", "pinnedPeerCertSha256": hex.EncodeToString(pin[:])}}
	}
	client := func(tag, server string) m {
		return m{
			"tag": tag, "protocol": "vless", "streamSettings": clientTLS(),
			"settings": m{"address": "127.0.0.1", "port": ports[server], "id": spliceUser, "encryption": "none", "flow": "xtls-rprx-vision"},
		}
	}
	chained := func(outbound m) m {
		outbound["streamSettings"].(m)["sockopt"] = m{"dialerProxy": "direct"}
		return outbound
	}
	route := func(outbound string, inbounds ...string) m {
		return m{"type": "field", "inboundTag": inbounds, "outboundTag": outbound}
	}
	allow := []any{m{"action": "allow"}}
	forward := m{"address": "127.0.0.1", "port": ports["forward-target"], "network": "tcp"}
	proxyMask := m{"type": "proxy-protocol"}
	customMask := m{"type": "header-custom", "settings": m{"clients": []any{[]any{m{"packet": spliceMask, "type": "str"}}}}}
	config, err := json.Marshal(m{
		"log":   m{"loglevel": "debug"},
		"stats": m{},
		"policy": m{
			"levels": m{"0": m{"statsUserUplink": true, "statsUserDownlink": true}, "1": m{"connIdle": 1}},
			"system": m{"statsInboundDownlink": true, "statsOutboundDownlink": true},
		},
		"inbounds": []any{
			inbound("socks", "socks", m{}, nil),
			// SO_SNDBUF, so that a slow reader holds up the copy at once.
			inbound("slow", "socks", m{}, m{"sockopt": m{"customSockopt": []any{m{"type": "int", "level": "1", "opt": "7", "value": "65536"}}}}),
			// Linux wakes a writer when a third of this is free again.
			inbound("deep", "socks", m{}, m{"sockopt": m{"customSockopt": []any{m{"type": "int", "level": "1", "opt": "7", "value": "212992"}}}}),
			inbound("proxied", "socks", m{}, m{"sockopt": m{"acceptProxyProtocol": true}}),
			inbound("vision", "socks", m{}, nil),
			inbound("idle", "socks", m{}, nil),
			inbound("vision-idle", "socks", m{}, nil),
			inbound("vless", "vless", vless, serverTLS),
			inbound("vless-idle", "vless", vless, serverTLS),
			inbound("vmess", "vmess", m{"clients": []any{m{"id": spliceUser}}}, nil),
			inbound("secured-socks", "socks", m{}, serverTLS),
			inbound("secured-forward", "dokodemo-door", forward, serverTLS),
			inbound("masked", "socks", m{}, m{"finalmask": m{"tcp": []any{customMask, proxyMask}}}),
			inbound("guarded-by-header", "dokodemo-door", forward, m{"sockopt": m{"acceptProxyProtocol": true}}),
			inbound("guarded-by-mask", "dokodemo-door", forward, m{"finalmask": m{"tcp": []any{customMask}}}),
			inbound("chained-socks", "socks", m{}, nil),
			inbound("vision-chained", "socks", m{}, nil),
			inbound("smux", "socks", m{}, nil),
			inbound("ss2022", "shadowsocks", m{"method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA==", "network": "tcp"}, nil),
		},
		"outbounds": []any{
			m{"tag": "direct", "protocol": "freedom", "settings": m{"firewall": allow}},
			m{"tag": "direct-idle", "protocol": "freedom", "settings": m{"firewall": allow, "userLevel": 1}},
			client("client", "vless"),
			client("client-idle", "vless-idle"),
			chained(client("client-chained", "vless")),
			chained(m{"tag": "socks-chained", "protocol": "socks", "settings": m{"address": "127.0.0.1", "port": ports["secured-socks"]}, "streamSettings": clientTLS()}),
			m{"tag": "smux", "protocol": "freedom", "settings": m{"redirect": fmt.Sprintf("127.0.0.1:%d", ports["smux-server"]), "firewall": allow}, "smux": m{"enabled": true, "protocol": "smux", "maxConnections": 1}},
		},
		"routing": m{"rules": []any{
			route("client", "vision"), route("client-idle", "vision-idle"),
			route("client-chained", "vision-chained"), route("socks-chained", "chained-socks"), route("smux", "smux"),
			route("direct-idle", "idle", "vless-idle"),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	built, err := serial.LoadJSONConfig(bytes.NewReader(config))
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
	server := &spliceServer{Instance: instance, log: new(spliceLog), ports: ports, tls: &gotls.Config{
		Certificates: []gotls.Certificate{keyPair}, MinVersion: gotls.VersionTLS13,
	}}
	log.RegisterHandler(server.log)
	// The handler of a closed instance must not get the messages of later tests.
	t.Cleanup(func() { log.RegisterHandler(discardLog{}) })
	return server
}

// connect reaches a target that serves one connection with serve, through the
// SOCKS inbound of that name. Vision copies TLS records directly, so its
// target speaks TLS 1.3. It turns to direct copy at a write that ends with a
// whole record, which a stream may never do; the byte exchanged before serve
// is one.
func (s *spliceServer) connect(t *testing.T, inbound string, serve func(io.Writer)) (conn, socket stdnet.Conn) {
	t.Helper()
	listener, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	secure := strings.HasPrefix(inbound, "vision")
	done := make(chan struct{})
	go func() {
		defer close(done)
		target, err := listener.Accept()
		_ = listener.Close()
		if err != nil {
			return
		}
		defer target.Close()
		_ = target.SetDeadline(time.Now().Add(20 * time.Second))
		if secure {
			target = gotls.Server(target, s.tls)
		}
		defer target.Close() // of TLS, with a close_notify
		if _, err := io.ReadFull(target, make([]byte, 1)); err != nil {
			return
		}
		if _, err := target.Write([]byte{1}); err != nil {
			return
		}
		if _, err := io.ReadFull(target, make([]byte, 1)); err != nil {
			return
		}
		serve(target)
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})

	dialer := stdnet.Dialer{}
	if inbound == "deep" {
		// With the 64 KiB segments of the loopback a slow reader acknowledges
		// nothing for as long as it reads the first one.
		dialer.Control = func(_, _ string, raw syscall.RawConn) (err error) {
			return errors.Join(raw.Control(func(fd uintptr) {
				err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, 1460)
			}), err)
		}
	}
	socket, err = dialer.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", s.ports[inbound]))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	_ = socket.SetDeadline(time.Now().Add(20 * time.Second))
	greeting := "\x05\x01\x00"
	switch inbound {
	case "proxied":
		greeting = spliceHeader + greeting
	case "masked":
		greeting = spliceHeader + spliceMask + greeting
	}
	port := listener.Addr().(*stdnet.TCPAddr).Port
	for _, step := range []struct {
		send   string
		answer int
	}{{greeting, 2}, {"\x05\x01\x00\x01\x7f\x00\x00\x01" + string([]byte{byte(port >> 8), byte(port)}), 10}} {
		if _, err := io.WriteString(socket, step.send); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(socket, make([]byte, step.answer)); err != nil {
			t.Fatal(err)
		}
	}
	conn = socket
	if secure {
		conn = gotls.Client(socket, &gotls.Config{InsecureSkipVerify: true, ServerName: "example.test"})
	}
	if _, err := conn.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	return conn, socket
}

func (s *spliceServer) counter(name string) int64 {
	if counter := s.Stats.GetCounter(name); counter != nil {
		return counter.Value()
	}
	return 0
}

func waitForSplice(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for ", what)
		}
	}
}

// A download from an accepted TCP connection has to run through splice(2), and
// splice has to leave the timeouts, the accounting and the end of a connection
// as a copy through the process has them.
func TestSpliceThroughRealListeners(t *testing.T) {
	server := startSpliceServer(t)

	// Vision is spliced twice: by the server and by the client.
	for inbound, want := range map[string]int64{"socks": 1, "proxied": 1, "masked": 1, "vision": 2} {
		t.Run("download/"+inbound, func(t *testing.T) {
			payload := make([]byte, 5<<20+12345)
			_, _ = rand.Read(payload)
			before := server.log.splices.Load()
			conn, _ := server.connect(t, inbound, func(w io.Writer) { _, _ = w.Write(payload) })
			got, err := io.ReadAll(conn)
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("download of %d bytes got %d: %v", len(payload), len(got), err)
			}
			if got := server.log.splices.Load() - before; got != want {
				t.Fatalf("%d copies ran through splice, want %d", got, want)
			}
		})
	}

	// A message far below a splice chunk is counted while the connection stays
	// open: it is the user's traffic now, not when the chunk fills.
	t.Run("statistics", func(t *testing.T) {
		names := []string{"inbound>>>vless>>>traffic>>>downlink", "user>>>" + spliceEmail + ">>>traffic>>>downlink", "outbound>>>direct>>>traffic>>>downlink"}
		send := make(chan struct{})
		defer close(send)
		before := server.log.splices.Load()
		conn, _ := server.connect(t, "vision", func(w io.Writer) {
			for range send {
				_, _ = w.Write(make([]byte, 1000))
			}
		})
		read := func() {
			send <- struct{}{}
			if _, err := io.ReadFull(conn, make([]byte, 1000)); err != nil {
				t.Fatal(err)
			}
		}
		waitForSplice(t, "splice", func() bool { read(); return server.log.splices.Load() >= before+2 })
		var start [3]int64
		for i, name := range names {
			start[i] = server.counter(name)
		}
		for range 3 {
			read()
		}
		for i, name := range names {
			waitForSplice(t, name, func() bool { return server.counter(name) >= start[i]+3000 })
		}
	})

	// splice(2) cannot get past an urgent mark, and SIOCINQ reports nothing in
	// front of one, while the socket stays readable. The copy has to go on, and
	// without spinning there. The urgent byte itself is not part of the stream.
	t.Run("urgent data", func(t *testing.T) {
		const piece = 100_000
		urgent := make(chan struct{})
		release := sync.OnceFunc(func() { close(urgent) })
		defer release()
		sent := make(chan error, 1)
		conn, _ := server.connect(t, "socks", func(w io.Writer) {
			_, _ = w.Write(make([]byte, piece))
			<-urgent
			raw, err := w.(*stdnet.TCPConn).SyscallConn()
			if err == nil {
				var sendErr error
				err = raw.Write(func(fd uintptr) bool {
					sendErr = syscall.Sendto(int(fd), []byte{0xff}, syscall.MSG_OOB, nil)
					return sendErr != syscall.EAGAIN
				})
				err = errors.Join(err, sendErr)
			}
			sent <- err
			_, _ = w.Write(make([]byte, piece))
		})
		if _, err := io.ReadFull(conn, make([]byte, piece)); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		release()
		if err := <-sent; err != nil {
			t.Fatalf("no urgent mark was sent: %v", err)
		}
		got, err := io.ReadAll(conn)
		if err != nil || !bytes.Equal(got, make([]byte, piece)) {
			t.Fatalf("got %d of %d bytes after the urgent mark: %v", len(got), piece, err)
		}
	})

	// The client ends its request; the answer is slower than downlinkOnly
	// (a second) as a whole, but never silent for that long.
	for _, inbound := range []string{"socks", "vision"} {
		t.Run("half-close/"+inbound, func(t *testing.T) {
			t.Parallel()
			const pieces, piece = 14, 5000
			conn, socket := server.connect(t, inbound, func(w io.Writer) {
				for range pieces {
					if _, err := w.Write(make([]byte, piece)); err != nil {
						return
					}
					time.Sleep(200 * time.Millisecond)
				}
			})
			if _, err := io.ReadFull(conn, make([]byte, piece)); err != nil {
				t.Fatal(err)
			}
			if err := socket.(*stdnet.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if got, err := io.Copy(io.Discard, conn); err != nil || got != (pieces-1)*piece {
				t.Fatalf("got %d of %d bytes after the half-close: %v", got, (pieces-1)*piece, err)
			}
		})
	}

	// The same with a reader that turns slow: a fast start opens the window of
	// the target's connection, which then has megabytes queued. Moved in one
	// part, they would pass for silence.
	t.Run("half-close/slow reader", func(t *testing.T) {
		t.Parallel()
		const fast, slow = 24 << 20, 4 << 20
		conn, socket := server.connect(t, "slow", func(w io.Writer) { _, _ = w.Write(make([]byte, fast+slow)) })
		if err := socket.(*stdnet.TCPConn).SetReadBuffer(64 << 10); err != nil {
			t.Fatal(err)
		}
		if _, err := io.CopyN(io.Discard, conn, fast); err != nil {
			t.Fatal(err)
		}
		if err := socket.(*stdnet.TCPConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		total := 0
		for part := make([]byte, 64<<10); ; time.Sleep(60 * time.Millisecond) {
			n, err := io.ReadFull(conn, part)
			total += n
			if err != nil {
				break
			}
		}
		if total != slow {
			t.Fatalf("got %d of %d bytes after the half-close", total, slow)
		}
	})

	// With a deep send buffer a single part waits for longer than downlinkOnly
	// until the kernel reports room, although the client takes data all the time.
	// A client that takes none is cut as before.
	t.Run("half-close/deep buffer", func(t *testing.T) {
		t.Parallel()
		const size = 2 << 20
		conn, socket := server.connect(t, "deep", func(w io.Writer) { _, _ = w.Write(make([]byte, size)) })
		if err := socket.(*stdnet.TCPConn).SetReadBuffer(16 << 10); err != nil {
			t.Fatal(err)
		}
		if err := socket.(*stdnet.TCPConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		total := int64(0)
		for slow := time.Now().Add(6 * time.Second); time.Now().Before(slow); time.Sleep(200 * time.Millisecond) {
			n, err := io.ReadFull(conn, make([]byte, 8<<10))
			total += int64(n)
			if err != nil {
				break
			}
		}
		if rest, err := io.Copy(io.Discard, conn); err != nil || total+rest != size {
			t.Fatalf("got %d of %d bytes after the half-close: %v", total+rest, size, err)
		}
	})
	t.Run("half-close/stopped reader", func(t *testing.T) {
		t.Parallel()
		ended := make(chan struct{})
		_, socket := server.connect(t, "deep", func(w io.Writer) {
			defer close(ended)
			for part := make([]byte, 1<<20); ; {
				if _, err := w.Write(part); err != nil {
					return
				}
			}
		})
		if err := socket.(*stdnet.TCPConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ended:
		case <-time.After(8 * time.Second):
			t.Fatal("the download of a client that stopped reading went on")
		}
	})

	// connIdle is a second: a connection that is silent for longer ends, one
	// that carries a little data all the time does not.
	for _, inbound := range []string{"idle", "vision-idle"} {
		t.Run("idle timeout/"+inbound, func(t *testing.T) {
			t.Parallel()
			const pieces, piece = 16, 100
			stop := make(chan struct{})
			defer close(stop)
			conn, _ := server.connect(t, inbound, func(w io.Writer) {
				for range pieces {
					if _, err := w.Write(make([]byte, piece)); err != nil {
						return
					}
					time.Sleep(200 * time.Millisecond)
				}
				<-stop
			})
			if _, err := io.ReadFull(conn, make([]byte, pieces*piece)); err != nil {
				t.Fatalf("a connection in use ended: %v", err)
			}
			silent := time.Now()
			_, err := conn.Read(make([]byte, 1))
			if elapsed := time.Since(silent); err == nil || elapsed > 6*time.Second {
				t.Fatalf("a silent connection ended after %v: %v", elapsed, err)
			}
		})
	}
}

// The client's connection says that it allows splice, and the copies of other
// connections made for that client see it as well. Only one that writes to the
// client's own socket, with nothing in between, may be spliced.
func TestSpliceOnlyIntoTheClientsOwnSocket(t *testing.T) {
	server := startSpliceServer(t)
	payload := make([]byte, 2<<20)
	_, _ = rand.Read(payload)
	listen := func(t *testing.T, name string, serve func(stdnet.Conn)) {
		listener, err := stdnet.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", server.ports[name]))
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
				serve(conn)
				_ = conn.Close()
			}
		}()
		t.Cleanup(func() {
			_ = listener.Close()
			<-done
		})
	}
	expect := func(t *testing.T, r io.Reader) {
		t.Helper()
		got := make([]byte, len(payload))
		if n, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("got %d of %d bytes, the same: %t, %v", n, len(payload), bytes.Equal(got[:n], payload[:n]), err)
		}
	}

	// TLS between the copy and the socket.
	t.Run("dokodemo over tls", func(t *testing.T) {
		listen(t, "forward-target", func(conn stdnet.Conn) {
			if _, err := io.ReadFull(conn, make([]byte, 1)); err == nil {
				_, _ = conn.Write(payload)
			}
		})
		conn, err := gotls.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", server.ports["secured-forward"]), &gotls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		if _, err := conn.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		expect(t, conn)
	})

	// What refuses the connection in its Write between them. The target speaks
	// first, so its bytes are there before anybody has read from the client.
	for inbound, wrong := range map[string]string{"guarded-by-header": "no PROXY header\r\n", "guarded-by-mask": "WRONG"} {
		t.Run("refused/"+inbound, func(t *testing.T) {
			listen(t, "forward-target", func(conn stdnet.Conn) {
				_, _ = conn.Write([]byte("banner"))
				_, _ = io.Copy(io.Discard, conn)
			})
			for range 20 {
				conn, err := stdnet.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", server.ports[inbound]))
				if err != nil {
					t.Fatal(err)
				}
				_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
				_, _ = io.WriteString(conn, wrong)
				got, _ := io.ReadAll(conn)
				_ = conn.Close()
				if len(got) > 0 {
					t.Fatalf("a refused client got %q", got)
				}
			}
		})
	}

	// The link to another proxy or transport between them.
	for _, inbound := range []string{"chained-socks", "vision-chained"} {
		t.Run("dialerProxy/"+inbound, func(t *testing.T) {
			conn, _ := server.connect(t, inbound, func(w io.Writer) { _, _ = w.Write(payload) })
			expect(t, conn)
		})
	}

	// The frames of a mux between them, at its server and at its client.
	t.Run("smux carrier", func(t *testing.T) {
		service := singmux.NewService(server.Dispatcher)
		defer service.Close()
		listen(t, "smux-server", func(conn stdnet.Conn) { _ = service.NewConnection(t.Context(), conn) })
		conn, _ := server.connect(t, "smux", func(w io.Writer) { _, _ = w.Write(payload) })
		expect(t, conn)
	})
	t.Run("smux stream", func(t *testing.T) {
		listen(t, "forward-target", func(conn stdnet.Conn) {
			if _, err := io.ReadFull(conn, make([]byte, 1)); err == nil {
				_, _ = conn.Write(payload)
			}
		})
		client, err := singmux.NewClient(singmux.Options{Protocol: "smux", MaxConnections: 1, Dialer: socksDialer(func(dest net.Destination) (stdnet.Conn, error) {
			socks, err := xproxy.SOCKS5("tcp4", fmt.Sprintf("127.0.0.1:%d", server.ports["socks"]), nil, nil)
			if err != nil {
				return nil, err
			}
			return socks.Dial("tcp", dest.NetAddr())
		})})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		uplinkReader, uplinkWriter := pipe.New()
		downlinkReader, downlinkWriter := pipe.New()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		dispatched := make(chan struct{})
		go func() {
			defer close(dispatched)
			_ = client.Dispatch(ctx, &buf.Link{Reader: uplinkReader, Writer: downlinkWriter}, net.TCPDestination(net.LocalHostIP, net.Port(server.ports["forward-target"])))
			downlinkWriter.Close()
		}()
		defer func() {
			cancel()
			uplinkWriter.Close()
			downlinkReader.Interrupt()
			<-dispatched
		}()
		if err := uplinkWriter.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte{1})}); err != nil {
			t.Fatal(err)
		}
		expect(t, &buf.BufferedReader{Reader: downlinkReader})
	})
}

type socksDialer func(net.Destination) (stdnet.Conn, error)

func (d socksDialer) DialContext(_ context.Context, dest net.Destination) (stdnet.Conn, error) {
	return d(dest)
}

// A client can send so little before Vision turns to direct copy that all of
// it comes in one packet with the PROXY header (VLESS encryption, 0-RTT). What
// the reader of that header holds then belongs to the direct copy.
func TestVisionReadsWhatThePROXYHeaderReaderHolds(t *testing.T) {
	accepted := make(chan stat.Connection, 1)
	settings := &internet.MemoryStreamConfig{ProtocolName: "tcp", ProtocolSettings: &raw.Config{}, SocketSettings: &internet.SocketConfig{AcceptProxyProtocol: true}}
	settings.FinalMask = internet.NewFinalMask(nil, nil, settings.SocketSettings)
	port := net.Port(freeSpliceTestPorts(t, 1)[0])
	listener, err := raw.ListenTCP(t.Context(), net.LocalHostIP, port, settings, func(_ context.Context, conn stat.Connection) { accepted <- conn })
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := stdnet.Dial("tcp4", stdnet.JoinHostPort("127.0.0.1", port.String()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	user := bytes.Repeat([]byte{7}, 16)
	direct := append(append([]byte(nil), user...), 2, 0, 0, 0, 0) // CommandPaddingDirect, no content, no padding
	if _, err := io.WriteString(client, spliceHeader+string(direct)+"held"); err != nil {
		t.Fatal(err)
	}
	var conn stat.Connection
	select {
	case conn = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("nothing accepted")
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	command := make([]byte, len(direct))
	if _, err := io.ReadFull(conn, command); err != nil {
		t.Fatal(err)
	}
	var rawInput *bytes.Buffer
	reader := proxy.NewVisionReader(buf.NewReader(bytes.NewReader(command)), proxy.NewTrafficState(user), true, t.Context(), conn, bytes.NewReader(nil), &rawInput, nil)
	got := ""
	for got != "held" {
		mb, err := reader.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("direct copy read %q, %v, want what followed the PROXY header", got, err)
		}
		got += mb.String()
		buf.ReleaseMulti(mb)
	}
}

// One client connection carries a plain HTTP request and then a tunnel. The
// first site's connection is still open, and what the site adds to its answer
// belongs to nobody: spliced, it would go into the tunnel of the second.
func TestSpliceKeepsAPlainRequestOutOfTheNextTunnel(t *testing.T) {
	server := startSpliceServer(t)
	listen := func(serve func(stdnet.Conn)) string {
		listener, err := stdnet.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			serve(conn)
		}()
		t.Cleanup(func() {
			_ = listener.Close()
			<-done
		})
		return listener.Addr().String()
	}
	tunnelOpen, intruded := make(chan struct{}), make(chan struct{})
	open := sync.OnceFunc(func() { close(tunnelOpen) })
	defer open()
	first := listen(func(conn stdnet.Conn) {
		defer close(intruded)
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		<-tunnelOpen
		for range 5 {
			_, _ = io.WriteString(conn, "intruder")
			time.Sleep(50 * time.Millisecond)
		}
	})
	second := listen(func(conn stdnet.Conn) { _, _ = io.Copy(conn, conn) })

	client, err := stdnet.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", server.ports["socks"]))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	answers := bufio.NewReader(client)
	request := func(method, target, host string) {
		if _, err := fmt.Fprintf(client, "%s %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\n\r\n", method, target, host); err != nil {
			t.Fatal(err)
		}
		answer, err := http.ReadResponse(answers, &http.Request{Method: method})
		if err != nil || answer.StatusCode != http.StatusOK {
			t.Fatalf("%s %s: %v, %v", method, target, answer, err)
		}
		if method != http.MethodConnect {
			_, _ = io.Copy(io.Discard, answer.Body)
		}
	}
	request(http.MethodGet, "http://"+first+"/", first)
	request(http.MethodConnect, second, second)
	open()
	<-intruded
	if _, err := io.WriteString(client, "echo"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(answers, got); err != nil || string(got) != "echo" {
		t.Fatalf("the tunnel carried %q, %v, want its own echo", got, err)
	}
}

// Removing a user ends the user's spliced download at once.
func TestSpliceEndsWithItsUser(t *testing.T) {
	server := startSpliceServer(t)
	conn, _ := server.connect(t, "vision", func(w io.Writer) {
		for {
			if _, err := w.Write(make([]byte, 64<<10)); err != nil {
				return
			}
		}
	})
	if _, err := io.CopyN(io.Discard, conn, 4<<20); err != nil {
		t.Fatal(err)
	}
	if got := server.log.splices.Load(); got != 2 {
		t.Fatalf("%d copies ran through splice, want 2", got)
	}
	handler, err := server.Inbound.GetHandler(t.Context(), "vless")
	if err != nil {
		t.Fatal(err)
	}
	if err := handler.Proxy.(proxy.UserManager).RemoveUser(t.Context(), spliceEmail); err != nil {
		t.Fatal(err)
	}
	removed := time.Now()
	_, _ = io.Copy(io.Discard, conn)
	if elapsed := time.Since(removed); elapsed > 3*time.Second {
		t.Fatalf("the download went on for %v", elapsed)
	}
}

// Two inbounds answer a request they cannot authenticate by what the socket
// is, and must find it: VMess reads on, so that a probe cannot tell the length
// at which it was refused, and Shadowsocks 2022 resets (SIP022 3.1.4), also
// where it has read all the probe sent.
func TestRawInboundsAnswerAProbeOnTheSocket(t *testing.T) {
	server := startSpliceServer(t)
	probe := func(t *testing.T, inbound string) stdnet.Conn {
		conn, err := stdnet.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", server.ports[inbound]))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if _, err := conn.Write(bytes.Repeat([]byte{0x5a}, 43)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	t.Run("vmess", func(t *testing.T) {
		conn := probe(t, "vmess")
		_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		var timeout stdnet.Error
		if _, err := conn.Read(make([]byte, 1)); !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatalf("the probe ended with %v, want the inbound to read on", err)
		}
	})
	t.Run("shadowsocks 2022", func(t *testing.T) {
		conn := probe(t, "ss2022")
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("the probe ended with %v, want a reset", err)
		}
	})
}
