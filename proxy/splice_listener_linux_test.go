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

	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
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
)

const (
	spliceUser   = "11111111-1111-1111-1111-111111111111"
	spliceEmail  = "splice@example.test"
	spliceHeader = "PROXY TCP4 198.51.100.7 203.0.113.1 12345 443\r\n"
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
	names := []string{"socks", "slow", "proxied", "vision", "idle", "vision-idle", "vless", "vless-idle", "vmess", "ss2022"}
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
	client := func(tag, server string) m {
		return m{
			"tag": tag, "protocol": "vless",
			"settings":       m{"address": "127.0.0.1", "port": ports[server], "id": spliceUser, "encryption": "none", "flow": "xtls-rprx-vision"},
			"streamSettings": m{"security": "tls", "tlsSettings": m{"serverName": "example.test", "pinnedPeerCertSha256": hex.EncodeToString(pin[:])}},
		}
	}
	route := func(outbound string, inbounds ...string) m {
		return m{"type": "field", "inboundTag": inbounds, "outboundTag": outbound}
	}
	allow := []any{m{"action": "allow"}}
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
			inbound("proxied", "socks", m{}, m{"sockopt": m{"acceptProxyProtocol": true}}),
			inbound("vision", "socks", m{}, nil),
			inbound("idle", "socks", m{}, nil),
			inbound("vision-idle", "socks", m{}, nil),
			inbound("vless", "vless", vless, serverTLS),
			inbound("vless-idle", "vless", vless, serverTLS),
			inbound("vmess", "vmess", m{"clients": []any{m{"id": spliceUser}}}, nil),
			inbound("ss2022", "shadowsocks", m{"method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA==", "network": "tcp"}, nil),
		},
		"outbounds": []any{
			m{"tag": "direct", "protocol": "freedom", "settings": m{"firewall": allow}},
			m{"tag": "direct-idle", "protocol": "freedom", "settings": m{"firewall": allow, "userLevel": 1}},
			client("client", "vless"),
			client("client-idle", "vless-idle"),
		},
		"routing": m{"rules": []any{
			route("client", "vision"), route("client-idle", "vision-idle"),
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

	socket, err = stdnet.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", s.ports[inbound]))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	_ = socket.SetDeadline(time.Now().Add(20 * time.Second))
	greeting := "\x05\x01\x00"
	if inbound == "proxied" {
		greeting = spliceHeader + greeting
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
	for inbound, want := range map[string]int64{"socks": 1, "proxied": 1, "vision": 2} {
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
		conn, _ := server.connect(t, "socks", func(w io.Writer) {
			_, _ = w.Write(make([]byte, piece))
			<-urgent
			raw, err := w.(*stdnet.TCPConn).SyscallConn()
			if err != nil {
				return
			}
			_ = raw.Write(func(fd uintptr) bool {
				return syscall.Sendto(int(fd), []byte{0xff}, syscall.MSG_OOB, nil) != syscall.EAGAIN
			})
			_, _ = w.Write(make([]byte, piece))
		})
		if _, err := io.ReadFull(conn, make([]byte, piece)); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		release()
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
