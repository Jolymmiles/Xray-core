package inbound_test

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	stdnet "net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/proxy/vmess/encoding"
)

const (
	responseUser         = "11111111-1111-1111-1111-111111111111"
	responseUserNoSignal = "22222222-2222-2222-2222-222222222222"
	responseUserIdle     = "33333333-3333-3333-3333-333333333333"
	responseWait         = 10 * time.Second
	aeadOverhead         = 16
)

// startInstance runs an instance in this process. The last one started gives
// the process its system dialer and the dialer's DNS, so the tests start
// theirs one after another.
func startInstance(t *testing.T, format string, args ...any) {
	t.Helper()
	config, err := serial.DecodeJSONConfig(strings.NewReader(fmt.Sprintf(format, args...)))
	if err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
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
}

func loopbackAddress(port net.Port) string {
	return stdnet.JoinHostPort("127.0.0.1", port.String())
}

// startResponseServer serves the users through a freedom outbound of level 0,
// which waits longer than the test for the other direction once one has
// ended, and requests to idlePort through one of level 1, which gives up
// after a second without traffic, as the server does for the idle user. The
// user statistics put a counting writer before the inbound's.
func startResponseServer(t *testing.T, idlePort net.Port) string {
	t.Helper()
	port := freeTCPPort(t)
	startInstance(t, `{
		"log": {"loglevel": "none"},
		"stats": {},
		"policy": {"levels": {
			"0": {"uplinkOnly": 60, "downlinkOnly": 60, "statsUserDownlink": true},
			"1": {"connIdle": 1}}},
		"inbounds": [{"listen": "127.0.0.1", "port": %d, "protocol": "vmess", "settings": {"clients": [
			{"id": %q, "email": "signal"},
			{"id": %q, "email": "idle", "level": 1},
			{"id": %q, "email": "nosignal", "experiments": "NoTerminationSignal"}]}}],
		"outbounds": [
			{"protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}},
			{"tag": "idle", "protocol": "freedom", "settings": {"userLevel": 1, "firewall": [{"action": "allow"}]}}],
		"routing": {"rules": [{"port": "%d", "outboundTag": "idle"}]}
	}`, port, responseUser, responseUserIdle, responseUserNoSignal, idlePort)
	return loopbackAddress(port)
}

var takenPorts = make(map[net.Port]bool)

// freeTCPPort picks a port below those that systems give to outgoing
// connections, one of which could take it before the instance listens.
func freeTCPPort(t *testing.T) net.Port {
	t.Helper()
	for range 100 {
		port := net.Port(20000 + rand.IntN(12000))
		if takenPorts[port] {
			continue
		}
		listener, err := stdnet.Listen("tcp", loopbackAddress(port))
		if err != nil {
			continue
		}
		takenPorts[port] = true
		_ = listener.Close()
		return port
	}
	t.Fatal("no free port")
	return 0
}

func startTarget(t *testing.T, serve func(*stdnet.TCPConn)) net.Destination {
	t.Helper()
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				serve(conn.(*stdnet.TCPConn))
			}()
		}
	}()
	return net.DestinationFromAddr(listener.Addr())
}

// responseClient speaks VMess to the server and reads its response chunk by
// chunk, which the client session's reader would hide: it reports io.EOF for
// the termination chunk and for a closed connection alike.
type responseClient struct {
	conn    stdnet.Conn
	session *encoding.ClientSession
	reader  *buf.BufferedReader
	upload  buf.Writer
}

func dialResponse(t *testing.T, server, id string, command protocol.RequestCommand, target net.Destination, chunked bool) *responseClient {
	t.Helper()
	account, err := (&vmess.Account{Id: id, SecuritySettings: &protocol.SecurityConfig{Type: protocol.SecurityType_AES128_GCM}}).AsAccount()
	if err != nil {
		t.Fatal(err)
	}
	request := &protocol.RequestHeader{
		Version: 1, User: &protocol.MemoryUser{Account: account}, Command: command,
		Address: target.Address, Port: target.Port, Security: protocol.SecurityType_AES128_GCM,
	}
	if chunked {
		request.Option.Set(protocol.RequestOptionChunkStream)
	}
	conn, err := stdnet.Dial("tcp", server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(responseWait)); err != nil {
		t.Fatal(err)
	}
	client := &responseClient{
		conn: conn, session: encoding.NewClientSession(context.Background(), 0),
		reader: &buf.BufferedReader{Reader: buf.NewReader(conn)},
	}
	if err := client.session.EncodeRequestHeader(request, conn); err != nil {
		t.Fatal(err)
	}
	if client.upload, err = client.session.EncodeRequestBody(request, conn); err != nil {
		t.Fatal(err)
	}
	return client
}

func (c *responseClient) send(t *testing.T, payload []byte) {
	t.Helper()
	if err := c.upload.WriteMultiBuffer(buf.MergeBytes(nil, payload)); err != nil {
		t.Fatal(err)
	}
}

func (c *responseClient) endUpload(t *testing.T) {
	t.Helper()
	if err := c.upload.WriteMultiBuffer(nil); err != nil {
		t.Fatal(err)
	}
}

// next returns what comes next in the response: "header", "data", "end" for
// the termination chunk, or "close" for the end of the connection.
func (c *responseClient) next(t *testing.T, header bool) string {
	t.Helper()
	if header {
		if _, err := c.session.DecodeResponseHeader(c.reader); err != nil {
			t.Fatalf("no response header: %v", err)
		}
		return "header"
	}
	var size [2]byte
	if _, err := io.ReadFull(c.reader, size[:]); err != nil {
		if err != io.EOF {
			t.Fatalf("neither a chunk nor a closed connection: %v", err)
		}
		return "close"
	}
	length := int64(binary.BigEndian.Uint16(size[:]))
	if _, err := io.CopyN(io.Discard, c.reader, length); err != nil {
		t.Fatal(err)
	}
	if length == aeadOverhead {
		return "end"
	}
	return "data"
}

func (c *responseClient) expect(t *testing.T, want ...string) {
	t.Helper()
	for i, part := range want {
		if got := c.next(t, part == "header"); got != part {
			t.Fatalf("part %d of the response is %q, want %q of %q", i, got, part, want)
		}
	}
}

func muxFrame(t *testing.T, target net.Destination) []byte {
	t.Helper()
	frame := buf.New()
	defer frame.Release()
	if err := (multiplex.FrameMetadata{SessionID: 1, SessionStatus: multiplex.SessionStatusNew, Target: target}).WriteTo(frame); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), frame.Bytes()...)
}

// The server ends a response as it did with a pipe between the outbound and
// the connection (docs/FORK.md): a finished response with the termination
// chunk, at once and also while the client keeps its upload open, an empty
// one with the header and the end of the connection, and a response that was
// cut with the end of the connection alone.
func TestResponseEnd(t *testing.T) {
	uploads := make(chan string, 1)
	drain := func(conn *stdnet.TCPConn) { _, _ = io.Copy(io.Discard, conn) }
	empty := startTarget(t, func(conn *stdnet.TCPConn) {
		_ = conn.CloseWrite()
		drain(conn)
	})
	// closing ends its empty response once it has read the whole upload.
	closing := startTarget(t, drain)
	finished := startTarget(t, func(conn *stdnet.TCPConn) {
		_, _ = conn.Write([]byte("hello"))
		_ = conn.CloseWrite()
		drain(conn)
	})
	uploading := startTarget(t, func(conn *stdnet.TCPConn) {
		_, _ = conn.Write([]byte("hello"))
		_ = conn.CloseWrite()
		upload, _ := io.ReadAll(conn)
		uploads <- string(upload)
	})
	reset := startTarget(t, func(conn *stdnet.TCPConn) {
		_, _ = conn.Write([]byte("hello"))
		_, _ = io.ReadFull(conn, make([]byte, 1)) // the client has the data
		_ = conn.SetLinger(0)
	})
	pause := func(conn *stdnet.TCPConn) {
		_, _ = conn.Write([]byte("hello"))
		<-t.Context().Done()
	}
	paused, pausedIdle := startTarget(t, pause), startTarget(t, pause)
	refused := net.TCPDestination(net.LocalHostIP, freeTCPPort(t))
	server := startResponseServer(t, pausedIdle.Port)
	const tcp, muxCool = protocol.RequestCommandTCP, protocol.RequestCommandMux

	t.Run("empty while uploading", func(t *testing.T) {
		t.Parallel()
		dialResponse(t, server, responseUser, tcp, empty, true).expect(t, "header", "close")
	})
	t.Run("empty after the upload", func(t *testing.T) {
		t.Parallel()
		client := dialResponse(t, server, responseUser, tcp, closing, true)
		client.endUpload(t)
		client.expect(t, "header", "close")
	})
	t.Run("empty without chunks", func(t *testing.T) {
		t.Parallel()
		dialResponse(t, server, responseUser, tcp, empty, false).expect(t, "header", "close")
	})
	t.Run("finished while uploading", func(t *testing.T) {
		t.Parallel()
		client := dialResponse(t, server, responseUser, tcp, uploading, true)
		client.expect(t, "header", "data", "end")
		client.send(t, []byte("late"))
		client.endUpload(t)
		client.expect(t, "close")
		if got := <-uploads; got != "late" {
			t.Fatalf("the target read %q after its response, want %q", got, "late")
		}
	})
	t.Run("finished without the termination signal", func(t *testing.T) {
		t.Parallel()
		client := dialResponse(t, server, responseUserNoSignal, tcp, finished, true)
		client.expect(t, "header", "data")
		client.endUpload(t)
		client.expect(t, "close")
	})
	t.Run("reset", func(t *testing.T) {
		t.Parallel()
		client := dialResponse(t, server, responseUser, tcp, reset, true)
		client.expect(t, "header", "data")
		client.send(t, []byte{0})
		client.expect(t, "close")
	})
	// The server's own idle timeout, that of the user's level, cuts the
	// response, also when the outbound's ends with it.
	for name, target := range map[string]net.Destination{"idle": paused, "idle with the outbound": pausedIdle} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dialResponse(t, server, responseUserIdle, tcp, target, true).expect(t, "header", "data", "close")
		})
		// Most UDP sessions end like this, at downlinkOnly.
		t.Run(name+" after the upload", func(t *testing.T) {
			t.Parallel()
			client := dialResponse(t, server, responseUserIdle, tcp, target, true)
			client.expect(t, "header", "data")
			client.endUpload(t)
			client.expect(t, "close")
		})
	}
	t.Run("idle without data", func(t *testing.T) {
		t.Parallel()
		dialResponse(t, server, responseUserIdle, tcp, closing, true).expect(t, "close")
	})
	// An outbound whose shorter timeout ends the request closes the response
	// like a finished one.
	t.Run("idle outbound", func(t *testing.T) {
		t.Parallel()
		dialResponse(t, server, responseUser, tcp, pausedIdle, true).expect(t, "header", "data", "end", "close")
	})
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		dialResponse(t, server, responseUser, tcp, refused, true).expect(t, "header", "close")
	})
	t.Run("Mux.Cool", func(t *testing.T) {
		t.Parallel()
		client := dialResponse(t, server, responseUser, muxCool, net.TCPDestination(net.DomainAddress("v1.mux.cool"), 9527), true)
		client.send(t, muxFrame(t, finished))
		client.expect(t, "header", "data") // the target's "hello"
		client.endUpload(t)
		for part := ""; part != "close"; {
			if part = client.next(t, false); part == "end" {
				t.Fatal("the end of a Mux.Cool connection carries a termination chunk")
			}
		}
	})
	t.Run("Mux.Cool without a session", func(t *testing.T) {
		t.Parallel()
		client := dialResponse(t, server, responseUser, muxCool, net.TCPDestination(net.DomainAddress("v1.mux.cool"), 9527), true)
		client.endUpload(t)
		client.expect(t, "header", "close")
	})
	t.Run("SMUX", func(t *testing.T) {
		t.Parallel()
		client := dialResponse(t, server, responseUser, tcp, net.TCPDestination(net.DomainAddress("sp.mux.sing-box.arpa"), 444), true)
		negotiation := append([]byte{2, 0, 0, 0, 0, 0, 0, 1}, make([]byte, 18)...)
		client.send(t, negotiation)
		client.expect(t, "header", "data") // the server's answer
		client.endUpload(t)
		client.expect(t, "end", "close")
	})
}
