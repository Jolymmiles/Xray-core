package inbound_test

import (
	"encoding/binary"
	"fmt"
	"io"
	stdnet "net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	upstreamUser     = "44444444-4444-4444-4444-444444444444"
	upstreamPassword = "upstream-password"
	upstreamPSK      = "AAAAAAAAAAAAAAAAAAAAAA=="

	// muxCoolSettings makes a VLESS or VMess outbound carry its requests in
	// Mux.Cool sessions.
	muxCoolSettings = `, "multiplex": {"maxInnerConns": 8, "maxReuseTimes": 128}}`
)

// startUpstream serves the protocols that a stream outbound can speak and
// returns the settings of an outbound for each.
func startUpstream(t *testing.T) map[string]string {
	t.Helper()
	ports := make([]any, 8)
	for i := range ports {
		ports[i] = freeTCPPort(t)
	}
	account := `"address": "127.0.0.1", "port": %d, `
	startInstance(t, `{
		"log": {"loglevel": "none"},
		"policy": {"levels": {"0": {"uplinkOnly": 1, "downlinkOnly": 60}}},
		"inbounds": [
			{"listen": "127.0.0.1", "port": %[1]d, "protocol": "vless", "settings": {"clients": [{"id": "`+upstreamUser+`"}], "decryption": "none"}},
			{"listen": "127.0.0.1", "port": %[2]d, "protocol": "vmess", "settings": {"clients": [{"id": "`+upstreamUser+`"}]}},
			{"listen": "127.0.0.1", "port": %[3]d, "protocol": "trojan", "settings": {"clients": [{"password": "`+upstreamPassword+`"}]}},
			{"listen": "127.0.0.1", "port": %[4]d, "protocol": "shadowsocks", "settings": {"method": "aes-128-gcm", "password": "`+upstreamPassword+`", "network": "tcp"}},
			{"listen": "127.0.0.1", "port": %[5]d, "protocol": "shadowsocks", "settings": {"method": "2022-blake3-aes-128-gcm", "password": "`+upstreamPSK+`", "network": "tcp"}},
			{"listen": "127.0.0.1", "port": %[6]d, "protocol": "socks", "settings": {"auth": "noauth"}},
			{"listen": "127.0.0.1", "port": %[7]d, "protocol": "http"}],
		"outbounds": [{"protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}}]
	}`, ports[:7]...)
	vless := fmt.Sprintf(`"protocol": "vless", "settings": {`+account+`"id": "`+upstreamUser+`", "encryption": "none"`, ports[0])
	vmess := fmt.Sprintf(`"protocol": "vmess", "settings": {`+account+`"id": "`+upstreamUser+`", "security": "aes-128-gcm"`, ports[1])
	return map[string]string{
		"freedom":          `"protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}`,
		"loopback":         `"protocol": "loopback", "settings": {"inboundTag": "looped"}`,
		"vless":            vless + `}`,
		"vless Mux.Cool":   vless + muxCoolSettings,
		"vless SMUX":       vless + `}, "smux": {"enabled": true, "protocol": "smux"}`,
		"vless H2MUX":      vless + `}, "smux": {"enabled": true, "protocol": "h2mux"}`,
		"vmess":            vmess + `}`,
		"vmess Mux.Cool":   vmess + muxCoolSettings,
		"trojan":           fmt.Sprintf(`"protocol": "trojan", "settings": {`+account+`"password": "`+upstreamPassword+`"}`, ports[2]),
		"shadowsocks":      fmt.Sprintf(`"protocol": "shadowsocks", "settings": {`+account+`"method": "aes-128-gcm", "password": "`+upstreamPassword+`"}`, ports[3]),
		"shadowsocks 2022": fmt.Sprintf(`"protocol": "shadowsocks", "settings": {`+account+`"method": "2022-blake3-aes-128-gcm", "password": "`+upstreamPSK+`"}`, ports[4]),
		"socks":            fmt.Sprintf(`"protocol": "socks", "settings": {"address": "127.0.0.1", "port": %d}`, ports[5]),
		"http":             fmt.Sprintf(`"protocol": "http", "settings": {"address": "127.0.0.1", "port": %d}`, ports[6]),
	}
}

// startUDPTarget sends each packet back, or takes them without an answer.
func startUDPTarget(t *testing.T, answer bool) net.Destination {
	t.Helper()
	conn, err := stdnet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		packet := make([]byte, buf.Size)
		for {
			n, client, err := conn.ReadFrom(packet)
			if err != nil {
				return
			}
			if answer {
				_, _ = conn.WriteTo(packet[:n], client)
			}
		}
	}()
	return net.DestinationFromAddr(conn.LocalAddr())
}

// startFront serves VMess through each of the outbounds and returns the
// address of the inbound for each.
func startFront(t *testing.T, policy string, outbounds map[string]string) map[string]string {
	t.Helper()
	servers := make(map[string]string)
	inbounds := []string{}
	rules := []string{`{"inboundTag": ["looped"], "outboundTag": "freedom"}`}
	settings := []string{}
	for name, outbound := range outbounds {
		port := freeTCPPort(t)
		servers[name] = loopbackAddress(port)
		inbounds = append(inbounds, fmt.Sprintf(`{"tag": %q, "listen": "127.0.0.1", "port": %d, "protocol": "vmess", "settings": {"clients": [{"id": %q, "email": "user"}]}}`, name, port, responseUser))
		settings = append(settings, fmt.Sprintf(`{"tag": %q, %s}`, name, outbound))
		rules = append(rules, fmt.Sprintf(`{"inboundTag": [%[1]q], "outboundTag": %[1]q}`, name))
	}
	startInstance(t, `{
		"log": {"loglevel": "none"}, "policy": {"levels": {"0": %s}},
		"dns": {"hosts": {"target.test": "127.0.0.1"}},
		"inbounds": [%s], "outbounds": [%s], "routing": {"rules": [%s]}
	}`, policy, strings.Join(inbounds, ","), strings.Join(settings, ","), strings.Join(rules, ","))
	return servers
}

// A response that its target finishes ends with the termination chunk, or
// with the header alone if it is empty, whatever outbound it comes through,
// and one that both the outbound and the server give up at their idle
// timeout ends with neither.
func TestResponseEndThroughOutbounds(t *testing.T) {
	finished := startTarget(t, func(conn *stdnet.TCPConn) {
		_, _ = conn.Write([]byte("hello"))
		_ = conn.CloseWrite()
		_, _ = io.Copy(io.Discard, conn)
	})
	empty := startTarget(t, func(conn *stdnet.TCPConn) {
		// The connection to the client ends with the response, and with a
		// reset if the server had not read the request by then.
		_, _ = io.ReadFull(conn, make([]byte, len("request")))
		_ = conn.CloseWrite()
		_, _ = io.Copy(io.Discard, conn)
	})
	paused := startTarget(t, func(conn *stdnet.TCPConn) {
		_, _ = conn.Write([]byte("hello"))
		<-t.Context().Done()
	})
	outbounds := startUpstream(t)
	patient := startFront(t, `{"uplinkOnly": 60, "downlinkOnly": 60}`, outbounds)
	impatient := startFront(t, `{"connIdle": 1}`, outbounds)
	for name := range outbounds {
		for _, test := range []struct {
			name    string
			servers map[string]string
			target  net.Destination
			want    []string
		}{
			{"finished", patient, finished, []string{"header", "data", "end"}},
			{"empty", patient, empty, []string{"header", "close"}},
			{"idle", impatient, paused, []string{"header", "data", "close"}},
		} {
			t.Run(name+"/"+test.name, func(t *testing.T) {
				t.Parallel()
				client := dialResponse(t, test.servers[name], responseUser, protocol.RequestCommandTCP, test.target, true)
				client.send(t, []byte("request"))
				client.expect(t, test.want...)
			})
		}
	}
}

func dnsQuery(t *testing.T, network net.Network) []byte {
	t.Helper()
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 1, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}},
	}
	packed, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if network == net.Network_TCP {
		packed = append(binary.BigEndian.AppendUint16(nil, uint16(len(packed))), packed...)
	}
	return packed
}

// The DNS outbound ends a finished request by canceling its own context,
// which is no sign that it gave the response up.
func TestResponseEndThroughTheDNSOutbound(t *testing.T) {
	// The DNS servers send a query back as the reply, and the TCP one ends
	// its connection then.
	tcpServer := startTarget(t, func(conn *stdnet.TCPConn) {
		_, _ = io.CopyN(conn, conn, int64(len(dnsQuery(t, net.Network_TCP))))
	})
	servers := map[net.Network]net.Destination{
		net.Network_TCP: tcpServer,
		net.Network_UDP: startUDPTarget(t, true),
	}
	outbounds := make(map[string]string)
	for _, action := range []string{"direct", "return", "drop"} {
		outbounds[action] = fmt.Sprintf(`"protocol": "dns", "settings": {"rules": [{"action": %q}]}`, action)
	}
	front := startFront(t, `{"uplinkOnly": 60, "downlinkOnly": 60}`, outbounds)

	for _, test := range []struct {
		action    string
		network   net.Network
		answered  []string // while the client keeps its upload open
		afterward []string // once it has ended it
	}{
		{"direct", net.Network_TCP, []string{"header", "data", "end", "close"}, nil},
		{"direct", net.Network_UDP, []string{"header", "data"}, []string{"end", "close"}},
		{"return", net.Network_TCP, []string{"header", "data"}, []string{"end", "close"}},
		{"return", net.Network_UDP, []string{"header", "data"}, []string{"end", "close"}},
		{"drop", net.Network_TCP, nil, []string{"header", "close"}},
		{"drop", net.Network_UDP, nil, []string{"header", "close"}},
	} {
		t.Run(test.action+"/"+test.network.SystemString(), func(t *testing.T) {
			command := protocol.RequestCommandTCP
			if test.network == net.Network_UDP {
				command = protocol.RequestCommandUDP
			}
			client := dialResponse(t, front[test.action], responseUser, command, servers[test.network], true)
			client.send(t, dnsQuery(t, test.network))
			client.expect(t, test.answered...)
			if test.afterward != nil {
				client.endUpload(t)
				client.expect(t, test.afterward...)
			}
		})
	}
}

// A UDP target whose address the outbound replaced puts a wrapper before the
// inbound's writer, and the end of the response passes it: it does not wait
// for the outbound's uplinkOnly.
func TestResponseEndWithAReplacedUDPAddress(t *testing.T) {
	answering, silent := startUDPTarget(t, true), startUDPTarget(t, false)
	// The upstream ends a session without traffic after a second.
	upstream := freeTCPPort(t)
	startInstance(t, `{
		"log": {"loglevel": "none"}, "policy": {"levels": {"0": {"connIdle": 1}}},
		"inbounds": [{"listen": "127.0.0.1", "port": %d, "protocol": "vless", "settings": {"clients": [{"id": "`+upstreamUser+`"}], "decryption": "none"}}],
		"outbounds": [{"protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}}]
	}`, upstream)
	front := startFront(t, `{"uplinkOnly": 60, "downlinkOnly": 60}`, map[string]string{
		"vless": fmt.Sprintf(`"protocol": "vless", "targetStrategy": "UseIPv4", "settings": {"address": "127.0.0.1", "port": %d, "id": "`+upstreamUser+`", "encryption": "none"}`, upstream),
	})
	for _, address := range []net.Address{net.LocalHostIP, net.DomainAddress("target.test")} {
		for name, test := range map[string]struct {
			target net.Destination
			want   []string
		}{
			"answered": {answering, []string{"header", "data", "end"}},
			"empty":    {silent, []string{"header", "close"}},
		} {
			t.Run(address.String()+"/"+name, func(t *testing.T) {
				t.Parallel()
				target := net.UDPDestination(address, test.target.Port)
				client := dialResponse(t, front["vless"], responseUser, protocol.RequestCommandUDP, target, true)
				client.send(t, []byte("ping"))
				client.expect(t, test.want...)
			})
		}
	}
}

// A Mux.Cool session ends with its client's upload, and its outbound returns
// while the server may still wait for the client to read a batch. That batch
// arrives whole, and the end of the response follows it.
func TestResponseEndForASlowClientOfMuxCool(t *testing.T) {
	stalled, ended := make(chan struct{}), make(chan struct{})
	target := startTarget(t, func(conn *stdnet.TCPConn) {
		payload := make([]byte, 64*1024)
		for {
			// A write that makes no progress means that everything up to the
			// client is full.
			_ = conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
			if _, err := conn.Write(payload); err != nil {
				break
			}
		}
		close(stalled)
		_, _ = io.Copy(io.Discard, conn) // until the session ends
		close(ended)
	})
	outbounds := startUpstream(t)
	front := startFront(t, `{"uplinkOnly": 60, "downlinkOnly": 60}`, map[string]string{"mux": outbounds["vless Mux.Cool"]})
	client := dialResponse(t, front["mux"], responseUser, protocol.RequestCommandTCP, target, true)
	client.send(t, []byte("request"))
	<-stalled
	client.endUpload(t)
	<-ended
	client.expect(t, "header")
	for {
		switch part := client.next(t, false); part {
		case "data":
			continue
		case "end":
			client.expect(t, "close")
			return
		default:
			t.Fatal("the connection ended without the end of the response")
		}
	}
}
