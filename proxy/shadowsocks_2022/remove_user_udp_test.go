package shadowsocks_2022

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/buf"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/runtime"
)

// queuedPackets is the server's side of a UDP peer whose packets are queued.
type queuedPackets struct {
	stdnet.Conn
	packets chan []byte
}

func (c *queuedPackets) Read(p []byte) (int, error) {
	packet, open := <-c.packets
	if !open {
		return 0, io.EOF
	}
	return copy(p, packet), nil
}

func (c *queuedPackets) RemoteAddr() stdnet.Addr {
	return &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 40000}
}

// forwardedPackets is a dispatcher that reports the packets in the order the
// inbound forwards them.
type forwardedPackets chan string

func (d forwardedPackets) DispatchLink(context.Context, net.Destination, *buf.Link) error {
	return fmt.Errorf("unexpected DispatchLink call")
}

func (d forwardedPackets) Dispatch(context.Context, net.Destination) (*buf.Link, error) {
	downlink, _ := pipe.New()
	return &buf.Link{Reader: downlink, Writer: d}, nil
}

func (d forwardedPackets) WriteMultiBuffer(mb buf.MultiBuffer) error {
	d <- mb.String()
	buf.ReleaseMulti(mb)
	return nil
}

// RemoveUser ends the user's UDP sessions through their context, which
// reaches them asynchronously, so the inbound also checks the user of each
// packet (docs/FORK.md): a packet read after the removal went out on the
// session's link. Another user's session on the same connection goes on.
// Without the check most rounds forwarded the packet.
func TestRemoveUserStopsTheUsersUDPPackets(t *testing.T) {
	key := func(b byte) []byte { return bytes.Repeat([]byte{b}, 16) }
	encoded := func(b byte) string { return base64.StdEncoding.EncodeToString(key(b)) }
	user := func(email string, b byte) *protocol.User {
		return &protocol.User{Email: email, Account: serial.ToTypedMessage(&Account{Key: encoded(b)})}
	}
	instance := runtime.NewInstance(context.Background())
	instance.Policy = &policy.Instance{}
	inbound, err := NewMultiServer(instance.Ctx, &MultiUserServerConfig{
		Method: MethodAES128GCM, Key: encoded(1), Users: []*protocol.User{user("stays@example.test", 2)},
	})
	if err != nil {
		t.Fatal(err)
	}
	method, err := GetCipherMethod(MethodAES128GCM)
	if err != nil {
		t.Fatal(err)
	}
	client := func(b byte) func(string) []byte {
		codec, err := NewUDPPacketCodec(method, [][]byte{key(1), key(b)})
		if err != nil {
			t.Fatal(err)
		}
		udp, err := codec.NewClientSession()
		if err != nil {
			t.Fatal(err)
		}
		return func(payload string) []byte {
			packet, err := udp.EncodePacket(net.UDPDestination(net.LocalHostIP, 53), []byte(payload))
			if err != nil {
				t.Fatal(err)
			}
			defer packet.Release()
			return bytes.Clone(packet.Bytes())
		}
	}

	conn := &queuedPackets{packets: make(chan []byte, 2)}
	forwarded := make(forwardedPackets, 2)
	ctx := session.ContextWithInbound(xctx.ContextWithID(t.Context(), 1), &session.Inbound{})
	done := make(chan error, 1)
	go func() { done <- inbound.processUDP(ctx, conn, forwarded) }()
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-forwarded:
			if got != want {
				t.Fatalf("the inbound forwarded %q, want %q", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("the inbound did not forward %q", want)
		}
	}

	stays := client(2)
	for round := range byte(20) {
		removed, err := user("removed@example.test", 3+round).ToMemoryUser()
		if err != nil {
			t.Fatal(err)
		}
		if err := inbound.AddUser(ctx, removed); err != nil {
			t.Fatal(err)
		}
		leaves := client(3 + round)
		conn.packets <- leaves("before")
		expect("before")
		after, other := leaves("after the removal"), stays("another user")
		if err := inbound.RemoveUser(ctx, "removed@example.test"); err != nil {
			t.Fatal(err)
		}
		conn.packets <- after
		conn.packets <- other
		expect("another user")
	}
	close(conn.packets)
	<-done
}
