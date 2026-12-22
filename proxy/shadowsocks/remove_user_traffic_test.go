package shadowsocks

import (
	"context"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type ssFreedomTestDialer struct{}

func (ssFreedomTestDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	return internet.DialSystem(ctx, dest, nil)
}

// newDirectFreedom returns a freedom outbound that dials the system directly,
// under the runtime and outbound handler contexts that core gives it.
func newDirectFreedom(t *testing.T, pm *policy.Instance) *freedom.Handler {
	t.Helper()
	instance := runtime.NewInstance(context.Background())
	instance.Policy = pm
	ctx := proxyman.ContextWithHandler(instance.Ctx, &proxyman.Handler{
		Ctx:            instance.Ctx,
		StreamSettings: &internet.MemoryStreamConfig{},
		Transport:      ssFreedomTestDialer{},
	})
	fh, err := freedom.New(ctx, &freedom.Config{
		Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return fh
}

type ssFreedomDispatcher struct {
	freedom *freedom.Handler
}

func (*ssFreedomDispatcher) Start() error { return nil }
func (*ssFreedomDispatcher) Close() error { return nil }
func (*ssFreedomDispatcher) DispatchLink(context.Context, net.Destination, *buf.Link) error {
	return nil
}

func (d *ssFreedomDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*buf.Link, error) {
	upR, upW := pipe.New(pipe.WithoutSizeLimit())
	downR, downW := pipe.New(pipe.WithoutSizeLimit())
	outCtx := session.ContextWithOutbounds(ctx, []*session.Outbound{{
		OriginalTarget: dest,
		Target:         dest,
	}})
	go func() {
		_ = d.freedom.Process(outCtx, &buf.Link{Reader: upR, Writer: downW})
		_ = downW.Close()
		upR.Interrupt()
	}()
	return &buf.Link{Reader: downR, Writer: upW}, nil
}

type ssPacketStreamConn struct {
	packets chan []byte
	closed  chan struct{}
}

func (c *ssPacketStreamConn) Read(p []byte) (int, error) {
	select {
	case pkt, ok := <-c.packets:
		if !ok {
			return 0, io.EOF
		}
		return copy(p, pkt), nil
	case <-c.closed:
		return 0, io.EOF
	}
}

func (c *ssPacketStreamConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *ssPacketStreamConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}

func (c *ssPacketStreamConn) LocalAddr() stdnet.Addr {
	return &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 8388}
}

func (c *ssPacketStreamConn) RemoteAddr() stdnet.Addr {
	return &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 40000}
}
func (c *ssPacketStreamConn) SetDeadline(time.Time) error      { return nil }
func (c *ssPacketStreamConn) SetReadDeadline(time.Time) error  { return nil }
func (c *ssPacketStreamConn) SetWriteDeadline(time.Time) error { return nil }

// RemoveUser ends a removed user's Shadowsocks traffic (docs/FORK.md): an
// open UDP session stops at its next packet, which is not forwarded, and
// every entry of an email added twice is removed. Upstream's UDP session,
// whose context ends with the user's since b813aa5f, could still forward a
// packet after the removal, since that cancel reaches the outbound
// asynchronously, and decoded packets until its connection ended; its Del
// removed only the first entry.
func TestRemoveUserEndsTheUsersTraffic(t *testing.T) {
	t.Run("removing an email removes and cancels every account with it", func(t *testing.T) {
		v := NewValidator(t.Context())
		acc1, err := (&Account{Password: "pass-1", CipherType: CipherType_AES_128_GCM}).AsAccount()
		if err != nil {
			t.Fatal(err)
		}
		acc2, err := (&Account{Password: "pass-2", CipherType: CipherType_AES_128_GCM}).AsAccount()
		if err != nil {
			t.Fatal(err)
		}
		u1 := &protocol.MemoryUser{Email: "alice@example.com", Account: acc1}
		u2 := &protocol.MemoryUser{Email: "alice@example.com", Account: acc2}
		if err := v.Add(u1); err != nil {
			t.Fatal(err)
		}
		// The validator accepts an email twice, as upstream's does.
		if err := v.Add(u2); err != nil {
			t.Fatal(err)
		}
		if err := v.Del("alice@example.com"); err != nil {
			t.Fatal(err)
		}
		if got := v.GetByEmail("alice@example.com"); got != nil {
			t.Errorf("GetByEmail still returned %v (ctxErr=%v) after Del", got.Email, got.Account.(*MemoryAccount).Ctx.Err())
		}
		for i, u := range []*protocol.MemoryUser{u1, u2} {
			if u.Account.(*MemoryAccount).Ctx.Err() == nil {
				t.Errorf("account %d of the removed email was not canceled", i+1)
			}
		}
	})

	t.Run("open UDP session ends at its next packet after RemoveUser", func(t *testing.T) {
		udpTarget, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = udpTarget.Close() })
		targetPort := net.Port(udpTarget.LocalAddr().(*stdnet.UDPAddr).Port)

		acc, err := (&Account{Password: "alice-pass", CipherType: CipherType_AES_128_GCM}).AsAccount()
		if err != nil {
			t.Fatal(err)
		}
		user := &protocol.MemoryUser{Email: "alice@example.com", Account: acc}
		validator := NewValidator(t.Context())
		if err := validator.Add(user); err != nil {
			t.Fatal(err)
		}
		pm := &policy.Instance{}
		fh := newDirectFreedom(t, pm)
		server := &Server{validator: validator, policyManager: pm}
		disp := &ssFreedomDispatcher{freedom: fh}

		encode := func(msg string) []byte {
			b, err := EncodeUDPPacket(&protocol.RequestHeader{
				Version: Version,
				Command: protocol.RequestCommandUDP,
				Address: net.LocalHostIP,
				Port:    targetPort,
				User:    user,
			}, []byte(msg))
			if err != nil {
				t.Fatal(err)
			}
			out := append([]byte(nil), b.Bytes()...)
			b.Release()
			return out
		}

		conn := &ssPacketStreamConn{
			packets: make(chan []byte, 4),
			closed:  make(chan struct{}),
		}
		t.Cleanup(func() { _ = conn.Close() })

		ctx := xctx.ContextWithID(context.Background(), 9101)
		ctx = session.ContextWithInbound(ctx, &session.Inbound{
			Name:   "shadowsocks",
			Source: net.UDPDestination(net.LocalHostIP, 40000),
		})
		done := make(chan error, 1)
		go func() {
			done <- server.handleUDPPayload(ctx, conn, disp)
		}()

		conn.packets <- encode("before-remove")
		_ = udpTarget.SetReadDeadline(time.Now().Add(3 * time.Second))
		var buf1 [64]byte
		if n, _, err := udpTarget.ReadFrom(buf1[:]); err != nil || string(buf1[:n]) != "before-remove" {
			t.Fatalf("pre-remove UDP packet failed: n=%d err=%v", n, err)
		}

		if err := server.RemoveUser(context.Background(), "alice@example.com"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-user.Account.(*MemoryAccount).Ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("RemoveUser did not cancel user context")
		}

		for attempt := range 2 {
			msg := "after-remove-1"
			if attempt == 1 {
				msg = "after-remove-2"
			}
			conn.packets <- encode(msg)
			_ = udpTarget.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			var buf2 [64]byte
			if n, _, err := udpTarget.ReadFrom(buf2[:]); err == nil {
				t.Fatalf("removed Shadowsocks user still forwarded UDP payload %q to target after RemoveUser", string(buf2[:n]))
			}
		}

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("the UDP session stayed open after RemoveUser")
		}
	})
}
