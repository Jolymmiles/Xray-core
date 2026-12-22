package outbound

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vmess"
)

// A protobuf config or a HandlerService call skips the JSON checks, so the
// outbound refuses a reuse budget above the 65535 session IDs a connection
// has itself (docs/FORK.md).
func TestNewRefusesAReuseBudgetAboveTheSessionIDs(t *testing.T) {
	id := uuid.New()
	ctx := runtime.NewInstance(context.Background()).Ctx
	for _, multiplex := range []*vless.Multiplex{
		{MaxInnerConns: 4, MaxReuseTimes: 65536},
		{XudpMaxInnerConns: 4, XudpMaxReuseTimes: 65536},
		{MaxInnerConns: -1},
	} {
		_, err := New(ctx, &Config{
			Receiver: &protocol.ServerEndpoint{
				Address: net.NewIPOrDomain(net.LocalHostIP),
				Port:    443,
				User:    &protocol.User{Account: serial.ToTypedMessage(&vmess.Account{Id: id.String()})},
			},
			Multiplex: multiplex,
		})
		if err == nil || !strings.Contains(err.Error(), "multiplex") {
			t.Errorf("New(%v) = %v, want the multiplex settings refused", multiplex, err)
		}
	}
}
