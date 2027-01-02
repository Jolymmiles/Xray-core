package outbound

import (
	"context"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy"
	"google.golang.org/protobuf/proto"
)

// stubOutbound is a proxy for the tests of this package that need one
// built but never run: Freedom imports this package.
type stubOutbound struct{}

func (stubOutbound) Name() string { return "stub" }

func (stubOutbound) Process(context.Context, *buf.Link) error { return nil }

func createStub(_ context.Context, message *serial.TypedMessage) (proxy.Outbound, proto.Message, error) {
	config, err := message.GetInstance()
	if err != nil {
		return nil, nil, err
	}
	return stubOutbound{}, config, nil
}
