package inbound

import (
	"context"
	"io"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/singmux"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// smuxDispatcher serves the SMUX carriers (sing-box multiplex) that an inbound
// dispatches to singmux's destination and passes every other dispatch on.
// Upstream dropped the inbound-level mux server that used to do this along
// with Mux.Cool, which VLESS and VMess now serve themselves (docs/FORK.md).
type smuxDispatcher struct {
	routing.Dispatcher
	smux *singmux.Service
}

func newSMUXDispatcher(dispatcher routing.Dispatcher) *smuxDispatcher {
	return &smuxDispatcher{Dispatcher: dispatcher, smux: singmux.NewService(dispatcher)}
}

// PresenceProvider exposes the presence provider of the dispatcher beneath.
func (d *smuxDispatcher) PresenceProvider() session.PresenceProvider {
	if source, ok := d.Dispatcher.(session.PresenceProviderSource); ok {
		return source.PresenceProvider()
	}
	return nil
}

// Dispatch implements routing.Dispatcher.
func (d *smuxDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	if !singmux.IsDestination(dest) {
		return d.Dispatcher.Dispatch(ctx, dest)
	}
	opts := pipe.OptionsFromContext(ctx)
	uplinkReader, uplinkWriter := pipe.New(opts...)
	downlinkReader, downlinkWriter := pipe.New(opts...)
	conn := cnc.NewConnection(
		cnc.ConnectionInputMulti(downlinkWriter),
		cnc.ConnectionOutputMulti(uplinkReader),
	)
	go func() {
		if err := d.smux.NewConnection(ctx, conn); err != nil && errors.Cause(err) != io.EOF {
			errors.LogInfoInner(ctx, err, "failed to handle SMUX connection")
		}
	}()
	return &transport.Link{Reader: downlinkReader, Writer: uplinkWriter}, nil
}

// DispatchLink implements routing.Dispatcher.
func (d *smuxDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	if !singmux.IsDestination(dest) {
		return d.Dispatcher.DispatchLink(ctx, dest, link)
	}
	conn := cnc.NewConnection(
		cnc.ConnectionInputMulti(link.Writer),
		cnc.ConnectionOutputMulti(link.Reader),
	)
	return d.smux.NewConnection(ctx, conn)
}

// Close ends the SMUX carriers of the inbound, not the dispatcher beneath,
// which the instance owns.
func (d *smuxDispatcher) Close() error {
	return d.smux.Close()
}
