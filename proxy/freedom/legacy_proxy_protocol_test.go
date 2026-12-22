package freedom_test

import (
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
)

// A saved protobuf config or a HandlerService AddOutbound may still set
// proxy_protocol (field 6), which is reserved now. Ignoring it would drop the
// PROXY header, and a backend that takes the client's address from the
// header would see every client at the proxy's address.
func TestNewRefusesTheRemovedProxyProtocol(t *testing.T) {
	for _, test := range []struct {
		name    string
		config  []byte
		refused bool
	}{
		{"unset", nil, false},
		{"zero", []byte{0x30, 0}, false},
		{"version 1", []byte{0x30, 1}, true},
		{"version 2 after the user level", []byte{0x20, 1, 0x30, 2}, true},
		// The last value wins, as protobuf decodes a repeated scalar.
		{"turned off again", []byte{0x30, 2, 0x30, 0}, false},
		{"turned on again", []byte{0x30, 0, 0x30, 2}, true},
		// No version the old field knew, so it sent no header either.
		{"version 3", []byte{0x30, 3}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			settings := serial.ToTypedMessage(&freedom.Config{})
			settings.Value = test.config
			instance, err := core.New(&core.Config{
				App: []*serial.TypedMessage{
					serial.ToTypedMessage(&dispatcher.Config{}),
					serial.ToTypedMessage(&proxyman.OutboundConfig{}),
				},
				Outbound: []*core.OutboundHandlerConfig{{Tag: "direct", ProxySettings: settings}},
			})
			if instance != nil {
				_ = instance.Close()
			}
			if test.refused {
				if err == nil || !strings.Contains(err.Error(), `"proxy-protocol"`) {
					t.Fatalf("err = %v, want a refusal that names the proxy-protocol finalmask", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}
