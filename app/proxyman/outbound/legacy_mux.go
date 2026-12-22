package outbound

import (
	"context"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	"google.golang.org/protobuf/encoding/protowire"
)

// legacyMultiplexField is the removed SenderConfig.multiplex_settings, now
// reserved, and legacyMultiplexEnabled its MultiplexingConfig.enabled.
const (
	legacyMultiplexField   protowire.Number = 4
	legacyMultiplexEnabled protowire.Number = 1
)

// checkLegacyMultiplex refuses a saved protobuf sender whose removed
// multiplex_settings is enabled, as the JSON loader refuses the legacy "mux"
// block, and warns about a disabled one (docs/FORK.md). Protobuf keeps the
// reserved field as unknown bytes; without this check the sender built
// without any multiplexing.
func checkLegacyMultiplex(sender *proxyman.SenderConfig) error {
	messages, err := serial.RawFieldValues(sender.ProtoReflect().GetUnknown(), legacyMultiplexField, protowire.BytesType)
	if err != nil {
		return errors.New("invalid sender settings").Base(err)
	}
	enabled := false
	for _, message := range messages {
		message, _ = protowire.ConsumeBytes(message)
		values, err := serial.RawFieldValues(message, legacyMultiplexEnabled, protowire.VarintType)
		if err != nil {
			return errors.New("invalid legacy multiplex settings").Base(err)
		}
		// Occurrences of the message merge and the last value of a scalar
		// wins, as protobuf decodes them.
		for _, value := range values {
			on, _ := protowire.ConsumeVarint(value)
			enabled = on != 0
		}
	}
	if enabled {
		return errors.New(`the legacy "mux" setting is no longer supported: move it to "settings.multiplex" of the VLESS or VMess outbound ("concurrency" is now "maxInnerConns", "xudpConcurrency" "xudpMaxInnerConns")`)
	}
	if len(messages) > 0 {
		errors.LogWarning(context.Background(), `The legacy "mux" setting is ignored; Multiplex is configured in "settings.multiplex" of VLESS and VMess outbounds.`)
	}
	return nil
}
