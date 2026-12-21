package outbound

import (
	"context"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/errors"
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
	unknown := sender.ProtoReflect().GetUnknown()
	found, enabled := false, false
	for len(unknown) > 0 {
		number, kind, n := protowire.ConsumeTag(unknown)
		if n < 0 {
			return errors.New("invalid sender settings").Base(protowire.ParseError(n))
		}
		unknown = unknown[n:]
		if number == legacyMultiplexField && kind == protowire.BytesType {
			value, m := protowire.ConsumeBytes(unknown)
			if m < 0 {
				return errors.New("invalid legacy multiplex settings").Base(protowire.ParseError(m))
			}
			found = true
			// Occurrences of the field merge as one message: an enabled
			// that a later one sets replaces an earlier one, and one it
			// omits keeps it.
			on, set, err := legacyMultiplexIsEnabled(value)
			if err != nil {
				return err
			}
			if set {
				enabled = on
			}
			unknown = unknown[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(number, kind, unknown)
		if m < 0 {
			return errors.New("invalid sender settings").Base(protowire.ParseError(m))
		}
		unknown = unknown[m:]
	}
	if enabled {
		return errors.New(`the legacy "mux" setting is no longer supported: move it to "settings.multiplex" of the VLESS or VMess outbound ("concurrency" is now "maxInnerConns", "xudpConcurrency" "xudpMaxInnerConns")`)
	}
	if found {
		errors.LogWarning(context.Background(), `The legacy "mux" setting is ignored; Multiplex is configured in "settings.multiplex" of VLESS and VMess outbounds.`)
	}
	return nil
}

// legacyMultiplexIsEnabled returns the enabled field of one encoded
// MultiplexingConfig and whether the message sets it.
func legacyMultiplexIsEnabled(message []byte) (enabled, set bool, err error) {
	for len(message) > 0 {
		number, kind, n := protowire.ConsumeTag(message)
		if n < 0 {
			return false, false, errors.New("invalid legacy multiplex settings").Base(protowire.ParseError(n))
		}
		message = message[n:]
		if number == legacyMultiplexEnabled && kind == protowire.VarintType {
			value, m := protowire.ConsumeVarint(message)
			if m < 0 {
				return false, false, errors.New("invalid legacy multiplex settings").Base(protowire.ParseError(m))
			}
			// The last value wins, as protobuf decodes a repeated scalar.
			enabled, set = value != 0, true
			message = message[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(number, kind, message)
		if m < 0 {
			return false, false, errors.New("invalid legacy multiplex settings").Base(protowire.ParseError(m))
		}
		message = message[m:]
	}
	return enabled, set, nil
}
