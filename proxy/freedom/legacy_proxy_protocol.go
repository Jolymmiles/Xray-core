package freedom

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	"google.golang.org/protobuf/encoding/protowire"
)

// legacyProxyProtocolField is the removed Config.proxy_protocol, now reserved.
const legacyProxyProtocolField protowire.Number = 6

// checkLegacyProxyProtocol refuses a protobuf config, saved or sent over the
// API, that sets the removed proxy_protocol. The JSON loader turns the setting
// into the mask that replaces it; here it would only drop the PROXY header.
func checkLegacyProxyProtocol(config *Config) error {
	values, err := serial.RawFieldValues(config.ProtoReflect().GetUnknown(), legacyProxyProtocolField, protowire.VarintType)
	if err != nil {
		return errors.New("invalid freedom settings").Base(err)
	}
	var version uint32
	for _, value := range values {
		// The last value wins, as protobuf decodes a repeated scalar.
		v, _ := protowire.ConsumeVarint(value)
		version = uint32(v)
	}
	if version == 1 || version == 2 { // the field did nothing for any other version
		return errors.New(`the "proxy_protocol" setting of freedom is no longer supported: use the "proxy-protocol" TCP finalmask in the outbound's stream settings ("streamSettings.finalmask.tcp", "tcpmasks" in protobuf)`)
	}
	return nil
}
