package conf_test

import (
	"encoding/json"
	"testing"

	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/vless/outbound"
)

// XDRIVE puts native multiplex on a VLESS outbound that sets no pool, and
// the JSON checks apply to that effective config (docs/FORK.md): a
// "multiplex" block with only "xudpProxyUDP443" keeps its policy, "skip"
// fails as it does with a pool size, and "smux" fails next to the pool
// XDRIVE adds. Each used to pass: the block without a pool size was dropped
// before XDRIVE added its pool, and the smux check ran before it.
func TestXDriveChecksItsEffectiveMultiplex(t *testing.T) {
	build := func(raw string) (*outbound.Config, error) {
		t.Helper()
		c := new(OutboundDetourConfig)
		if err := json.Unmarshal([]byte(raw), c); err != nil {
			t.Fatal(err)
		}
		built, err := c.Build()
		if err != nil {
			return nil, err
		}
		instance, err := built.ProxySettings.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		return instance.(*outbound.Config), nil
	}
	settings := func(multiplex string) string {
		return `{"protocol": "vless", "settings": {` + xdriveServer + `, ` + xdriveEnc + multiplex + `}, ` + xdriveStream
	}

	if _, err := build(settings(`, "multiplex": {"xudpProxyUDP443": "skip"}`) + `}`); err == nil {
		t.Error(`XDRIVE accepted "xudpProxyUDP443": "skip" without a pool size`)
	}
	config, err := build(settings(`, "multiplex": {"xudpProxyUDP443": "allow"}`) + `}`)
	if err != nil {
		t.Fatalf(`"xudpProxyUDP443": "allow" on XDRIVE: %v`, err)
	}
	if got := config.GetMultiplex(); got.GetXudpProxyUDP443() != "allow" || got.GetMaxInnerConns() != 128 {
		t.Errorf("XDRIVE multiplex %+v, want xudpProxyUDP443 allow and maxInnerConns 128", got)
	}
	if _, err := build(settings(``) + `, "smux": {"enabled": true}}`); err == nil {
		t.Error("XDRIVE accepted smux next to the multiplex it adds")
	}
}
