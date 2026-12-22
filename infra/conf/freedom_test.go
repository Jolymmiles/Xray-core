package conf_test

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/proxyprotocol"
	"google.golang.org/protobuf/proto"
)

func TestFreedomConfig(t *testing.T) {
	creator := func() Buildable {
		return new(FreedomConfig)
	}

	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"domainStrategy": "AsIs",
				"redirect": "127.0.0.1:3366",
				"userLevel": 1
			}`,
			Parser: loadJSON(creator),
			Output: &freedom.Config{
				DomainStrategy: internet.DomainStrategy_AS_IS,
				DestinationOverride: &freedom.DestinationOverride{
					Server: &protocol.ServerEndpoint{
						Address: &net.IPOrDomain{
							Address: &net.IPOrDomain_Ip{
								Ip: []byte{127, 0, 0, 1},
							},
						},
						Port: 3366,
					},
				},
				UserLevel: 1,
			},
		},
		{
			Input: `{
				"firewall": [{
					"action": "block",
					"network": "tcp,udp",
					"port": "53,443",
					"ip": ["10.0.0.0/8", "2001:db8::/32"],
					"delay": "30-60",
					"logLevel": "debug",
					"reply": {
						"type": "custom",
						"customResponseData": "Y3VzdG9tIHJlc3BvbnNl"
					}
				}, {
					"action": "allow",
					"network": ["udp"]
				}]
			}`,
			Parser: loadJSON(creator),
			Output: &freedom.Config{
				Firewall: []*freedom.FirewallConfig{
					{
						Action:   freedom.RuleAction_Block,
						Networks: []net.Network{net.Network_TCP, net.Network_UDP},
						PortList: &net.PortList{
							Range: []*net.PortRange{
								{From: 53, To: 53},
								{From: 443, To: 443},
							},
						},
						Ip: []*geodata.IPRule{
							{
								Value: &geodata.IPRule_Custom{
									Custom: &geodata.CIDRRule{
										Cidr: &geodata.CIDR{
											Ip:     []byte{10, 0, 0, 0},
											Prefix: 8,
										},
									},
								},
							},
							{
								Value: &geodata.IPRule_Custom{
									Custom: &geodata.CIDRRule{
										Cidr: &geodata.CIDR{
											Ip:     net.ParseAddress("2001:db8::").IP(),
											Prefix: 32,
										},
									},
								},
							},
						},
						Delay:    &freedom.Range{Min: 30, Max: 60},
						LogLevel: log.Severity_Debug.Enum(),
						Reply: &freedom.Reply{
							Type:               "custom",
							CustomResponseData: []byte("custom response"),
						},
					},
					{
						Action:   freedom.RuleAction_Allow,
						Networks: []net.Network{net.Network_UDP},
					},
				},
			},
		},
	})
}

func TestFreedomProxyProtocolBecomesTheMask(t *testing.T) {
	mask := serial.ToTypedMessage(&proxyprotocol.Config{Version: 2})
	for name, outbound := range map[string]string{
		"without stream settings": `{"protocol": "freedom", "settings": {"proxyProtocol": 2}}`,
		"next to the mask": `{"protocol": "freedom", "settings": {"proxyProtocol": 1}, "streamSettings": {
			"finalmask": {"tcp": [{"type": "proxy-protocol", "settings": {"version": 2}}]}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			config := new(OutboundDetourConfig)
			if err := json.Unmarshal([]byte(outbound), config); err != nil {
				t.Fatal(err)
			}
			built, err := config.Build()
			if err != nil {
				t.Fatal(err)
			}
			settings, err := built.SenderSettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			masks := settings.(*proxyman.SenderConfig).GetStreamSettings().GetTcpmasks()
			if len(masks) != 1 || !proto.Equal(masks[0], mask) {
				t.Fatalf("TCP masks = %v, want %v", masks, mask)
			}
		})
	}
}
