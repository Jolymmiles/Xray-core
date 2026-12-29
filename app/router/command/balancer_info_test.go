package command

import (
	"slices"
	"testing"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
)

type echoSelector struct{ outbound.Manager }

func (echoSelector) Select(selectors []string) []string { return selectors }

// GetBalancerInfo answers from one balancer, although a reload replaces it
// meanwhile: not the override of the old one with the target of the new.
func TestGetBalancerInfoDuringAReload(t *testing.T) {
	config := func(outbound string) *router.Config {
		return &router.Config{BalancingRule: []*router.BalancingRule{{
			Tag: "balancer", Strategy: "roundrobin", OutboundSelector: []string{outbound},
		}}}
	}
	request := &GetBalancerInfoRequest{Tag: "balancer"}
	for range 50 {
		r := new(router.Router)
		common.Must(r.Init(t.Context(), config("old"), nil, echoSelector{}, nil))
		common.Must(r.SetOverrideTarget("balancer", "override"))
		server := NewRoutingServer(r, nil)
		answered := make(chan struct{})
		go func() {
			<-answered
			common.Must(r.ReloadRules(config("new"), false))
		}()
		for i := 0; ; i++ {
			response, err := server.GetBalancerInfo(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				close(answered)
			}
			override := response.Balancer.Override.Target
			reloaded := slices.Equal(response.Balancer.PrincipleTarget.Tag, []string{"new"})
			if reloaded != (override == "") {
				t.Fatalf("the override %q came with the target %v", override, response.Balancer.PrincipleTarget.Tag)
			}
			if reloaded {
				break
			}
		}
	}
}
