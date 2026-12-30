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
		answered, reloaded := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(reloaded)
			<-answered
			common.Must(r.ReloadRules(config("new"), false))
		}()
		for i, last := 0, false; !last; i++ {
			select {
			case <-reloaded:
				last = true
			default:
			}
			response, err := server.GetBalancerInfo(t.Context(), request)
			if i == 0 {
				close(answered)
			}
			if err != nil {
				t.Fatal(err)
			}
			override := response.Balancer.Override.Target
			isNew := slices.Equal(response.Balancer.PrincipleTarget.Tag, []string{"new"})
			if isNew != (override == "") || last && !isNew {
				t.Fatalf("the override %q came with the target %v, after the reload: %v", override, response.Balancer.PrincipleTarget.Tag, last)
			}
		}
	}
}
