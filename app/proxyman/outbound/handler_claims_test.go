package outbound

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/proxy"
	"google.golang.org/protobuf/proto"
)

// The counter claims of outbound handlers end with their construction
// (docs/FORK.md): an accepted handler leaves no claim that keeps its stats
// manager reachable, and a counter that two rejected handlers with one tag
// created is unregistered whichever of them fails last.
func TestCounterClaimsEndWithConstruction(t *testing.T) {
	for _, which := range []string{"success", "both-rejected"} {
		t.Run(which, func(t *testing.T) {
			ctx := t.Context()
			pm, err := policy.New(ctx, &policy.Config{System: &policy.SystemPolicy{Stats: &policy.SystemPolicy_Stats{OutboundUplink: true}}})
			if err != nil {
				t.Fatal(err)
			}
			sm, err := stats.NewManager(ctx, &stats.Config{})
			if err != nil {
				t.Fatal(err)
			}
			deps := proxy.Dependencies{Stats: sm, Policy: pm}
			cfg := &configpb.OutboundHandlerConfig{Tag: "same"}
			const name = "outbound>>>same>>>traffic>>>uplink"
			if which == "success" {
				h, err := NewHandler(ctx, cfg, deps, func(context.Context, *serial.TypedMessage, proxy.Dependencies) (proxy.Outbound, proto.Message, error) {
					return &struct{ proxy.Outbound }{}, nil, nil
				})
				if err != nil {
					t.Fatal(err)
				}
				if err := h.Close(); err != nil {
					t.Fatal(err)
				}
				if err := sm.Close(); err != nil {
					t.Fatal(err)
				}
				counterClaims.Lock()
				entry := counterClaims.entries[counterClaim{sm, name}]
				counterClaims.Unlock()
				if entry != nil {
					t.Fatalf("a claim outlived the accepted handler's construction: %+v", *entry)
				}
				return
			}
			entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			defer func() {
				select {
				case <-release:
				default:
					close(release)
				}
			}()
			_, err = NewHandler(ctx, cfg, deps, func(context.Context, *serial.TypedMessage, proxy.Dependencies) (proxy.Outbound, proto.Message, error) {
				go func() {
					_, e := NewHandler(ctx, cfg, deps, func(context.Context, *serial.TypedMessage, proxy.Dependencies) (proxy.Outbound, proto.Message, error) {
						close(entered)
						select {
						case <-release:
						case <-ctx.Done():
						}
						return nil, nil, context.Canceled
					})
					done <- e
				}()
				select {
				case <-entered:
				case <-time.After(2 * time.Second):
					t.Fatal("second constructor stalled")
				}
				return nil, nil, context.Canceled
			})
			if err == nil {
				t.Fatal("A unexpectedly succeeded")
			}
			close(release)
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("B unexpectedly succeeded")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("second rollback stalled")
			}
			if c := sm.GetCounter(name); c != nil {
				t.Fatalf("counter survives two rejected handlers: %v", c)
			}
		})
	}
}
