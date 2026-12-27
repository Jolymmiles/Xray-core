package router

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// runningSession asks where one more destination of a session is to go.
type runningSession struct{ routing_session.Context }

func (*runningSession) IsRunningSession() bool { return true }

// A webhook tells of sessions. A client can name a new destination in every
// datagram of one, and each would start a request.
func TestWebhookTellsOfASessionOnce(t *testing.T) {
	var told atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { told.Add(1) }))
	defer hook.Close()
	router := new(Router)
	defer router.Close()
	if err := router.Init(context.Background(), &Config{Rule: []*RoutingRule{{
		TargetTag: &RoutingRule_Tag{Tag: "block"},
		Networks:  []net.Network{net.Network_UDP},
		Webhook:   &WebhookConfig{Url: hook.URL},
	}}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	view := routing_session.Context{Ctx: context.Background(), Outbound: &session.Outbound{Target: net.UDPDestination(net.ParseAddress("192.0.2.1"), 53)}}
	for _, ctx := range []routing.Context{&view, &runningSession{view}} {
		if _, err := router.PickRoute(ctx); err != nil {
			t.Fatal(err)
		}
		if tag, _, err := router.PickRouteTag(ctx); err != nil || tag != "block" {
			t.Fatal(tag, err)
		}
	}
	router.currentRules()[0].Webhook.wg.Wait()
	if n := told.Load(); n != 2 {
		t.Errorf("told %d times of two sessions", n)
	}
}
