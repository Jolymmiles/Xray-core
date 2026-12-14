package command_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/xtls/xray-core/app/stats"
	. "github.com/xtls/xray-core/app/stats/command"
	"github.com/xtls/xray-core/common"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/vless/reverse"
	presencefixture "github.com/xtls/xray-core/testing/presence"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// A reverse data session counts its bridge's user online while it lasts: the
// public endpoint takes the presence scope of the bridge's connection.
func TestRVSDataSlotIsVisibleThroughStatsService(t *testing.T) {
	fixture := presencefixture.New(t)
	scope := fixture.Scope(t, "reverse@example.com", "192.0.2.44")
	endpoint := reverse.NewPublicEndpoint("reverse", nil)
	defer endpoint.Close()
	carrierReader, carrierWriter := pipe.New(pipe.WithoutSizeLimit())
	_, peerWriter := pipe.New(pipe.WithoutSizeLimit())
	defer common.Close(carrierWriter)
	go func() {
		_ = endpoint.AcceptWithPresence(context.Background(), &transport.Link{Reader: carrierReader, Writer: peerWriter}, scope)
	}()
	fixture.AssertIPs(t, "reverse@example.com")

	requestReader, requestWriter := pipe.New(pipe.WithoutSizeLimit())
	_, responseWriter := pipe.New(pipe.WithoutSizeLimit())
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: X.TCPDestination(X.DomainAddress("public.example"), 443),
	}})
	dispatched := make(chan error, 1)
	go func() {
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			err := endpoint.HandleConnection(ctx, &transport.Link{Reader: requestReader, Writer: responseWriter})
			if err == nil || time.Now().After(deadline) {
				dispatched <- err
				return
			}
		}
	}()

	fixture.WaitIPs(t, "reverse@example.com", "192.0.2.44")
	common.Must(requestWriter.Close())
	fixture.WaitIPs(t, "reverse@example.com")
	if err := <-dispatched; err != nil {
		t.Fatal(err)
	}
}

func TestGetStats(t *testing.T) {
	m, err := stats.NewManager(context.Background(), &stats.Config{})
	common.Must(err)

	sc, err := m.RegisterCounter("test_counter")
	common.Must(err)

	sc.Set(1)

	s := NewStatsServer(m)

	testCases := []struct {
		name  string
		reset bool
		value int64
		err   bool
	}{
		{
			name: "counterNotExist",
			err:  true,
		},
		{
			name:  "test_counter",
			reset: true,
			value: 1,
		},
		{
			name:  "test_counter",
			value: 0,
		},
	}
	for _, tc := range testCases {
		resp, err := s.GetStats(context.Background(), &GetStatsRequest{
			Name:   tc.name,
			Reset_: tc.reset,
		})
		if tc.err {
			if err == nil {
				t.Error("nil error: ", tc.name)
			}
		} else {
			common.Must(err)
			if r := cmp.Diff(resp.Stat, &Stat{Name: tc.name, Value: tc.value}, cmpopts.IgnoreUnexported(Stat{})); r != "" {
				t.Error(r)
			}
		}
	}
}

func TestQueryStats(t *testing.T) {
	m, err := stats.NewManager(context.Background(), &stats.Config{})
	common.Must(err)

	sc1, err := m.RegisterCounter("test_counter")
	common.Must(err)
	sc1.Set(1)

	sc2, err := m.RegisterCounter("test_counter_2")
	common.Must(err)
	sc2.Set(2)

	sc3, err := m.RegisterCounter("test_counter_3")
	common.Must(err)
	sc3.Set(3)

	s := NewStatsServer(m)
	resp, err := s.QueryStats(context.Background(), &QueryStatsRequest{
		Pattern: "counter_",
	})
	common.Must(err)
	if r := cmp.Diff(resp.Stat, []*Stat{
		{Name: "test_counter_2", Value: 2},
		{Name: "test_counter_3", Value: 3},
	}, cmpopts.SortSlices(func(s1, s2 *Stat) bool { return s1.Name < s2.Name }),
		cmpopts.IgnoreUnexported(Stat{})); r != "" {
		t.Error(r)
	}
}
