package outbound

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/vless/reverse"
	"github.com/xtls/xray-core/transport"
)

func TestShouldUseTestpreForOrdinaryCarrier(t *testing.T) {
	tests := []struct {
		name    string
		brutal  bool
		reverse bool
		testpre uint32
		want    bool
	}{
		{name: "ordinary", testpre: 1, want: true},
		{name: "disabled", want: false},
		{name: "brutal", brutal: true, testpre: 1, want: false},
		{name: "reverse", reverse: true, testpre: 1, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := shouldUseTestpre(test.brutal, test.testpre, test.reverse); got != test.want {
				t.Fatalf("shouldUseTestpre(%t, %d, %t) = %t, want %t", test.brutal, test.testpre, test.reverse, got, test.want)
			}
		})
	}
}

// countingOpen counts the carriers a reverse dials and fails each dial.
func countingOpen(opened *atomic.Int32) func(context.Context) (context.Context, *transport.Link, error) {
	return func(context.Context) (context.Context, *transport.Link, error) {
		opened.Add(1)
		return nil, nil, errors.New("not dialed in this test")
	}
}

func noDispatch(context.Context, net.Destination, *transport.Link) error { return nil }

// reverseInterval is how often reverse.StartIntranet checks its carriers.
const reverseInterval = 2 * time.Second

// A reverse whose outbound closes before its delayed first dial never dials.
func TestReverseCloseCancelsDelayedStart(t *testing.T) {
	var opened atomic.Int32
	stop := reverse.StartIntranet(context.Background(), noDispatch, countingOpen(&opened))
	stop()
	time.Sleep(reverseInterval + reverseInterval/2)
	if n := opened.Load(); n != 0 {
		t.Fatalf("a closed VLESS reverse dialed %d times", n)
	}
}

// A reverse that already dialed stops dialing once closed.
func TestReverseStopsDialingAfterClose(t *testing.T) {
	var opened atomic.Int32
	stop := reverse.StartIntranet(context.Background(), noDispatch, countingOpen(&opened))
	for deadline := time.Now().Add(3 * reverseInterval); opened.Load() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			stop()
			t.Fatal("the reverse did not dial after its delay")
		}
	}
	stop()
	before := opened.Load()
	time.Sleep(reverseInterval + reverseInterval/2)
	if n := opened.Load() - before; n > 1 {
		// One dial may have been under way as stop ran.
		t.Fatalf("a closed VLESS reverse dialed %d more times", n)
	}
}
