package inbound

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type reentrantCloseListener struct {
	onClose func()
}

func (l *reentrantCloseListener) Close() error   { l.onClose(); return nil }
func (l *reentrantCloseListener) Addr() net.Addr { return &net.TCPAddr{} }

var _ internet.Listener = (*reentrantCloseListener)(nil)

// A refused handler is closed without the lock that lookups and the manager's
// own Close need.
func TestAddHandlerClosesARefusedHandlerOutsideItsLock(t *testing.T) {
	m, err := New(context.Background(), &proxyman.InboundConfig{})
	if err != nil {
		t.Fatal(err)
	}
	existing := &AlwaysOnInboundHandler{Tag: "dup"}
	if err := m.AddHandler(context.Background(), existing); err != nil {
		t.Fatal(err)
	}

	makeReentrant := func(tag string) (*AlwaysOnInboundHandler, chan struct{}) {
		called := make(chan struct{})
		w := &inboundWorker{
			cancel: func() {},
			closeListener: func() error {
				// A lookup waits for the manager's lock.
				_, _ = m.GetHandler(context.Background(), "dup")
				close(called)
				return nil
			},
		}
		h := &AlwaysOnInboundHandler{Tag: tag, cancel: func() {}, dispatcher: &smuxDispatcher{}, workers: []*inboundWorker{w}}
		h.closeOnce = sync.OnceValue(h.closeResources)
		return h, called
	}

	t.Run("duplicate tag", func(t *testing.T) {
		h, called := makeReentrant("dup")
		done := make(chan error, 1)
		go func() { done <- m.AddHandler(context.Background(), h) }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected duplicate tag error")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("AddHandler deadlocked calling Close under m.access")
		}
		<-called
	})

	t.Run("canceled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		h, called := makeReentrant("late")
		done := make(chan error, 1)
		go func() { done <- m.AddHandler(ctx, h) }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected canceled ctx error")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("AddHandler deadlocked calling Close under m.access")
		}
		<-called
	})

	if got, err := m.GetHandler(context.Background(), "dup"); err != nil || got != existing {
		t.Fatalf("GetHandler after refusals = (%v, %v)", got, err)
	}
}
