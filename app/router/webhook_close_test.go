package router

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
)

type countingTransport struct{ posts atomic.Int32 }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.posts.Add(1)
	return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
}

// A connection routed by the rules before a reload can fire their webhook
// while the reload closes it (run with -race): the event is sent before Close
// returns, or not at all.
func TestWebhookFiresWhileItCloses(t *testing.T) {
	for range 50 {
		notifier, err := NewWebhookNotifier(t.Context(), &WebhookConfig{Url: "http://webhook.invalid/"})
		if err != nil {
			t.Fatal(err)
		}
		transport := new(countingTransport)
		notifier.client.Transport = transport
		start := make(chan struct{})
		var fired sync.WaitGroup
		for range 4 {
			fired.Go(func() {
				<-start
				notifier.Fire(newLuaRouteTestContext(), "out")
			})
		}
		var posted int32
		fired.Go(func() {
			<-start
			if err := notifier.Close(); err != nil {
				t.Error(err)
			}
			posted = transport.posts.Load()
		})
		close(start)
		fired.Wait()
		notifier.Fire(newLuaRouteTestContext(), "out")
		if err := notifier.Close(); err != nil {
			t.Fatal(err)
		}
		if got := transport.posts.Load(); got != posted {
			t.Fatalf("%d events were sent once Close had returned", got-posted)
		}
	}
}
