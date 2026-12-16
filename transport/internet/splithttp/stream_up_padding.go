package splithttp

import (
	"sync"
	"time"
)

// streamUpPadding pads the downlink of a stream-up response: at once, then
// after an interval drawn anew for each write, until a write fails or Stop.
// Upstream's b56ffef3 moved this to a task.Periodic, which draws one
// interval per request and waits it out before the first write, so a quiet
// response showed strictly periodic writes (docs/FORK.md).
type streamUpPadding struct {
	write func() error
	next  func() time.Duration

	mu      sync.Mutex
	timer   *time.Timer
	stopped bool
}

func startStreamUpPadding(write func() error, next func() time.Duration) *streamUpPadding {
	p := &streamUpPadding{write: write, next: next}
	p.mu.Lock()
	p.timer = time.AfterFunc(0, p.tick)
	p.mu.Unlock()
	return p
}

func (p *streamUpPadding) tick() {
	if err := p.write(); err != nil {
		return
	}
	interval := p.next()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.stopped {
		p.timer.Reset(interval)
	}
}

// Stop ends the padding: no write starts after it returns, except one whose
// timer already fired, which fails once the caller closes the connection.
func (p *streamUpPadding) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopped = true
	p.timer.Stop()
}
