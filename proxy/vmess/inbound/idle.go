package inbound

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

// idleTimer ends a request that has no traffic. Like signal.ActivityTimer it
// looks once per timeout whether there was any. Unlike it, it can be asked on
// the spot whether that moment has come (check): the outbound mostly has a
// timer that was set right after this one to the same timeout, and what it
// does at its expiry must not pass for the end of the response, whichever of
// the two is run first.
type idleTimer struct {
	active atomic.Bool

	access  sync.Mutex
	timeout time.Duration
	due     time.Time
	timer   *time.Timer
	expire  func() // nil once it has run or the timer is stopped
}

func newIdleTimer(timeout time.Duration, expire func()) *idleTimer {
	t := &idleTimer{timeout: timeout, due: time.Now().Add(timeout), expire: expire}
	t.access.Lock()
	defer t.access.Unlock()
	t.timer = time.AfterFunc(timeout, t.check)
	return t
}

// update reports traffic.
func (t *idleTimer) update() {
	t.active.Store(true)
}

// reset starts over with another timeout.
func (t *idleTimer) reset(timeout time.Duration) {
	t.access.Lock()
	defer t.access.Unlock()
	if t.expire == nil {
		return
	}
	t.active.Store(false)
	t.timeout, t.due = timeout, time.Now().Add(timeout)
	t.timer.Reset(timeout)
}

// check expires the timer if it is due and there was no traffic.
func (t *idleTimer) check() {
	t.access.Lock()
	now := time.Now()
	if t.expire == nil || now.Before(t.due) {
		t.access.Unlock()
		return
	}
	if t.active.Swap(false) {
		// Not from now on, which would let the outbound's timer get ahead.
		if t.due = t.due.Add(t.timeout); t.due.Before(now) {
			t.due = now.Add(t.timeout)
		}
		t.timer.Reset(t.due.Sub(now))
		t.access.Unlock()
		return
	}
	expire := t.expire
	t.expire = nil
	t.timer.Stop()
	// Under the lock: whoever checks meanwhile must find the expiry done.
	// expire must not call the timer.
	expire()
	t.access.Unlock()
}

func (t *idleTimer) stop() {
	t.access.Lock()
	defer t.access.Unlock()
	t.expire = nil
	t.timer.Stop()
}

// requestReader reports the traffic of a request to its idle timer. Once the
// request has ended, the response has downlinkOnly for each next batch.
type requestReader struct {
	buf.Reader
	idle         *idleTimer
	downlinkOnly time.Duration
}

// ReadMultiBuffer implements buf.Reader.
func (r *requestReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if !mb.IsEmpty() {
		r.idle.update()
	}
	if err != nil {
		r.idle.reset(r.downlinkOnly)
	}
	return mb, err
}
