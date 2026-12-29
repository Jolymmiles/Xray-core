package wireguard

import (
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	// transitMost is how many packets of the stack a WireGuard device holds at once. It has a buffer of 64 KB for
	// each, whatever its size, while one that waits outside takes little more than its size
	transitMost = 128
	// transitPatience is for how long nothing has to leave until all count as gone. A device also drops packets, those
	// for a peer that does not answer for example, and does not say so, and up to 128 for each peer wait in it for a
	// handshake. The others wait no longer than that for each transitMost of them. When what has not left is still inside,
	// the device only holds that much more for a while
	transitPatience = time.Millisecond
	// transitCounts is after how many packets it is looked how many were dropped, when there is no room. While others leave
	// all the time that does not show otherwise, and there would be less and less room
	transitCounts = 1 << 14
)

// transit counts the packets of the stack between its netTun and the bind of a WireGuard device
type transit struct {
	// mu is held by enter, as the device of a Start that failed can still read beside that of the next one
	mu     sync.Mutex
	inside atomic.Int32
	// sending is how many calls of Send have not returned
	sending atomic.Int32
	// left has something in it when packets have left since enter looked
	left  chan struct{}
	timer *time.Timer
	// entered is how many packets have since that was looked for
	entered int
}

// connectTransit lets a device on dev and b hold no more than transitMost packets, if the stack is in this process. It is
// called before there is a device. When it is called again, as by Start of a server after it has failed, that of before
// may be reading, so dev keeps its transit
func connectTransit(dev tun.Device, b *bind) {
	if dev, ok := dev.(*netTun); ok {
		if dev.transit == nil {
			dev.transit = &transit{left: make(chan struct{}, 1), timer: time.NewTimer(transitPatience)}
		}
		b.transit = dev.transit
	}
}

// enter waits until there is room for a packet, and takes it. It returns false when closed is
func (t *transit) enter(closed <-chan struct{}) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	most := int32(transitMost)
	if t.inside.Load() >= most && t.entered >= transitCounts {
		// all that will leave does so now, and the rest was dropped
		most = 1
	}
	for t.inside.Load() >= most {
		t.timer.Reset(transitPatience)
		select {
		case <-t.left:
		case <-t.timer.C:
			if t.sending.Load() == 0 && t.inside.Load() >= most {
				t.inside.Store(0)
			}
		case <-closed:
			return false
		}
	}
	if most == 1 {
		t.entered = 0
	}
	t.entered++
	t.inside.Add(1)
	return true
}

// leave is called when n packets have left. Some of them the device has made itself
func (t *transit) leave(n int) {
	for {
		inside := t.inside.Load()
		if t.inside.CompareAndSwap(inside, max(inside-int32(n), 0)) {
			break
		}
	}
	t.sending.Add(-1)
	select {
	case t.left <- struct{}{}:
	default:
	}
}
