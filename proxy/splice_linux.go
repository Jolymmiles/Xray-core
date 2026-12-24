package proxy

import (
	"io"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

// spliceChunk is the most that one splice moves before the copy reports it, as
// much as a readv takes at once. Larger ones cost less CPU, but a fast stream
// then often falls to a fraction of its speed (proxy/vless/BASELINE.md).
const spliceChunk = 64 << 10

// spliceProgress is how often a part that waits for the receiver is looked at.
// It is well below the shortest timeout, a second.
const spliceProgress = 250 * time.Millisecond

// spliceQueued copies source to target with splice(2) and passes the size of
// each part to moved. While a part waits for the receiver, it calls active, on
// another goroutine, whenever more of the data sent before was acknowledged.
// Without an error a plain copy has to go on from there:
// it reads what splice cannot tell apart or pass, the end of source, its error
// and an urgent mark.
//
// Unlike a TCPConn.ReadFrom until the end, as upstream has it, it splices only
// what source has queued. So it reports traffic when it passes, which keeps
// the timeouts (docs/FORK.md), and a connection that waits for data holds no
// pipe, that is, no two descriptors more.
func spliceQueued(target, source *net.TCPConn, moved func(int64), active func()) error {
	raw, err := source.SyscallConn()
	if err != nil {
		return err
	}
	queue := tcpQueue{raw: raw}
	queue.look = queue.lookOnce
	chunk := wholeSegments(target)
	receiver, err := watchReceiver(target, active)
	if err != nil {
		return err
	}
	defer receiver.done()
	part := io.LimitedReader{R: source}
	for {
		queued, err := queue.wait()
		if err != nil || queued == 0 {
			return err
		}
		for {
			part.N = min(queued, chunk)
			receiver.wait()
			n, err := target.ReadFrom(&part)
			receiver.done()
			moved(n)
			if err != nil || n == 0 {
				return err
			}
			// Look again before a part that is not full: more has come behind
			// it in a busy stream, and it would end with a short segment.
			if queued -= n; queued < chunk {
				break
			}
		}
	}
}

// slowReceiver tells a receiver that takes data slowly from one that takes
// none. Linux wakes a writer only when a third of the send buffer is free
// again, which can last longer than downlinkOnly.
type slowReceiver struct {
	raw     syscall.RawConn
	active  func()
	timer   *time.Timer
	waiting atomic.Bool
	acked   atomic.Uint64
}

func watchReceiver(target *net.TCPConn, active func()) (*slowReceiver, error) {
	raw, err := target.SyscallConn()
	if err != nil {
		return nil, err
	}
	r := &slowReceiver{raw: raw, active: active}
	r.timer = time.AfterFunc(spliceProgress, r.look)
	return r, nil
}

// wait starts to watch the receiver, and done ends it.
func (r *slowReceiver) wait() {
	r.waiting.Store(true)
	r.timer.Reset(spliceProgress)
}

func (r *slowReceiver) done() {
	r.waiting.Store(false)
	r.timer.Stop()
}

func (r *slowReceiver) look() {
	if !r.waiting.Load() {
		return
	}
	var acked uint64
	if err := r.raw.Control(func(fd uintptr) {
		if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			acked = info.Bytes_acked
		}
	}); err != nil {
		return // closed
	}
	// The first look has nothing to compare with.
	if before := r.acked.Swap(acked); before != 0 && acked != before {
		r.active()
	}
	r.timer.Reset(spliceProgress)
}

// wholeSegments is spliceChunk without the part of a TCP segment at its end.
// The kernel may send a splice's last segment before the next one fills it, and
// a short one at every 64 KiB would tell this copy from others on the wire.
func wholeSegments(target *net.TCPConn) int64 {
	chunk := spliceChunk
	if raw, err := target.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			if mss, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG); err == nil && mss > 0 && mss <= chunk {
				chunk -= chunk % mss
			}
		})
	}
	return int64(chunk)
}

// tcpQueue tells how much a TCP socket has queued for its reader.
type tcpQueue struct {
	raw  syscall.RawConn
	look func(fd uintptr) bool
	poll [1]unix.PollFd
	size int64
}

// wait returns the size of the queue once the socket is readable. It is 0 at
// the end, after an error and in front of an urgent mark.
func (q *tcpQueue) wait() (int64, error) {
	err := q.raw.Read(q.look)
	return q.size, err
}

func (q *tcpQueue) lookOnce(fd uintptr) bool {
	if q.size = queueSize(fd); q.size > 0 {
		return true
	}
	q.poll[0] = unix.PollFd{Fd: int32(fd), Events: unix.POLLIN}
	ready, err := unix.Poll(q.poll[:], 0)
	for err == unix.EINTR { // Go signals its own threads
		ready, err = unix.Poll(q.poll[:], 0)
	}
	if ready == 0 && err == nil {
		return false
	}
	q.size = queueSize(fd) // it may have come between the two calls
	return true
}

func queueSize(fd uintptr) int64 {
	size, err := unix.IoctlGetInt(int(fd), unix.SIOCINQ)
	if err != nil {
		return 0
	}
	return int64(size)
}
