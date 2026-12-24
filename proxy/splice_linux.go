package proxy

import (
	"io"
	"syscall"

	"github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

// spliceChunk is the most that one splice moves before the copy reports it, as
// much as a readv takes at once. A slow receiver holds up a larger one for so
// long that the activity timers take the connection for idle.
const spliceChunk = 64 << 10

// spliceQueued copies source to target with splice(2) until source ends and
// passes the size of each part to moved. It returns false if a plain copy has
// to go on from there.
//
// Unlike a TCPConn.ReadFrom until the end, as upstream has it, it splices only
// what source has queued. So it reports traffic when it passes, which keeps
// the timeouts (docs/FORK.md), and a connection that waits for data holds no
// pipe, that is, no two descriptors more.
func spliceQueued(target, source *net.TCPConn, moved func(int64)) (bool, error) {
	raw, err := source.SyscallConn()
	if err != nil {
		return false, err
	}
	queue := tcpQueue{raw: raw}
	queue.look = queue.lookOnce
	chunk := wholeSegments(target)
	part := io.LimitedReader{R: source}
	for {
		queued, err := queue.wait()
		if err != nil {
			return false, err
		}
		if queue.ended {
			return true, nil
		}
		if queued == 0 {
			return false, nil
		}
		for queued > 0 {
			part.N = min(queued, chunk)
			n, err := target.ReadFrom(&part)
			moved(n)
			if err != nil {
				return false, err
			}
			if n == 0 {
				return false, nil
			}
			queued -= n
		}
	}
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
	raw   syscall.RawConn
	look  func(fd uintptr) bool
	first [1]byte
	size  int64
	ended bool
	err   error
}

// wait returns the size of the queue once the socket is readable. It is 0 at
// the end, and also where a plain read has to go on: in front of an urgent
// mark, which splice(2) cannot pass, or if the kernel does not tell the size.
func (q *tcpQueue) wait() (int64, error) {
	if err := q.raw.Read(q.look); err != nil {
		return 0, err
	}
	return q.size, q.err
}

func (q *tcpQueue) lookOnce(fd uintptr) bool {
	for {
		n, _, err := unix.Recvfrom(int(fd), q.first[:], unix.MSG_PEEK)
		switch err {
		case nil:
		case unix.EINTR:
			continue
		case unix.EAGAIN:
			return false
		default:
			q.err = err
			return true
		}
		if n == 0 {
			q.size, q.ended = 0, true
			return true
		}
		size, err := unix.IoctlGetInt(int(fd), unix.SIOCINQ)
		if err != nil {
			size = 0
		}
		q.size = int64(size)
		return true
	}
}
