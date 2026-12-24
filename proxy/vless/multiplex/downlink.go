package multiplex

import (
	"bytes"
	"io"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

const (
	// drainTimeout is how long a failed client carrier still reads its link.
	// What its server sent before the failure has arrived already, and a link
	// that failed as a whole ends the reading at once: the bound is for one
	// that still gives data, or nothing, while its uplink is gone.
	drainTimeout = time.Second
	// drainLimit is how many bytes it takes for its sessions meanwhile.
	drainLimit = 64 * 1024
	// tailTimeout is how long an application may take to read the rest of its
	// reply: the default idle timeout, which ends such a session while its
	// carrier lives.
	tailTimeout = 5 * time.Minute
)

// downlink is what a client carrier's reader leaves to its shutdown. While
// the carrier lives, the reader writes each frame to its session and waits
// for that session's application, Mux.Cool having no flow control. Once the
// carrier has failed nothing more is written there: what is left is bounded,
// so it is sorted by session, and each session gets its part, its tail, from
// a goroutine of its own. No session then waits for another's application,
// nor does the carrier (docs/FORK.md).
type downlink struct {
	sync.Mutex
	// ended is closed by end, once nothing more is read for the sessions.
	ended chan struct{}
	end   func()

	sorting   bool // the carrier has failed
	over      bool // the tails are handed out: what still comes is dropped
	abandoned bool // Close was called: nothing more is read or handed out
	tails     map[*Session]buf.MultiBuffer
	sorted    int32
	finishing map[*Session]struct{} // sessions that still get their tail

	// writing is the session the reader is writing to, reader what it reads
	// and left how much of that write's frame is still there.
	writing *Session
	reader  *buf.BufferedReader
	left    int32
	// written gets the result of that write once another goroutine has taken
	// the reading over.
	written chan error
}

func newDownlink() *downlink {
	d := &downlink{ended: make(chan struct{}), finishing: make(map[*Session]struct{})}
	d.end = sync.OnceFunc(func() { close(d.ended) })
	return d
}

// abandon ends a drain, also one that has not begun, without its result, and
// the sessions that still get their tails.
func (d *downlink) abandon() {
	d.Lock()
	d.abandoned = true
	finishing := slices.Collect(maps.Keys(d.finishing))
	d.Unlock()
	d.end()
	for _, s := range finishing {
		s.abort()
	}
}

// errDownlinkTaken tells a reader that wrote to a session while the carrier
// failed that another goroutine reads on in its place.
var errDownlinkTaken = errors.New("the downlink was taken over")

// deliver writes a part of a frame to its session, or, once the carrier has
// failed, adds it to the session's tail. left is how much of the frame reader
// still holds.
func (d *downlink) deliver(s *Session, data buf.MultiBuffer, reader *buf.BufferedReader, left int32) error {
	d.Lock()
	if d.sorting {
		d.keepLocked(s, data)
		d.Unlock()
		return nil
	}
	d.writing, d.reader, d.left = s, reader, left
	d.Unlock()
	err := s.writeResponse(data)
	d.Lock()
	defer d.Unlock()
	if d.written != nil {
		d.written <- err
		return errDownlinkTaken
	}
	d.writing = nil
	return err
}

// keepLocked adds data to the tail of s. The frames may be many and small and
// each buffer holds buf.Size, so a stream's bytes are packed and a packet is
// copied to its own size.
func (d *downlink) keepLocked(s *Session, data buf.MultiBuffer) {
	defer buf.ReleaseMulti(data)
	if d.over {
		return
	}
	d.sorted += data.Len()
	if s.target.Network != net.Network_UDP {
		for _, b := range data {
			d.tails[s] = buf.MergeBytes(d.tails[s], b.Bytes())
		}
		return
	}
	for _, b := range data {
		packet := buf.FromBytes(bytes.Clone(b.Bytes()))
		packet.UDP = b.UDP
		d.tails[s] = append(d.tails[s], packet)
	}
}

// drain reads what the failed carrier's link still holds and sorts it. If the
// reader is held on a write to a session, another goroutine reads on from the
// middle of that frame. It returns when the reading has ended or its bound is
// reached, and reports whether the tails are to be handed out.
func (c *carrier) drain() bool {
	if c.ActiveConnections() == 0 {
		return false
	}
	d := c.downlink
	d.Lock()
	if d.abandoned {
		d.Unlock()
		return false
	}
	d.sorting, d.tails = true, make(map[*Session]buf.MultiBuffer)
	if d.writing != nil {
		d.written = make(chan error, 1)
		go c.readOn(d.writing, d.reader, d.left)
	}
	d.Unlock()
	timer := time.NewTimer(drainTimeout)
	defer timer.Stop()
	select {
	case <-d.ended:
	case <-timer.C:
	}
	d.Lock()
	defer d.Unlock()
	d.over = true
	return !d.abandoned
}

// readOn takes the place of a reader that is held on a write to s, with left
// bytes of that write's frame to go.
func (c *carrier) readOn(s *Session, reader *buf.BufferedReader, left int32) {
	err := frameReadError(copyStream(reader, s, left))
	if err == nil {
		err = c.readFrames(c.ctx, reader, nil)
	}
	c.endRun(c.ctx, reader, err)
}

// wanted reports whether a client carrier's reader has something to read for.
func (c *carrier) wanted() bool {
	d := c.downlink
	d.Lock()
	over := d.abandoned || d.sorted >= drainLimit
	d.Unlock()
	return !over && c.ActiveConnections() != 0
}

// endByPeer ends a session that its peer has ended. What a server sent a
// client before is written already, or is in the session's tail.
func (c *carrier) endByPeer(s *Session, failed bool) {
	if !c.client {
		s.endByClient(failed)
		return
	}
	if !c.downlink.isSorting() {
		s.abort()
		return
	}
	// Whoever takes the session out of the registry hands out its tail: this
	// reader, or shutdown.
	c.Lock()
	owned := c.sessions[s.ID] == s
	if owned {
		delete(c.sessions, s.ID)
		if s.phase == outputOpen { // else it has ended already and only owed its END
			c.releaseActiveLocked()
		}
	}
	c.Unlock()
	if owned {
		c.handOut(s)
	}
}

func (d *downlink) isSorting() bool {
	d.Lock()
	defer d.Unlock()
	return d.sorting
}

// handOut gives a session that left the registry its tail and ends it.
func (c *carrier) handOut(s *Session) {
	d := c.downlink
	d.Lock()
	tail := d.tails[s]
	delete(d.tails, s)
	var underWay <-chan error
	if d.written != nil && d.writing == s {
		underWay, d.writing = d.written, nil
	}
	finish := !d.abandoned && (len(tail) != 0 || underWay != nil)
	if finish {
		d.finishing[s] = struct{}{}
	}
	d.Unlock()
	if !finish {
		buf.ReleaseMulti(tail)
		s.abort()
		return
	}
	go func() {
		s.finishResponse(tail, underWay)
		d.Lock()
		delete(d.finishing, s)
		d.Unlock()
	}()
}

// finishResponse writes the rest of a session's reply and ends the session.
// underWay is the result of the write the reader had begun, if it was this
// session's: the rest follows it, unless it failed.
func (s *Session) finishResponse(tail buf.MultiBuffer, underWay <-chan error) {
	timer := time.AfterFunc(tailTimeout, s.abort)
	defer timer.Stop()
	defer s.abort()
	defer func() { buf.ReleaseMulti(tail) }()
	if underWay != nil && <-underWay != nil {
		return
	}
	// Buffer by buffer, which keeps the datagrams of a packet session apart.
	for len(tail) != 0 {
		var next *buf.Buffer
		tail, next = buf.SplitFirst(tail)
		if s.writeResponse(buf.MultiBuffer{next}) != nil {
			return
		}
	}
}

// dropTails ends the sorting. A session that its application ended first
// leaves a tail here.
func (d *downlink) dropTails() {
	d.Lock()
	defer d.Unlock()
	for _, tail := range d.tails {
		buf.ReleaseMulti(tail)
	}
	d.tails = nil
}

// lastRead keeps the error of the latest read: buf.Copy reports a write that
// failed, not the result of the read that brought the batch.
type lastRead struct {
	buf.Reader
	err error
}

func (r *lastRead) ReadMultiBuffer() (buf.MultiBuffer, error) {
	data, err := r.Reader.ReadMultiBuffer()
	r.err = err
	return data, err
}

// dropInput reads on an upload that a failed carrier has refused, and drops
// it, for as long as the session lasts: left unread it fills up and holds an
// application that sends before it reads its reply, and hides one that goes
// away. It reports whether the upload ran to its end: its session then stays
// for its reply. readErr is the result of the read that brought the refused
// batch.
func (s *Session) dropInput(readErr error) bool {
	for readErr == nil {
		select {
		case <-s.done:
			return false
		default:
		}
		var data buf.MultiBuffer
		data, readErr = s.input.ReadMultiBuffer()
		buf.ReleaseMulti(data)
	}
	return errors.Cause(readErr) == io.EOF
}
