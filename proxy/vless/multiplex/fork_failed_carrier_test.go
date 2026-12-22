package multiplex

import (
	"context"
	"errors"
	"io"
	gonet "net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/signal"
)

// Ported from the fork's common/mux client_carrier_*_test.go: what becomes of
// the sessions of a client connection that has failed (docs/FORK.md). There
// the connection was an outbound's Process that returned; here it is a link
// whose uplink refuses a write, or whose context ends.

// linkPool returns a pool whose connections are links as the VLESS and VMess
// outbounds open them: a read fails once the connection's context has ended,
// and that closes the connection, with what the server had sent on it.
func linkPool(t *testing.T, strategy ClientStrategy) (*Pool, chan *testCarrier) {
	carriers := make(chan *testCarrier, 4)
	return NewPool(t.Context(), strategy, func(ctx context.Context) (context.Context, *buf.Link, error) {
		upR, upW := pipe.New(pipe.WithoutSizeLimit())
		downR, downW := pipe.New(pipe.WithoutSizeLimit())
		ctx, cancel := context.WithCancel(ctx)
		context.AfterFunc(ctx, func() { downR.Interrupt(); upR.Interrupt() })
		timer := signal.CancelAfterInactivity(ctx, cancel, 5*time.Minute)
		carriers <- &testCarrier{ctx: ctx, cancel: cancel, up: upR, down: downW}
		link, err := OpenLink(ctx, cancel, upW, timer, func() (buf.Reader, error) { return downR, nil })
		return ctx, link, err
	}), carriers
}

// heldApp is an application whose upload and reply pipes hold one write each,
// so that it is held on its upload, and the client on its reply, until the
// other side reads.
type heldApp struct {
	app
	uploaded *pipe.Reader
	id       uint16
}

func openHeldApp(t *testing.T, pool *Pool, target net.Destination) heldApp {
	t.Helper()
	uploaded, input := pipe.New(pipe.WithSizeLimit(0))
	reply, output := pipe.New(pipe.WithSizeLimit(0))
	t.Cleanup(func() { input.Interrupt(); reply.Interrupt() })
	return heldApp{
		app:      app{input: input, output: reply, dispatched: dispatchTo(t, pool, target, &buf.Link{Reader: uploaded, Writer: output})},
		uploaded: uploaded,
	}
}

// upload sends blocks full buffers.
func (a app) upload(blocks int) error {
	for range blocks {
		block := buf.New()
		block.Extend(buf.Size)
		if err := a.input.WriteMultiBuffer(buf.MultiBuffer{block}); err != nil {
			return err
		}
	}
	return nil
}

func (a app) ended() bool {
	select {
	case <-a.dispatched:
		return true
	default:
		return false
	}
}

// openApps opens an application for each target on one connection, which gives
// them the IDs 1, 2 and so on.
func openApps(t *testing.T, pool *Pool, carriers chan *testCarrier, targets ...net.Destination) (*ClientWorker, *testCarrier, []heldApp) {
	t.Helper()
	var apps []heldApp
	var c *testCarrier
	var frames chan serverFrame
	for i, target := range targets {
		apps = append(apps, openHeldApp(t, pool, target))
		if i == 0 {
			c = receiveCarrier(t, carriers)
			frames = serveFrames(c)
		}
		apps[i].id = frameUntil(t, frames, uint16(i+1), SessionStatusNew, "a session").meta.SessionID
	}
	go func() {
		for range frames {
		}
	}()
	synctest.Wait()
	pool.access.Lock()
	defer pool.access.Unlock()
	return pool.workers[0], c, apps
}

// awaitOpeningFrames waits until the opening frames of sessions without an
// upload are sent, which wait 100 ms for data.
func awaitOpeningFrames() {
	time.Sleep(200 * time.Millisecond)
	synctest.Wait()
}

// fail has the connection's uplink refuse an upload of a, and waits until the
// client has dealt with it.
func (c *testCarrier) fail(t *testing.T, w *ClientWorker, a heldApp) {
	t.Helper()
	c.up.Interrupt()
	if err := a.upload(1); err != nil {
		t.Fatal(err)
	}
	waitFailed(t, w)
}

// waitFailed waits until w has given its connection up, which must not take
// longer than its bound, whatever its applications do.
func waitFailed(t *testing.T, w *ClientWorker) {
	t.Helper()
	select {
	case <-w.WaitClosed():
	case <-time.After(drainTimeout + time.Second):
		t.Fatal("the client still holds its failed connection")
	}
	synctest.Wait()
}

func (c *testCarrier) send(frames ...buf.MultiBuffer) {
	for _, frame := range frames {
		common.Must(c.down.WriteMultiBuffer(frame))
		// A reader that is free takes each frame before the next one.
		synctest.Wait()
	}
}

var (
	streamTarget = net.TCPDestination(net.LocalHostIP, 80)
	packetTarget = net.UDPDestination(net.LocalHostIP, 53)
)

// An application whose upload a failed connection refused still gets the
// reply its server had sent. The end of an upload ends its session, and with
// it the application's side of the reply; a refusal is not the application's
// doing. The application here sends more than its pipe holds and ends its
// upload before it reads anything, so what it sends must be taken from it.
func TestForkClientKeepsQueuedReplyWhenUploadIsRefusedAfterCarrierFails(t *testing.T) {
	quietLogs(t)
	for _, target := range []net.Destination{streamTarget, packetTarget} {
		for name, end := range map[string]bool{"/reply with its END": true, "/reply cut short": false} {
			t.Run(target.Network.String()+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					pool, carriers := linkPool(t, ClientStrategy{})
					_, c, apps := openApps(t, pool, carriers, target)
					a := apps[0]
					c.send(responseFrame(a.id, "first"), responseFrame(a.id, "last"))
					if end {
						c.send(endFrame(a.id, false))
					}
					common.Must(c.down.Close())
					c.up.Interrupt()

					sent := make(chan error, 1)
					go func() { sent <- errors.Join(a.upload(4), a.input.Close()) }()
					synctest.Wait()
					select {
					case err := <-sent:
						if err != nil {
							t.Fatalf("the upload failed: %v", err)
						}
					default:
						t.Fatal("the application is held on its upload, with its reply unread")
					}
					if a.ended() {
						t.Fatal("the session ended with its reply unread")
					}
					if reply := a.readAll(t, "the session"); reply != "firstlast" {
						t.Fatalf("the application read %q, want its whole reply %q", reply, "firstlast")
					}
					a.waitDispatched(t, "after the reply was read")
				})
			})
		}
	}
}

// A session whose application went away is closed at once, also when its
// connection has failed and its reply is still being delivered: nobody is
// left to read that reply. The application leaves without having uploaded, in
// the middle of its upload, or after the connection has refused what it sent;
// or it ends its upload, which is also what closing a connection looks like
// to the session that reads it.
func TestForkClientEndsAnAbandonedSessionWhileItsReplyWaits(t *testing.T) {
	quietLogs(t)
	for name, test := range map[string]struct {
		uploads int
		leave   func(heldApp)
	}{
		"without an upload":            {0, func(a heldApp) { a.uploaded.Interrupt() }},
		"in mid-upload":                {1, func(a heldApp) { a.uploaded.Interrupt() }},
		"after a refused upload":       {2, func(a heldApp) { a.uploaded.Interrupt() }},
		"ending an upload never begun": {0, func(a heldApp) { common.Must(a.input.Close()) }},
		"ending its upload":            {1, func(a heldApp) { common.Must(a.input.Close()) }},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pool, carriers := testPool(t, ClientStrategy{})
				w, c, apps := openApps(t, pool, carriers, streamTarget)
				a := apps[0]
				if test.uploads > 0 {
					common.Must(a.upload(1))
				}
				c.send(responseFrame(a.id, "first"), responseFrame(a.id, "last"), endFrame(a.id, false))
				c.cancel()
				waitFailed(t, w)
				if test.uploads > 1 {
					common.Must(a.upload(1))
					synctest.Wait()
				}
				if a.ended() {
					t.Fatal("the session ended before its application left, with its reply unread")
				}
				test.leave(a)
				synctest.Wait()
				if !a.ended() {
					t.Fatal("the session is still open after its application left")
				}
				// What had reached the application is still there to read; the
				// frame that waited went with the session.
				if reply := a.readAll(t, "the session"); reply != "first" {
					t.Fatalf("the abandoned session's reply holds %q, want %q", reply, "first")
				}
			})
		})
	}
}

// A failed connection gives every session what its server had sent for it,
// and its end, without waiting for another session's application. The first
// application reads nothing: the client is held on a write to it, with more
// of its reply and another session's reply behind that write.
func TestForkClientHandsOutRepliesPastASessionThatDoesNotRead(t *testing.T) {
	quietLogs(t)
	kinds := map[string]func(*testing.T, *Pool) app{
		"pipes": func(t *testing.T, pool *Pool) app { return openHeldApp(t, pool, streamTarget).app },
		// An inbound that hands its connection over: a write waits for the
		// application to read, and nothing holds what it has written.
		"connections": connApp,
	}
	for kind, open := range kinds {
		for name, end := range map[string]func(*testing.T, *testCarrier, app){
			"the uplink refuses a write": func(t *testing.T, c *testCarrier, a app) {
				c.up.Interrupt()
				common.Must(a.upload(1))
			},
			"the connection is given up": func(_ *testing.T, c *testCarrier, _ app) { c.cancel() },
		} {
			t.Run(kind+"/"+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					pool, carriers := testPool(t, ClientStrategy{})
					slow := open(t, pool)
					c := receiveCarrier(t, carriers)
					frames := serveFrames(c)
					frameUntil(t, frames, 1, SessionStatusNew, "the slow session")
					fast := open(t, pool)
					frameUntil(t, frames, 2, SessionStatusNew, "its sibling")
					silent := open(t, pool)
					frameUntil(t, frames, 3, SessionStatusNew, "the session without a reply")
					w := pool.workers[0]

					c.send(responseFrame(1, "s1"), responseFrame(1, "s2"), responseFrame(1, "s3"), responseFrame(2, "fast reply"))
					end(t, c, silent)
					waitFailed(t, w)
					if reply := fast.readAll(t, "the sibling"); reply != "fast reply" {
						t.Fatalf("the sibling read %q, want its reply %q", reply, "fast reply")
					}
					if reply := silent.readAll(t, "the session without a reply"); reply != "" {
						t.Fatalf("the session without a reply read %q", reply)
					}
					synctest.Wait()
					if slow.ended() || !fast.ended() || !silent.ended() {
						t.Fatal("want every session ended but the one whose application does not read")
					}
					if reply := slow.readAll(t, "the slow session"); reply != "s1s2s3" {
						t.Fatalf("the slow session read %q, want its whole reply %q", reply, "s1s2s3")
					}
					slow.waitDispatched(t, "after its reply was read")
				})
			})
		}
	}
}

// connApp opens a session that reads and writes the application's connection
// itself; the inbound closes that connection when the session is over.
func connApp(t *testing.T, pool *Pool) app {
	t.Helper()
	client, inbound := gonet.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = inbound.Close() })
	// The application writes its upload into input and reads its reply from
	// output, as one with pipes does.
	inputReader, input := pipe.New(pipe.WithSizeLimit(0))
	go func() { _ = buf.Copy(inputReader, buf.NewWriter(client)) }()
	t.Cleanup(input.Interrupt)
	done := make(chan error, 1)
	go func() {
		err := Dispatch(tcpOutboundContext(), &buf.Link{Reader: buf.NewReader(inbound), Writer: buf.NewWriter(inbound)}, pool.Admit)
		_ = inbound.Close()
		done <- err
	}()
	return app{input: input, reader: buf.NewReader(client), dispatched: done}
}

// A frame of the reply may reach the client in pieces. When the piece being
// written is the one the client is held on, the rest of that frame follows
// it, in order, before what later frames bring.
func TestForkClientDeliversTheRestOfAFrameItWasWriting(t *testing.T) {
	quietLogs(t)
	synctest.Test(t, func(t *testing.T) {
		pool, carriers := linkPool(t, ClientStrategy{})
		w, c, apps := openApps(t, pool, carriers, streamTarget, streamTarget)
		slow, sibling := apps[0], apps[1]
		whole := oneRead(responseFrame(slow.id, "bcdefg"))[0].Bytes()
		c.send(
			responseFrame(slow.id, "a"), // fills the application's pipe
			buf.MultiBuffer{buf.FromBytes(whole[:len(whole)-3])},
			buf.MultiBuffer{buf.FromBytes(whole[len(whole)-3:])},
			responseFrame(slow.id, "h"),
			responseFrame(sibling.id, "sibling"),
		)
		c.fail(t, w, sibling)
		if reply := sibling.readAll(t, "the sibling"); reply != "sibling" {
			t.Fatalf("the sibling read %q, want %q", reply, "sibling")
		}
		if reply := slow.readAll(t, "the slow session"); reply != "abcdefgh" {
			t.Fatalf("the slow session read %q, want %q", reply, "abcdefgh")
		}
	})
}

// What a failed connection still holds is sorted as the client would have
// read it: a session's END ends it after what came before, also when the
// connection gives nothing more; a frame for a session that is gone or over
// is skipped with its payload, and so is what a keep-alive, a NEW or an END
// carries. A remainder that cannot be made out ends the sorting, and what
// came before it stands.
func TestForkClientSortsWhatItsFailedCarrierLeft(t *testing.T) {
	quietLogs(t)
	raw := func(meta FrameMetadata, payload string) buf.MultiBuffer {
		frame := buf.New()
		meta.Option.Set(OptionData)
		common.Must(meta.WriteTo(frame))
		common.Must2(frame.Write([]byte{0, byte(len(payload))}))
		common.Must2(frame.WriteString(payload))
		return buf.MultiBuffer{frame}
	}
	synctest.Test(t, func(t *testing.T) {
		pool, carriers := linkPool(t, ClientStrategy{})
		w, c, apps := openApps(t, pool, carriers, streamTarget, streamTarget, streamTarget)
		slow, sibling, silent := apps[0], apps[1], apps[2]
		c.send(
			responseFrame(slow.id, "s1"),
			responseFrame(slow.id, "s2"), // the client is held on this one
			responseFrame(0xfff0, "for a session that is gone"),
			raw(FrameMetadata{SessionStatus: SessionStatusKeepAlive}, "ping"),
			responseFrame(sibling.id, "sibl"),
			raw(FrameMetadata{SessionID: 0xffee, SessionStatus: SessionStatusNew, Target: streamTarget}, "new"),
			responseFrame(sibling.id, "ing"),
			raw(FrameMetadata{SessionID: silent.id, SessionStatus: SessionStatusEnd}, "bye"),
			endFrame(sibling.id, false),
			responseFrame(sibling.id, "after its end"),
			responseFrame(slow.id, "s3"),
		)
		c.up.Interrupt()
		common.Must(sibling.upload(1))
		synctest.Wait()
		// Both sessions that got their END are over; the connection is still
		// being read for the third.
		if reply := sibling.readAll(t, "the sibling"); reply != "sibling" {
			t.Fatalf("the sibling read %q, want %q", reply, "sibling")
		}
		if reply := silent.readAll(t, "the session with an END alone"); reply != "" {
			t.Fatalf("the session that got an END read %q", reply)
		}
		select {
		case <-w.WaitClosed():
			t.Fatal("the connection was given up while it could still bring a session's reply")
		default:
		}
		// A frame whose metadata claims more than a frame's may hold.
		junk := buf.MultiBuffer{buf.FromBytes([]byte{0xff, 0xff, 1, 2, 3})}
		c.send(oneRead(junk, responseFrame(slow.id, "after the junk")))
		select {
		case <-w.WaitClosed():
		default:
			t.Fatal("the connection is still held after a frame that cannot be made out")
		}
		if reply := slow.readAll(t, "the slow session"); reply != "s1s2s3" {
			t.Fatalf("the slow session read %q, want %q", reply, "s1s2s3")
		}
	})
}

// A packet session's datagrams stay whole and keep their sources when they
// are handed out behind another session's held write.
func TestForkClientKeepsDatagramsApartBehindASessionThatDoesNotRead(t *testing.T) {
	quietLogs(t)
	synctest.Test(t, func(t *testing.T) {
		pool, carriers := linkPool(t, ClientStrategy{})
		w, c, apps := openApps(t, pool, carriers, streamTarget)
		slow := apps[0]
		uploaded, input := pipe.New()
		defer input.Interrupt()
		reply, output := pipe.New()
		defer reply.Interrupt()
		dispatchTo(t, pool, packetTarget, &buf.Link{Reader: uploaded, Writer: output})
		awaitOpeningFrames()

		sources := []net.Destination{
			net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 1}), 53),
			net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 2}), 5353),
		}
		texts := []string{"first datagram", "second"}
		c.send(responseFrame(slow.id, "s1"), responseFrame(slow.id, "s2"))
		server := &Session{ID: 2, target: packetTarget}
		for i, text := range texts {
			packet := buf.FromBytes([]byte(text))
			packet.UDP = &sources[i]
			data := buf.MultiBuffer{packet}
			frames, err := server.encodeBatch(&data)
			common.Must(err)
			c.send(frames)
		}
		c.fail(t, w, slow)

		var datagrams buf.MultiBuffer
		defer func() { buf.ReleaseMulti(datagrams) }()
		for {
			data, err := reply.ReadMultiBufferTimeout(time.Second)
			datagrams = append(datagrams, data...)
			if errors.Is(err, io.EOF) {
				break
			}
			common.Must(err)
		}
		if len(datagrams) != len(texts) {
			t.Fatalf("the packet session read %d datagrams, want %d", len(datagrams), len(texts))
		}
		for i, got := range datagrams {
			if got.String() != texts[i] || got.UDP == nil || *got.UDP != sources[i] {
				t.Fatalf("datagram %d is %q from %v, want %q from %v", i, got.String(), got.UDP, texts[i], sources[i])
			}
		}
	})
}

// failsItsSecondWrite holds its second write until released and fails it; a
// later write would be taken again.
type failsItsSecondWrite struct {
	*pipe.Writer
	writes  int
	release <-chan struct{}
}

func (w *failsItsSecondWrite) WriteMultiBuffer(data buf.MultiBuffer) error {
	w.writes++
	if w.writes == 2 {
		buf.ReleaseMulti(data)
		<-w.release
		return errors.New("connection reset by peer")
	}
	return w.Writer.WriteMultiBuffer(data)
}

// What was behind a write that failed is not delivered: the reply would have
// a hole.
func TestForkClientDropsWhatFollowsAWriteThatFailed(t *testing.T) {
	quietLogs(t)
	synctest.Test(t, func(t *testing.T) {
		pool, carriers := testPool(t, ClientStrategy{})
		reply, output := pipe.New()
		release := make(chan struct{})
		fail := sync.OnceFunc(func() { close(release) })
		defer fail()
		a := startApp(t, pool, &failsItsSecondWrite{Writer: output, release: release}, reply)
		c := receiveCarrier(t, carriers)
		frameUntil(t, serveFrames(c), 1, SessionStatusNew, "the session")
		w := pool.workers[0]
		c.send(responseFrame(1, "a"), responseFrame(1, "b"), responseFrame(1, "c"))
		c.cancel()
		waitFailed(t, w)
		fail()
		a.waitDispatched(t, "after its write failed")
		if got := a.readAll(t, "the session"); got != "a" {
			t.Fatalf("the application read %q, want what came before the failed write", got)
		}
	})
}

// heldInput is a session's input that is not a pipe. Its first read waits for
// ready and brings a batch with result; a later read waits for good, as one of
// a connection does whose owner put a deadline on a single read.
type heldInput struct {
	ready  chan struct{}
	forced chan struct{}
	result error
	reads  int
}

func (r *heldInput) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.reads++
	if r.reads > 1 {
		<-r.forced
		return nil, io.ErrClosedPipe
	}
	<-r.ready
	return buf.MultiBuffer{buf.FromBytes([]byte("tail"))}, r.result
}

// A batch that a failed connection refuses may be the upload's last, its read
// bringing what ended the input with it, and the input is then not read
// again. An upload that ran to its end keeps its session for the reply; one
// that failed ends it at once.
func TestForkClientDealsWithARefusedLastBatch(t *testing.T) {
	quietLogs(t)
	for name, test := range map[string]struct {
		result error
		reply  string
	}{
		"the input ends":  {io.EOF, "firstlast"},
		"the input fails": {errors.New("i/o timeout"), "first"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pool, carriers := testPool(t, ClientStrategy{})
				reply, output := pipe.New(pipe.WithSizeLimit(0))
				defer reply.Interrupt()
				input := &heldInput{ready: make(chan struct{}), forced: make(chan struct{}), result: test.result}
				defer close(input.forced)
				a := app{output: reply, dispatched: dispatchSession(t, pool, &buf.Link{Reader: input, Writer: output})}
				c := receiveCarrier(t, carriers)
				frameUntil(t, serveFrames(c), 1, SessionStatusNew, "the session")
				w := pool.workers[0]
				c.send(responseFrame(1, "first"), responseFrame(1, "last"), endFrame(1, false))
				c.cancel()
				waitFailed(t, w)
				close(input.ready)
				synctest.Wait()
				if failed := test.result != io.EOF; a.ended() != failed {
					t.Fatalf("the session ended: %v, want %v", !failed, failed)
				}
				if got := a.readAll(t, "the session"); got != test.reply {
					t.Fatalf("the application read %q, want %q", got, test.reply)
				}
				if input.reads != 1 {
					t.Fatalf("the input was read %d times, want once", input.reads)
				}
			})
		})
	}
}

// countedInput is a session's input that no one can interrupt. It keeps the
// batches it gives, to see whether they were released.
type countedInput struct {
	next  chan struct{}
	given []buf.MultiBuffer
}

func (r *countedInput) ReadMultiBuffer() (buf.MultiBuffer, error) {
	<-r.next
	block := buf.New()
	block.Extend(buf.Size)
	batch := buf.MultiBuffer{block}
	r.given = append(r.given, batch)
	return batch, nil
}

// What a failed connection refuses of an upload goes back to the pool, and
// once the session has ended its input is its owner's again: only a read that
// was waiting then still takes a batch.
func TestForkClientStopsReadingARefusedInputOnceItsSessionEnded(t *testing.T) {
	quietLogs(t)
	synctest.Test(t, func(t *testing.T) {
		pool, carriers := testPool(t, ClientStrategy{})
		reply, output := pipe.New(pipe.WithSizeLimit(0))
		defer reply.Interrupt()
		input := &countedInput{next: make(chan struct{})}
		a := app{output: reply, dispatched: dispatchSession(t, pool, &buf.Link{Reader: input, Writer: output})}
		c := receiveCarrier(t, carriers)
		frameUntil(t, serveFrames(c), 1, SessionStatusNew, "the session")
		w := pool.workers[0]
		c.send(responseFrame(1, "first"), responseFrame(1, "last"), endFrame(1, false))
		c.cancel()
		waitFailed(t, w)
		for range 3 {
			input.next <- struct{}{} // refused, then read on and dropped
			synctest.Wait()
		}
		if got := a.readAll(t, "the session"); got != "firstlast" {
			t.Fatalf("the application read %q, want its whole reply %q", got, "firstlast")
		}
		a.waitDispatched(t, "after the reply was read")
		input.next <- struct{}{} // the read that was waiting
		synctest.Wait()
		select {
		case input.next <- struct{}{}:
			t.Fatal("the input of an ended session is still read")
		default:
		}
		for i, batch := range input.given {
			if batch[0] != nil {
				t.Fatalf("dropped batch %d was not released", i)
			}
		}
	})
}

// takesOneWrite is an uplink that takes one write and refuses the next, once
// told to.
type takesOneWrite struct {
	*pipe.Writer
	writes int
	refuse chan struct{}
}

func (w *takesOneWrite) WriteMultiBuffer(data buf.MultiBuffer) error {
	w.writes++
	if w.writes == 1 {
		return w.Writer.WriteMultiBuffer(data)
	}
	<-w.refuse
	buf.ReleaseMulti(data)
	return errors.New("connection reset")
}

// The first thing a session uploads goes out in as many writes as its size
// needs. A connection that takes the opening frame, answers in full and then
// refuses the rest of that upload still brings the application its reply.
func TestForkClientKeepsQueuedReplyWhenFirstUploadIsCutShort(t *testing.T) {
	quietLogs(t)
	for _, target := range []net.Destination{streamTarget, packetTarget} {
		t.Run(target.Network.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				upR, upW := pipe.New(pipe.WithoutSizeLimit())
				downR, down := pipe.New(pipe.WithoutSizeLimit())
				uplink := &takesOneWrite{Writer: upW, refuse: make(chan struct{})}
				w := NewClientWorker(t.Context(), buf.Link{Reader: downR, Writer: uplink}, ClientStrategy{})
				pool := NewPool(t.Context(), ClientStrategy{}, nil)
				pool.workers = []*ClientWorker{w}
				uploaded, input := pipe.New(pipe.WithoutSizeLimit())
				reply, output := pipe.New(pipe.WithSizeLimit(0))
				defer reply.Interrupt()
				a := app{input: input, output: reply}
				var first buf.MultiBuffer
				for range 16 {
					block := buf.New()
					block.Extend(buf.Size)
					first = append(first, block)
				}
				common.Must(input.WriteMultiBuffer(first))
				a.dispatched = dispatchTo(t, pool, target, &buf.Link{Reader: uploaded, Writer: output})
				c := &testCarrier{up: upR, down: down}
				frameUntil(t, serveFrames(c), 1, SessionStatusNew, "the session")
				c.send(responseFrame(1, "first"), responseFrame(1, "last"), endFrame(1, false))
				close(uplink.refuse)
				waitFailed(t, w)
				if a.ended() {
					t.Fatal("the session ended with its reply unread")
				}
				if got := a.readAll(t, "the session"); got != "firstlast" {
					t.Fatalf("the application read %q, want its whole reply %q", got, "firstlast")
				}
			})
		})
	}
}

// What a client does for the sessions of a failed connection is bounded: how
// long it reads on while the connection brings nothing, how much it takes
// when it brings a lot, and how long an application may leave its reply
// unread. The bound on the reading holds also when the link's reader does not
// heed an interrupt, as a reverse's does.
func TestForkClientBoundsWhatItDoesForAFailedCarrier(t *testing.T) {
	quietLogs(t)
	t.Run("a silent connection", func(t *testing.T) {
		for name, reader := range map[string]func(buf.Reader) buf.Reader{
			"":                         func(r buf.Reader) buf.Reader { return r },
			"/that heeds no interrupt": func(r buf.Reader) buf.Reader { return struct{ buf.Reader }{r} },
		} {
			t.Run("reader"+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					downR, down := pipe.New(pipe.WithoutSizeLimit())
					defer down.Close()
					upR, up := pipe.New(pipe.WithoutSizeLimit())
					w := NewClientWorker(t.Context(), buf.Link{Reader: reader(downR), Writer: up}, ClientStrategy{})
					pool := NewPool(t.Context(), ClientStrategy{}, nil)
					pool.workers = []*ClientWorker{w}
					a, sibling := openHeldApp(t, pool, streamTarget), openHeldApp(t, pool, streamTarget)
					awaitOpeningFrames()
					start := time.Now()
					(&testCarrier{up: upR}).fail(t, w, a)
					if took := time.Since(start); took != drainTimeout {
						t.Fatalf("the connection was given up after %v, want %v", took, drainTimeout)
					}
					if !a.ended() || !sibling.ended() {
						t.Fatal("a session without a reply is still open")
					}
				})
			})
		}
	})
	t.Run("a connection that brings a lot", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pool, carriers := testPool(t, ClientStrategy{})
			w, c, apps := openApps(t, pool, carriers, streamTarget, streamTarget)
			slow, big := apps[0], apps[1]
			c.send(responseFrame(slow.id, "s1"), responseFrame(slow.id, "s2"))
			const frame = 1024
			for range 4 * drainLimit / frame {
				common.Must(c.down.WriteMultiBuffer(responseFrame(big.id, string(make([]byte, frame)))))
			}
			start := time.Now()
			c.fail(t, w, slow)
			if time.Since(start) != 0 {
				t.Fatal("the client went on reading past its limit")
			}
			if got := len(big.readAll(t, "the session with a long reply")); got < drainLimit-2*frame || got > drainLimit+frame {
				t.Fatalf("the application got %d bytes of a failed connection, want about %d", got, drainLimit)
			}
		})
	})
	t.Run("an application that does not read", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pool, carriers := linkPool(t, ClientStrategy{})
			w, c, apps := openApps(t, pool, carriers, streamTarget)
			a := apps[0]
			c.send(responseFrame(a.id, "first"), responseFrame(a.id, "last"), endFrame(a.id, false))
			c.fail(t, w, a)
			time.Sleep(tailTimeout - time.Second)
			synctest.Wait()
			if a.ended() {
				t.Fatal("the session ended early")
			}
			time.Sleep(2 * time.Second)
			synctest.Wait()
			if !a.ended() {
				t.Fatal("the session of an application that does not read stays open for good")
			}
		})
	})
}

// Close ends the sessions of a client at once, also while it reads on for
// them after a failure.
func TestForkClientCloseEndsItsSessionsWhileItDrains(t *testing.T) {
	quietLogs(t)
	synctest.Test(t, func(t *testing.T) {
		pool, carriers := testPool(t, ClientStrategy{})
		w, c, apps := openApps(t, pool, carriers, streamTarget, streamTarget)
		c.up.Interrupt()
		common.Must(apps[0].upload(1))
		c.send(responseFrame(apps[1].id, "never delivered"))
		if apps[1].ended() {
			t.Fatal("the client gave its connection up at once")
		}
		start := time.Now()
		w.Close()
		waitFailed(t, w)
		if time.Since(start) != 0 || !apps[0].ended() || !apps[1].ended() {
			t.Fatal("Close waited for the drain")
		}
	})
}

// So it does for a session that already gets the rest of its reply from a
// goroutine of its own, while the client reads on for another one or after it
// has given its connection up.
func TestForkClientCloseEndsASessionThatStillGetsItsReply(t *testing.T) {
	quietLogs(t)
	for name, drained := range map[string]bool{"while it drains": false, "after it drained": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pool, carriers := testPool(t, ClientStrategy{})
				w, c, apps := openApps(t, pool, carriers, streamTarget, streamTarget)
				slow, other := apps[0], apps[1]
				c.send(responseFrame(slow.id, "first"), responseFrame(slow.id, "last"), endFrame(slow.id, false))
				c.up.Interrupt()
				common.Must(other.upload(1))
				synctest.Wait()
				if drained {
					waitFailed(t, w)
				}
				if slow.ended() {
					t.Fatal("the session ended before its application read the reply")
				}
				w.Close()
				synctest.Wait()
				if !slow.ended() {
					t.Fatal("the session outlives Close")
				}
			})
		})
	}
}

// countedReader counts the reads of a link. It heeds no interrupt.
type countedReader struct {
	buf.Reader
	reads atomic.Int32
}

func (r *countedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.reads.Add(1)
	return r.Reader.ReadMultiBuffer()
}

// Close finds the client's reader held on a session's write in the middle of
// a frame. Nobody reads the rest of the frame in its place then, as after a
// failure: that read would last as long as a link that heeds no interrupt.
func TestForkClientReadsNothingInPlaceOfAHeldReaderAfterClose(t *testing.T) {
	quietLogs(t)
	synctest.Test(t, func(t *testing.T) {
		downR, down := pipe.New(pipe.WithoutSizeLimit())
		defer down.Close()
		upR, up := pipe.New(pipe.WithoutSizeLimit())
		link := &countedReader{Reader: downR}
		w := NewClientWorker(t.Context(), buf.Link{Reader: link, Writer: up}, ClientStrategy{})
		pool := NewPool(t.Context(), ClientStrategy{}, nil)
		pool.workers = []*ClientWorker{w}
		c := &testCarrier{up: upR, down: down}
		reply, output := pipe.New(pipe.WithSizeLimit(0))
		defer reply.Interrupt()
		sink := &heldWriter{Writer: output, writing: make(chan struct{}), resume: make(chan struct{})}
		defer close(sink.resume)
		startApp(t, pool, sink, reply)
		id := frameUntil(t, serveFrames(c), 1, SessionStatusNew, "the session").meta.SessionID
		frame := oneRead(responseFrame(id, "a frame in two pieces"))[0].Bytes()
		c.send(buf.MultiBuffer{buf.FromBytes(frame[:len(frame)-3])})
		<-sink.writing

		reads := link.reads.Load()
		w.Close()
		<-w.WaitClosed()
		synctest.Wait()
		if got := link.reads.Load(); got != reads {
			t.Fatalf("the client read its link %d times after Close", got-reads)
		}
	})
}

// A session whose opening frame never reached the server has no reply to wait
// for: it ends when its connection refuses that frame, and its application
// learns that its upload is lost. The session is the only one, or another
// session's application holds the client's reader meanwhile.
func TestForkClientEndsASessionWhoseOpeningFrameIsRefused(t *testing.T) {
	quietLogs(t)
	t.Run("alone", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			downR, down := pipe.New(pipe.WithoutSizeLimit())
			defer down.Close()
			upR, up := pipe.New(pipe.WithoutSizeLimit())
			upR.Interrupt()
			w := NewClientWorker(t.Context(), buf.Link{Reader: downR, Writer: up}, ClientStrategy{})
			pool := NewPool(t.Context(), ClientStrategy{}, nil)
			pool.workers = []*ClientWorker{w}
			a := openHeldApp(t, pool, streamTarget)
			start := time.Now()
			// The client takes the first block, and the pipe holds the second.
			if err := a.upload(3); err == nil {
				t.Fatal("the client took an upload that it cannot send")
			}
			<-w.WaitClosed()
			synctest.Wait()
			if took := time.Since(start); took != 0 || !a.ended() {
				t.Fatalf("the client held its connection for %v; session ended: %t", took, a.ended())
			}
		})
	})
	t.Run("beside a session that does not read", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pool, carriers := testPool(t, ClientStrategy{})
			_, c, apps := openApps(t, pool, carriers, streamTarget)
			slow := apps[0]
			c.send(responseFrame(slow.id, "s1"), responseFrame(slow.id, "s2"))
			late := openHeldApp(t, pool, streamTarget)
			synctest.Wait()
			c.up.Interrupt()
			common.Must(slow.upload(1))
			awaitOpeningFrames()
			if !late.ended() {
				t.Fatal("the session is still open")
			}
		})
	})
}

// The end of a pool's context, as when its outbound is removed, is no failure
// to read on after: the sessions end at once, whatever the connection's reader
// does and whatever is left of their replies.
func TestForkPoolEndsItsSessionsWithItsContext(t *testing.T) {
	quietLogs(t)
	for name, deaf := range map[string]bool{"": false, "/that heeds no interrupt": true} {
		t.Run("reader"+name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, remove := context.WithCancel(t.Context())
				carriers := make(chan *testCarrier, 1)
				pool := NewPool(ctx, ClientStrategy{}, func(ctx context.Context) (context.Context, *buf.Link, error) {
					upR, up := pipe.New(pipe.WithoutSizeLimit())
					downR, down := pipe.New(pipe.WithoutSizeLimit())
					ctx, cancel := context.WithCancel(ctx)
					carriers <- &testCarrier{ctx: ctx, cancel: cancel, up: upR, down: down}
					if deaf {
						return ctx, &buf.Link{Reader: struct{ buf.Reader }{downR}, Writer: up}, nil
					}
					context.AfterFunc(ctx, func() { downR.Interrupt(); upR.Interrupt() })
					return ctx, &buf.Link{Reader: downR, Writer: up}, nil
				})
				w, c, apps := openApps(t, pool, carriers, streamTarget, streamTarget)
				defer c.down.Close()
				slow, silent := apps[0], apps[1]
				c.send(responseFrame(slow.id, "first"), responseFrame(slow.id, "last"), endFrame(slow.id, false))

				start := time.Now()
				remove()
				<-w.WaitClosed()
				synctest.Wait()
				if took := time.Since(start); took != 0 || !slow.ended() || !silent.ended() {
					t.Fatalf("the connection ended after %v; sessions ended: %t, %t", took, slow.ended(), silent.ended())
				}
			})
		})
	}
}

// A session that its application ended still owes its END when the connection
// fails. The peer's END for it does not count as the end of another session:
// the client reads on for that one.
func TestForkClientDrainsOnPastTheEndOfASessionThatHadEnded(t *testing.T) {
	quietLogs(t)
	synctest.Test(t, func(t *testing.T) {
		downR, down := pipe.New(pipe.WithoutSizeLimit())
		defer down.Close()
		upR, up := pipe.New(pipe.WithSizeLimit(0))
		defer upR.Interrupt()
		w := NewClientWorker(t.Context(), buf.Link{Reader: downR, Writer: up}, ClientStrategy{})
		pool := NewPool(t.Context(), ClientStrategy{}, nil)
		pool.workers = []*ClientWorker{w}
		c := &testCarrier{up: upR, down: down}

		reader := &buf.BufferedReader{Reader: upR}
		readNew := func() uint16 {
			var meta FrameMetadata
			if err := meta.Unmarshal(reader, false); err != nil {
				t.Fatalf("read NEW: %v", err)
			}
			return meta.SessionID
		}
		s1 := openHeldApp(t, pool, streamTarget)
		awaitOpeningFrames()
		s1.id = readNew()
		s2 := openHeldApp(t, pool, streamTarget)
		awaitOpeningFrames()
		s2.id = readNew()
		buf.ReleaseMulti(reader.Buffer)
		synctest.Wait()

		// Nothing reads upR now, so s2's upload blocks inside link.Writer
		// while holding c.writeMutex (real backpressure on the physical uplink).
		uploadDone := make(chan error, 1)
		go func() { uploadDone <- s2.upload(3) }()
		synctest.Wait()

		// While s2 holds writeMutex, s1 closes locally: s1.closeLocked
		// decrements c.active from 2 to 1, sets s1.phase = outputDone, and
		// leaves s1 in c.sessions pending controlLoop's END frame.
		common.Must(s1.input.Close())
		<-s1.dispatched

		// Fail the physical uplink: s2's write fails and cancels c.ctx, so
		// controlLoop exits on c.Closed() without deleting s1 from c.sessions,
		// and shutdown starts drain() with c.active == 1 (for s2).
		upR.Interrupt()
		synctest.Wait()

		// Deliver END(s1) and s2's reply in one coalesced downlink read.
		batch := oneRead(
			endFrame(s1.id, false),
			responseFrame(s2.id, "buffered-reply"),
			endFrame(s2.id, false),
		)
		c.send(batch)
		synctest.Wait()

		var got string
		for {
			mb, err := s2.output.ReadMultiBuffer()
			got += mb.String()
			buf.ReleaseMulti(mb)
			if err != nil {
				break
			}
		}
		if got != "buffered-reply" {
			t.Fatalf("the application read %q, want %q", got, "buffered-reply")
		}
		<-uploadDone
	})
}

// A frame that a closed connection drops was not sent: a session must not
// take its opening frame for delivered and wait for a reply.
func TestForkClientReportsAFrameThatItsClosedConnectionDrops(t *testing.T) {
	quietLogs(t)
	downR, down := pipe.New(pipe.WithoutSizeLimit())
	defer down.Close()
	_, up := pipe.New(pipe.WithoutSizeLimit())
	w := NewClientWorker(t.Context(), buf.Link{Reader: downR, Writer: up}, ClientStrategy{})
	w.Close()
	<-w.WaitClosed()
	w.writeMutex.Lock()
	if err := w.writeAndUnlock(endFrame(1, false), nil); err != io.ErrClosedPipe {
		t.Fatalf("the write returned %v, want %v", err, io.ErrClosedPipe)
	}
}
