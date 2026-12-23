# Embedded SMUX v1 engine

The carrier is an ordered full-duplex byte stream. Every frame starts with an
8-byte header:

| Offset | Size | Field | Encoding |
| --- | ---: | --- | --- |
| 0 | 1 | version | `1` |
| 1 | 1 | command | `0` open, `1` close, `2` data, `3` keepalive, negotiated `4` half-close |
| 2 | 2 | payload length | unsigned little endian |
| 4 | 4 | stream ID | unsigned little endian |

Open, close, keepalive, and negotiated half-close frames have no payload. Data frames may carry up to
65535 bytes. The implementation emits frames of at most the configured frame
size and treats an invalid version, command, control-frame length, or zero
stream ID as a carrier protocol error.

Client-created stream IDs are odd and begin at 3. Server-created stream IDs are
even and begin at 2. Parity is validated when a peer opens a stream; subsequent
data and close frames retain the opener's ID in either direction. Duplicate
open frames are ignored for compatibility.

Each stream is a full-duplex `net.Conn` until either endpoint sends a close
frame. SMUX v1 has no separate logical half-close command: command 1 terminates
the peer stream, delivers already-buffered data before EOF, and makes later
writes return EOF. A data frame that arrives after the peer's close frame is
dropped; it does not discard the data that came before. A carrier write already queued before a concurrent close
reports its actual write result, not a synthetic EOF. A local close discards
unread data, sends one close frame, and removes the stream from its session.
Carrier failure wakes all pending stream and accept operations.
Stream deadlines follow `net.Conn`: once a read or write deadline has passed,
the operation fails with a timeout even if buffered data or a free carrier
queue slot would let it proceed.

When `Config.LogicalHalfClose` is negotiated, command 4 is a directional
write-close with zero payload. Local `CloseWrite` is ordered after accepted data,
rejects later writes, and preserves reads. A received command 4 drains buffered
data before read EOF while keeping writes open. Command 1 retains legacy full
close semantics. Command 4 without negotiated capability is a carrier protocol
error.

A remote stream still owned by the session's accept backlog is removed and its
buffered receive data is released; it is never exposed by a later accept. Once
an accept transfers ownership to the application, buffered data remains
readable before the terminal carrier error.

Writes enter a bounded FIFO carrier queue as complete wire frames. This gives
each submitted frame an explicit lifetime and prevents caller-buffer reuse from
racing an asynchronous carrier write. Receive memory is bounded at both session
and stream level; pressure stops carrier reads until the application consumes
data. Size-class pools cover the standard frame sizes without retaining
arbitrarily large allocations.

An abort (server admission reject, a failed stream handshake, or a stalled
receive) never blocks its caller and never ends unrelated streams: its close frame takes a free queue
slot, or else waits in a backlog of at most 4096 close frames that the writer
sends, in one carrier write, after the frame it is writing. Only a full backlog,
which a peer reaches by opening streams while it stops reading the carrier,
fails the session.

A write that waits for a queue slot holds up no other operation: every submit
waits with its own deadline.

`Close` queues its close frame behind the accepted data and waits for the
carrier write, at most until the stream's write deadline or 30 seconds. A close
frame that is not queued by then, or whose deadline passed before `Close`, goes
out as an aborted stream's does. The peer therefore learns of every close on a
carrier that works. `Close` also ends a write of its stream that still waits
for the queue or the carrier; its own close frame then goes out the same way,
without waiting. The bytes of that write may reach the peer or not.

A client sends a stream's open frame when it opens the stream, ahead of its
stream request, so a burst of new streams reaches the server as its open
frames and then its requests. The Xray server's SMUX sessions therefore
accept a remote stream on its first data frame (`Config.AcceptOnFirstData`):
until then an open is a map entry of about 80 bytes, at most 4096 per
carrier, the close-frame backlog, and the map goes when no open waits. An
open past that bound, one the peer closes or half-closes before any data,
and one still without data 10 seconds (at most an eighth more) after it
arrived are refused with a close frame, as the stream handler refused them
when it had them. The handler's request deadline counts from the open frame,
so a stream still has 10 seconds in all.

An H2MUX stream likewise reaches the server as its CONNECT headers and then
the request in its body. The server answers the headers with 200 at once, as
before, and the handler waits for the first byte of the body before it takes
a handshake slot: at most 250 such handlers per carrier, the HTTP/2 stream
limit. A stream whose body ends, or brings nothing within 10 seconds of its
headers, ends with its empty response; the request deadline counts from the
headers as well.

The Xray server bounds the streams that wait for the rest of their stream
request, not the active ones. Each carrier holds at most 512 such pending
handshakes, as many as the whole inbound held before. Its first 8 take
slots of its own; the rest take slots of a pool of 512 that every carrier of
the inbound shares, SMUX and H2MUX alike. A stream past its carrier's cap, or
past its slots while the pool is full, is refused at once: it is closed
before its status, by an SMUX close frame or the end of the H2MUX response
after its 200. Before #103 an H2MUX stream took its slot at its headers and
a refused one got HTTP 503, which the Xray client still reopens as a stream
refused while it opens. The end of the response closes the request body
under a write of the client, so the client's write reads the response's
first byte before it fails: a body that ended before that byte is a refusal,
and the client reopens the stream on its pool and keeps the carrier, whether
its read or a write met it. Any other end of the request body is a broken
stream or carrier. Xray releases before #103 retire the carrier on any
refusal, a 503 as well. The own slots keep every carrier
admitting streams while others hold the whole pool, so one client cannot
refuse every user's new streams; the pending handshakes of an inbound are
bounded by 512 plus 8 per carrier. A stream returns its slot when its
handshake ends. Active streams are bounded by outbound policy timeouts, and
on H2MUX by the HTTP/2 limit of 250 concurrent streams per carrier. Carrier
and stream handshakes each have a 10-second deadline, and context
cancellation closes a blocked carrier immediately.

A refusal now comes after the request began, where it came at the open frame
or the headers before #103. Mihomo v1.19.35 waits 200 ms for the data of an
application that lets the server speak first, and reopened a stream refused
within that wait; refused after its request, the stream fails, as its other
refused streams and those of sing-box v1.14.10 did before and do now. With
servers that refuse every other stream, 5 of 10 such Mihomo connections are
served where 10 of 10 were, on H2MUX and SMUX alike. No client dials another
carrier. Refusals themselves are rarer: a slot is held only from the first
byte of a request to its status.

Keepalive is configurable and disabled by the Xray SMUX integration. When
enabled, each side sends a stream-zero keepalive at the configured interval and
closes the session if no inbound frame arrives before the timeout. A heartbeat
send is allowed the full keepalive timeout; a single delayed scheduler interval
does not terminate an otherwise healthy carrier.

Session shutdown closes and interrupts the carrier, then waits for the read,
write, and optional keepalive loops to exit before `Close` returns. A caller
may release pooled carrier adapters after `Close` without a background SMUX
loop retaining or reading them.

## Server service lifecycle

`singmux.Service` is the sole lifecycle owner for every admitted SMUX and
H2MUX physical carrier. Admission and the transition to shutdown are
linearized under one private service lock. Once shutdown starts, a new
`NewConnection` call closes its transferred carrier and fails with
`net.ErrClosed` without reading a handshake.

`Service.Close` first stops carrier admission. For every carrier admitted
before that point it stops stream-handler admission, cancels the carrier and
stream contexts, and promptly starts the physical `Close`; one blocked carrier
`Close` does not delay interruption of another carrier. It waits for every
physical close call and then for the carrier registry's terminal barrier, so
every admitted `NewConnection` has returned.

For MPL SMUX, `NewConnection` owns the serving session and joins every admitted
application handler before leaving the registry. Thus each admitted handler's
stream cleanup, presence lease, buffer and credit ownership is terminal before
`Service.Close` returns. A cooperative dispatcher must return after its context
is canceled; otherwise `Service.Close` continues waiting rather than reporting
false completion.

For H2MUX, the observable transport lifecycle seam is `http2.Server.ServeConn`.
`NewConnection` waits for `ServeConn` to return and joins every wrapper
invocation that successfully entered handler admission. A wrapper invocation
that arrives after its carrier starts stopping rejects before dispatcher,
presence lease, stream buffer, or handler ownership is acquired. Private
`x/net/http2` scheduler goroutines outside `ServeConn` and admitted wrapper
invocations are not owned or claimed as joined by `Service`.

Concurrent calls to `Close` are safe and observe the same terminal result.

The inbound's `smuxDispatcher` (`app/proxyman/inbound/smux_dispatcher.go`)
coordinates shutdown but does not own a second carrier registry. Its `Close`
delegates to `singmux.Service` and preserves its error. These lifecycle rules
do not change SMUX or H2MUX wire bytes.
