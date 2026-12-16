package multiplex

import (
	"context"
	"crypto/rand"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// muxKeepAliveConn is implemented by transports whose downlink is an HTTP
// response that middleboxes cut once it carries nothing for a while (XHTTP's
// packet-up and stream-up, fork-owned: docs/FORK.md). It reports how long, in
// seconds, its downlink may stay silent, how much padding to hide in a poke,
// and how long it has been silent. Zero seconds leaves it alone.
type muxKeepAliveConn interface {
	MuxKeepAlive() (int32, int32)
	MuxKeepAliveBytes() (int32, int32)
	DownlinkIdle() time.Duration
}

// maxKeepAlivePadding keeps a frame and its padding inside one buffer.
const maxKeepAlivePadding = 1024

func roll(from, to int32) int {
	if to < from {
		to = from
	}
	return int(from) + dice.Roll(int(to-from+1))
}

// startKeepAlive pokes the downlink of ctx's connection when its transport
// asks for it.
func (w *ServerWorker) startKeepAlive(ctx context.Context) {
	inbound := session.InboundFromContext(ctx)
	if inbound == nil {
		return
	}
	if conn, ok := stat.TryUnwrapStatsConn(inbound.Conn).(muxKeepAliveConn); ok {
		if _, to := conn.MuxKeepAlive(); to > 0 {
			go w.keepAlive(conn)
		}
	}
}

// keepAlive sends the KeepAlive frame every client already discards, so that a
// downlink whose sessions are all quiet is not taken for idle on the way. It
// only pokes a downlink that has actually fallen silent, and only a transport
// that asks for it gets one, so others gain no pattern. It ends with the
// worker and starts no write once the worker has closed.
func (w *ServerWorker) keepAlive(conn muxKeepAliveConn) {
	from, to := conn.MuxKeepAlive()
	if from < 1 {
		from = 1
	}
	for {
		wait := time.Duration(roll(from, to)) * time.Second
		if idle := conn.DownlinkIdle(); idle < wait {
			wait -= idle
		} else if !w.writeKeepAlive(conn) {
			return
		}
		timer := time.NewTimer(wait)
		select {
		case <-w.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// writeKeepAlive writes one poke between the frames of the sessions. A write
// stuck on a link it cannot interrupt holds only the worker's writes, not its
// Close.
func (w *ServerWorker) writeKeepAlive(conn muxKeepAliveConn) bool {
	meta := FrameMetadata{SessionStatus: SessionStatusKeepAlive}
	padding := 0
	if from, to := conn.MuxKeepAliveBytes(); to > 0 {
		padding = roll(min(max(from, 0), maxKeepAlivePadding), min(to, maxKeepAlivePadding))
	}
	if padding > 0 {
		meta.Option.Set(OptionData)
	}
	b := buf.New()
	common.Must(meta.WriteTo(b))
	if padding > 0 {
		common.Must2(serial.WriteUint16(b, uint16(padding)))
		common.Must2(rand.Read(b.Extend(int32(padding))))
	}
	w.writeMutex.Lock()
	// writeAndUnlock checks for a closed worker under the write lock, as
	// late as it can: a poke that has not started by then never starts.
	return w.writeAndUnlock(buf.MultiBuffer{b}, nil) == nil
}
