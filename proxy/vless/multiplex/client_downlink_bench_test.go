package multiplex

import (
	"context"
	"fmt"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
)

// countingSink is a session's output that takes everything at once.
type countingSink struct {
	left int
	done chan struct{}
}

func (s *countingSink) WriteMultiBuffer(data buf.MultiBuffer) error {
	s.left -= int(data.Len())
	buf.ReleaseMulti(data)
	if s.left <= 0 {
		close(s.done)
	}
	return nil
}

// BenchmarkClientWorkerDownlink measures a client worker's reader: frames of
// one full buffer each, for the worker's sessions in turn, delivered to
// outputs that never wait. Ported from the fork's common/mux.
func BenchmarkClientWorkerDownlink(b *testing.B) {
	log.RegisterHandler(discardLog{})
	for _, sessions := range []int{1, 8} {
		b.Run(fmt.Sprintf("sessions=%d", sessions), func(b *testing.B) {
			downlink, server := pipe.New(pipe.WithSizeLimit(64 * 1024))
			worker := NewClientWorker(context.Background(), buf.Link{Reader: downlink, Writer: buf.Discard}, ClientStrategy{})
			defer worker.Close()
			sink := &countingSink{left: b.N * buf.Size, done: make(chan struct{})}
			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 80)}})
			for range sessions {
				if !worker.TryAdmit(ctx, NewSession(ctx, &buf.Link{Writer: sink})) {
					b.Fatal("the worker refused a session")
				}
			}
			b.SetBytes(buf.Size)
			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				header := buf.New()
				common.Must((FrameMetadata{SessionID: uint16(i%sessions + 1), SessionStatus: SessionStatusKeep, Option: OptionData}).WriteTo(header))
				common.Must2(header.Write([]byte{buf.Size >> 8, buf.Size & 0xff}))
				block := buf.New()
				block.Extend(buf.Size)
				if err := server.WriteMultiBuffer(buf.MultiBuffer{header, block}); err != nil {
					b.Fatal(err)
				}
			}
			<-sink.done
			b.StopTimer()
		})
	}
}
