package buf_test

import (
	"testing"

	"github.com/xtls/xray-core/common"
	. "github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

type lifecycleRecorder struct {
	Reader
	Writer
	interrupted, closed int
}

func (r *lifecycleRecorder) Interrupt()   { r.interrupted++ }
func (r *lifecycleRecorder) Close() error { r.closed++; return nil }

// The endpoint override wrappers pass Interrupt and Close on (docs/FORK.md):
// a failed SMUX open ended the wrappers alone, and the sniff cache behind
// them kept its batch, the writer behind them stayed open.
func TestEndpointOverrideEndsWhatItWraps(t *testing.T) {
	reader, writer := new(lifecycleRecorder), new(lifecycleRecorder)
	dest, original := net.LocalHostIP, net.DomainAddress("dns.example")
	overrideReader := &EndpointOverrideReader{Reader: reader, Dest: dest, OriginalDest: original}
	overrideWriter := &EndpointOverrideWriter{Writer: writer, Dest: dest, OriginalDest: original}
	common.Interrupt(overrideReader)
	common.Close(overrideReader)
	common.Interrupt(overrideWriter)
	common.Close(overrideWriter)
	for name, recorder := range map[string]*lifecycleRecorder{"reader": reader, "writer": writer} {
		if recorder.interrupted != 1 || recorder.closed != 1 {
			t.Errorf("wrapped %s: %d interrupts and %d closes, want one of each", name, recorder.interrupted, recorder.closed)
		}
	}
}
