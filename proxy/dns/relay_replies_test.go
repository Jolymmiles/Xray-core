package dns

import (
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	dns_proto "github.com/xtls/xray-core/common/protocol/dns"
)

// oneBatch hands on its buffer once, then ends.
type oneBatch struct{ b *buf.Buffer }

func (r *oneBatch) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.b == nil {
		return nil, io.EOF
	}
	b := r.b
	r.b = nil
	return buf.MultiBuffer{b}, nil
}

type refusingMessages struct{ writes int }

func (w *refusingMessages) WriteMessage(b *buf.Buffer) error {
	w.writes++
	b.Release()
	return errors.New("reply refused")
}

// Two TCP replies that arrive in one read and a refused first write: the
// response returns the buffer that still holds the second reply to the pool
// (docs/FORK.md).
func TestRelayRepliesReleasesTheRepliesReadAhead(t *testing.T) {
	batch := buf.New()
	for _, reply := range []string{"first", "second"} {
		batch.Write(binary.BigEndian.AppendUint16(nil, uint16(len(reply))))
		batch.WriteString(reply)
	}
	writer := new(refusingMessages)
	err := relayReplies(dns_proto.NewTCPReader(&oneBatch{b: batch}), writer, func() {})
	if err == nil || writer.writes != 1 {
		t.Fatalf("relayReplies() = %v after %d writes, want the refused first write", err, writer.writes)
	}
	if batch.Cap() != 0 {
		t.Fatalf("the read that holds the second reply keeps %d bytes of capacity, want it released", batch.Cap())
	}
}
