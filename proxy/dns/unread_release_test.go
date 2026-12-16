package dns_test

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/dns"
)

// batchSource hands its queries on in one batch, then ends.
type batchSource struct{ mb buf.MultiBuffer }

func (s *batchSource) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if s.mb == nil {
		return nil, io.EOF
	}
	mb := s.mb
	s.mb = nil
	return mb, nil
}

// refusingReplies takes no reply.
type refusingReplies struct{ calls int }

func (w *refusingReplies) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.calls++
	buf.ReleaseMulti(mb)
	return errors.New("reply refused")
}

// A request that ends on its first refused reply returns the queries it read
// with the first one, and has not answered, to the pool (docs/FORK.md): the
// UDP reader's cache and the TCP reader's buffer kept them.
func TestRequestReleasesQueriesReadWithAFailedOne(t *testing.T) {
	for _, network := range []net.Network{net.Network_UDP, net.Network_TCP} {
		t.Run(network.String(), func(t *testing.T) {
			// A non-IP query that the handler answers itself.
			query := []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03org\x00\x00\x0f\x00\x01")
			if network == net.Network_TCP {
				query = append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)
			}
			first, second := buf.New(), buf.New()
			for _, b := range []*buf.Buffer{first, second} {
				if _, err := b.Write(query); err != nil {
					t.Fatal(err)
				}
			}
			dest := net.Destination{Network: network, Address: net.LocalHostIP, Port: 53}
			ctx, cancel := context.WithTimeout(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: dest}}), 2*time.Second)
			defer cancel()
			h := new(dns.Handler)
			if err := h.Init(new(dns.Config), nil, &policy.Instance{}); err != nil {
				t.Fatal(err)
			}
			replies := new(refusingReplies)
			err := h.Process(ctx, &buf.Link{Reader: &batchSource{buf.MultiBuffer{first, second}}, Writer: replies}, nil)
			if replies.calls != 1 || err == nil {
				t.Fatalf("Process() = %v after %d replies, want the refused first reply", err, replies.calls)
			}
			if first.Cap() != 0 || second.Cap() != 0 {
				t.Errorf("buffer capacities after Process = %d, %d, want both returned to the pool", first.Cap(), second.Cap())
			}
		})
	}
}
