package header

import (
	"encoding/binary"
	"sync/atomic"
)

type srtp struct {
	header uint16
	number atomic.Uint32 // counted by all connections of a listener
}

func (*srtp) Size() int {
	return 4
}

func (h *srtp) Serialize(b []byte) {
	binary.BigEndian.PutUint16(b, h.header)
	binary.BigEndian.PutUint16(b[2:], uint16(h.number.Add(1)))
}
