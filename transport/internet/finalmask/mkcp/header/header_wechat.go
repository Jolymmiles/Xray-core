package header

import (
	"encoding/binary"
	"sync/atomic"
)

type wechat struct {
	sn atomic.Uint32 // counted by all connections of a listener
}

func (*wechat) Size() int {
	return 13
}

func (h *wechat) Serialize(b []byte) {
	b[0] = 0xa1
	b[1] = 0x08
	binary.BigEndian.PutUint32(b[2:], h.sn.Add(1))
	b[6] = 0x00
	b[7] = 0x10
	b[8] = 0x11
	b[9] = 0x18
	b[10] = 0x30
	b[11] = 0x22
	b[12] = 0x30
}
