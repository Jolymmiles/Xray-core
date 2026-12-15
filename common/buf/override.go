package buf

import (
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
)

type EndpointOverrideReader struct {
	Reader
	Dest         net.Address
	OriginalDest net.Address
}

func (r *EndpointOverrideReader) ReadMultiBuffer() (MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if err == nil {
		for _, b := range mb {
			if b.UDP != nil && net.AddressEqual(b.UDP.Address, r.OriginalDest) {
				b.UDP.Address = r.Dest
			}
		}
	}
	return mb, err
}

// Interrupt and Close reach the wrapped reader: an owner that ends the link
// through the wrapper returns what the reader holds (docs/FORK.md).
func (r *EndpointOverrideReader) Interrupt() {
	common.Interrupt(r.Reader)
}

func (r *EndpointOverrideReader) Close() error {
	return common.Close(r.Reader)
}

type EndpointOverrideWriter struct {
	Writer
	Dest         net.Address
	OriginalDest net.Address
}

func (w *EndpointOverrideWriter) WriteMultiBuffer(mb MultiBuffer) error {
	for _, b := range mb {
		if b.UDP != nil && net.AddressEqual(b.UDP.Address, w.Dest) {
			b.UDP.Address = w.OriginalDest
		}
	}
	return w.Writer.WriteMultiBuffer(mb)
}

// Interrupt and Close reach the wrapped writer, as the reader's do.
func (w *EndpointOverrideWriter) Interrupt() {
	common.Interrupt(w.Writer)
}

func (w *EndpointOverrideWriter) Close() error {
	return common.Close(w.Writer)
}
