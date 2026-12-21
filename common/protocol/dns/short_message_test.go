package dns_test

import (
	"bytes"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	. "github.com/xtls/xray-core/common/protocol/dns"
)

// A TCP DNS message shorter than its length returns its buffer to the pool
// (docs/FORK.md): the failed read left it to the garbage collector, one new
// buffer each time.
func TestTCPReaderReleasesAShortMessage(t *testing.T) {
	read := func(input []byte) func() {
		return func() {
			reader := NewTCPReader(buf.NewReader(bytes.NewReader(input)))
			if b, err := reader.ReadMessage(); err == nil {
				b.Release()
			}
		}
	}
	whole, short := read([]byte{0, 1, 'a'}), read([]byte{0, 2, 'a'})
	whole()
	short()
	wholeAllocs := testing.AllocsPerRun(100, whole)
	// A short read costs two allocations more for its error; a buffer that
	// does not go back to the pool costs one more on top.
	if shortAllocs := testing.AllocsPerRun(100, short); shortAllocs > wholeAllocs+2 {
		t.Fatalf("%v allocations per short message, %v per whole one: the short message's buffer is not reused", shortAllocs, wholeAllocs)
	}
}
