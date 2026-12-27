//go:build !windows && !openbsd

package buf

import "testing"

// The vectors of the system call point into the buffers: left there, they would
// keep the memory of a silent connection although its buffers are released.
func TestPosixReaderKeepsNoVectors(t *testing.T) {
	mr := new(posixReader)
	bs := MultiBuffer{New(), New(), New()}
	mr.Init(bs)
	mr.Clear()
	ReleaseMulti(bs)
	for i, vector := range mr.iovecs[:cap(mr.iovecs)] {
		if vector.Base != nil {
			t.Errorf("vector %d still points to its buffer", i)
		}
	}
}
