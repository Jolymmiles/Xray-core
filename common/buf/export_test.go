package buf

// BufferForTest returns the buffer w holds, nil for none.
func (w *BufferedWriter) BufferForTest() *Buffer {
	w.Lock()
	defer w.Unlock()
	return w.buffer
}

// TakeForTest takes the result of the read r's timeout left pending, as a
// read whose select found that read done does.
func (r *TimeoutWrapperReader) TakeForTest() (MultiBuffer, error) {
	return r.take()
}
